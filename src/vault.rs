use crate::cleanup::{self, Candidate};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::SystemTime,
};
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Debug)]
pub enum Kind {
    Cleanup,
    ThreatReview,
    StartupFile,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub original_root: PathBuf,
    pub file: Candidate,
    pub kind: Kind,
    pub time: String,
    pub state: String,
}
#[derive(Default)]
pub struct HeldResult {
    pub count: usize,
    pub bytes: u64,
    pub errors: Vec<String>,
}
pub fn root() -> Result<PathBuf, String> {
    let base =
        PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or("Local app-data folder unavailable")?);
    let base = fs::canonicalize(base).map_err(|e| e.to_string())?;
    let mut target = base.clone();
    for part in ["CleanMyWindows", "Recovery", "files"] {
        target.push(part);
        if !target.exists() {
            fs::create_dir(&target).map_err(|e| e.to_string())?;
        }
        let m = fs::symlink_metadata(&target).map_err(|e| e.to_string())?;
        if !m.is_dir() || !cleanup::ordinary(&m) {
            return Err("Recovery folders cannot be links or reparse points".into());
        }
    }
    target.pop();
    let canonical = fs::canonicalize(&target).map_err(|e| e.to_string())?;
    if !cleanup::inside(
        &canonical,
        &fs::canonicalize(base).map_err(|e| e.to_string())?,
    ) {
        return Err("Recovery folder resolves outside local app data".into());
    }
    Ok(canonical)
}
fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() < 100 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}
fn held_path(base: &Path, id: &str) -> Result<PathBuf, String> {
    if !valid_id(id) {
        return Err("Invalid recovery identifier".into());
    }
    Ok(base.join("files").join(format!("{id}.held")))
}
pub fn load() -> Result<Vec<Entry>, String> {
    let base = root()?;
    let path = base.join("entries.json");
    if !path.exists() {
        return Ok(vec![]);
    }
    let mut entries: Vec<Entry> =
        serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
            .map_err(|e| format!("Recovery journal is unreadable; original retained: {e}"))?;
    for e in &mut entries {
        if e.state == "Pending" {
            e.state = if held_path(&base, &e.id)?.is_file() {
                "Held"
            } else {
                "Not moved"
            }
            .into();
        }
    }
    Ok(entries)
}
pub fn save_json(path: &Path, value: &impl Serialize) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    {
        use std::io::Write;
        let mut file = fs::File::create(&tmp).map_err(|e| e.to_string())?;
        file.write_all(&bytes).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
    }
    if !path.exists() {
        return fs::rename(tmp, path).map_err(|e| e.to_string());
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn ReplaceFileW(
                old: *const u16,
                new: *const u16,
                backup: *const u16,
                flags: u32,
                exclude: *const std::ffi::c_void,
                reserved: *const std::ffi::c_void,
            ) -> i32;
        }
        let wide = |p: &Path| {
            p.as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect::<Vec<_>>()
        };
        let old = wide(path);
        let new = wide(&tmp);
        if unsafe {
            ReplaceFileW(
                old.as_ptr(),
                new.as_ptr(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                std::ptr::null(),
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(tmp, path).map_err(|e| e.to_string())
    }
}
fn save(entries: &[Entry]) -> Result<(), String> {
    save_json(&root()?.join("entries.json"), &entries)
}
fn allowed_original(entry: &Entry) -> bool {
    match entry.kind {
        Kind::Cleanup => cleanup::cleanup_scopes(true)
            .iter()
            .any(|(_, r, _)| *r == entry.original_root && cleanup::inside(&entry.file.path, r)),
        Kind::StartupFile => std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .and_then(|p| {
                fs::canonicalize(p.join(r"Microsoft\Windows\Start Menu\Programs\Startup")).ok()
            })
            .is_some_and(|r| r == entry.original_root && cleanup::inside(&entry.file.path, &r)),
        Kind::ThreatReview => std::env::var_os("USERPROFILE")
            .and_then(|p| fs::canonicalize(p).ok())
            .is_some_and(|r| r == entry.original_root && cleanup::inside(&entry.file.path, &r)),
    }
}
fn hold_one(
    file: Candidate,
    original_root: PathBuf,
    kind: Kind,
    entries: &mut Vec<Entry>,
    base: &Path,
) -> Result<(), String> {
    let id = format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_nanos()
    );
    let entry = Entry {
        id: id.clone(),
        original_root,
        file,
        kind,
        time: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        state: "Pending".into(),
    };
    if !allowed_original(&entry) || cleanup::inside(&entry.file.path, base) {
        return Err("File is outside the allowed review location".into());
    }
    let destination = held_path(base, &id)?;
    entries.push(entry);
    save(entries)?;
    let e = entries.last_mut().ok_or("Missing journal entry")?;
    match cleanup::move_checked(
        &e.original_root,
        &e.file,
        &destination,
        kind == Kind::Cleanup,
    ) {
        Ok(()) => e.state = "Held".into(),
        Err(error) => {
            e.state = "Not moved".into();
            save(entries)?;
            return Err(error);
        }
    }
    save(entries)
}
pub fn hold_cleanup(files: &[Candidate], stop: &AtomicBool) -> Result<HeldResult, String> {
    let base = root()?;
    let mut entries = load()?;
    let roots = cleanup::cleanup_scopes(true);
    let mut result = HeldResult::default();
    for file in files.iter().filter(|f| f.selected) {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let Some((_, root, days)) = roots
            .iter()
            .find(|(_, r, _)| cleanup::inside(&file.path, r))
        else {
            result.errors.push("Unapproved cleanup location".into());
            continue;
        };
        if !SystemTime::now()
            .duration_since(file.modified.max(file.created))
            .is_ok_and(|age| age.as_secs() >= days * 86400)
        {
            result
                .errors
                .push("Recently created or changed file skipped".into());
            continue;
        }
        match hold_one(
            file.clone(),
            root.clone(),
            Kind::Cleanup,
            &mut entries,
            &base,
        ) {
            Ok(()) => {
                result.count += 1;
                result.bytes += file.size;
            }
            Err(e) => {
                if result.errors.len() < 20 {
                    result.errors.push(format!("{}: {e}", file.path.display()));
                }
            }
        }
    }
    Ok(result)
}
pub fn hold_reviewed_file(path: &Path, kind: Kind) -> Result<(), String> {
    if kind == Kind::Cleanup {
        return Err("Cleanup requires a reviewed scan".into());
    }
    let m = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !cleanup::ordinary(&m) {
        return Err("Links are excluded".into());
    }
    let path = fs::canonicalize(path).map_err(|e| e.to_string())?;
    if std::env::current_exe()
        .ok()
        .is_some_and(|p| fs::canonicalize(p).ok() == Some(path.clone()))
    {
        return Err("The running application cannot hold itself".into());
    }
    let original_root = if kind == Kind::StartupFile {
        PathBuf::from(std::env::var_os("APPDATA").ok_or("APPDATA unavailable")?)
            .join(r"Microsoft\Windows\Start Menu\Programs\Startup")
    } else {
        PathBuf::from(std::env::var_os("USERPROFILE").ok_or("User profile unavailable")?)
    };
    let original_root = fs::canonicalize(original_root).map_err(|e| e.to_string())?;
    let file = cleanup::capture(&path)?;
    let base = root()?;
    let mut entries = load()?;
    hold_one(file, original_root, kind, &mut entries, &base)
}
pub fn restore(id: &str) -> Result<(), String> {
    let base = root()?;
    let mut entries = load()?;
    let entry = entries
        .iter_mut()
        .find(|e| e.id == id)
        .ok_or("Recovery item not found")?;
    if entry.state != "Held" || !allowed_original(entry) {
        return Err(
            "Recovery item is unavailable or its original location is no longer approved".into(),
        );
    }
    if entry.file.path.exists() {
        return Err("Original path already exists; nothing was overwritten".into());
    }
    let parent = fs::canonicalize(
        entry
            .file
            .path
            .parent()
            .ok_or("Missing original directory")?,
    )
    .map_err(
        |_| "Original folder no longer exists; keep the item held until that folder is available",
    )?;
    if parent != entry.original_root && !cleanup::inside(&parent, &entry.original_root) {
        return Err("Original folder resolves outside the approved location".into());
    }
    let mut held = entry.file.clone();
    held.path = held_path(&base, id)?;
    cleanup::move_checked(&base.join("files"), &held, &entry.file.path, false)?;
    entry.state = "Restored".into();
    save(&entries)
}
pub fn purge(id: &str) -> Result<(), String> {
    let base = root()?;
    let mut entries = load()?;
    let entry = entries
        .iter_mut()
        .find(|e| e.id == id)
        .ok_or("Recovery item not found")?;
    if entry.state != "Held" {
        return Err("Item is not held".into());
    }
    let mut file = entry.file.clone();
    file.path = held_path(&base, id)?;
    cleanup::erase_checked(&base.join("files"), &file)?;
    entry.state = "Permanently removed".into();
    save(&entries)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovery_ids_cannot_escape_the_store() {
        assert!(held_path(Path::new(r"C:\vault"), "../x").is_err());
        assert!(held_path(Path::new(r"C:\vault"), "x/y").is_err());
        assert!(held_path(Path::new(r"C:\vault"), "abc-123").is_ok());
    }
}
