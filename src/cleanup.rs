use std::{
    collections::VecDeque,
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};
pub const MIN_AGE: Duration = Duration::from_secs(7 * 86400);
const MAX_ENTRIES: usize = 100_000;
const MAX_CANDIDATES: usize = 20_000;
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Candidate {
    pub path: PathBuf,
    pub size: u64,
    pub modified: SystemTime,
    pub created: SystemTime,
    pub stamp: u64,
    pub created_stamp: u64,
    pub selected: bool,
}
#[derive(Default)]
pub struct Scan {
    pub root: PathBuf,
    pub files: Vec<Candidate>,
    pub visited: usize,
    pub skipped: usize,
    pub incomplete: bool,
}
#[derive(Default)]
pub struct CleanResult {
    pub removed: usize,
    pub bytes: u64,
    pub skipped: usize,
    pub errors: Vec<String>,
}
pub fn user_temp() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .ok_or("Windows did not provide a local app-data folder")?;
    let base = fs::canonicalize(base).map_err(|e| e.to_string())?;
    let temp = fs::canonicalize(base.join("Temp"))
        .map_err(|e| format!("User Temp is unavailable: {e}"))?;
    if !inside(&temp, &base) {
        return Err("Temp resolves outside the local user profile; cleanup is disabled".into());
    }
    Ok(temp)
}
pub fn inside(path: &Path, root: &Path) -> bool {
    fn normalized(p: &Path) -> String {
        p.to_string_lossy()
            .trim_start_matches(r"\\?\")
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase()
    }
    let p = normalized(path);
    let root = normalized(root);
    !root.is_empty() && p.starts_with(&(root + "\\"))
}
pub(crate) fn ordinary(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        !metadata.is_symlink() && metadata.file_attributes() & 0x400 == 0
    }
    #[cfg(not(windows))]
    {
        !metadata.is_symlink()
    }
}
fn stamp(metadata: &fs::Metadata) -> u64 {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.last_write_time()
    }
    #[cfg(not(windows))]
    {
        metadata
            .modified()
            .ok()
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos() as u64)
    }
}
fn creation(metadata: &fs::Metadata) -> Result<(SystemTime, u64), std::io::Error> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        Ok((metadata.created()?, metadata.creation_time()))
    }
    #[cfg(not(windows))]
    {
        Ok((metadata.modified()?, stamp(metadata)))
    }
}
pub fn scan_user(stop: Arc<AtomicBool>) -> Result<Scan, String> {
    scan_root(&user_temp()?, &stop)
}
pub fn capture(path: &Path) -> Result<Candidate, String> {
    let m = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !ordinary(&m) || !m.is_file() {
        return Err("Choose a regular file, not a link or directory".into());
    }
    let (created, created_stamp) = creation(&m).map_err(|e| e.to_string())?;
    Ok(Candidate {
        path: path.to_owned(),
        size: m.len(),
        modified: m.modified().map_err(|e| e.to_string())?,
        created,
        stamp: stamp(&m),
        created_stamp,
        selected: false,
    })
}
pub fn cleanup_scopes(browser_cache: bool) -> Vec<(String, PathBuf, u64)> {
    let Some(local) = std::env::var_os("LOCALAPPDATA") else {
        return vec![];
    };
    let local = PathBuf::from(local);
    let mut scopes = vec![
        ("Temporary files".into(), local.join("Temp"), 7),
        ("Crash dumps".into(), local.join("CrashDumps"), 30),
        (
            "Archived error reports".into(),
            local.join(r"Microsoft\Windows\WER\ReportArchive"),
            30,
        ),
    ];
    if browser_cache {
        for (name, base) in [
            ("Edge", local.join(r"Microsoft\Edge\User Data")),
            ("Chrome", local.join(r"Google\Chrome\User Data")),
        ] {
            if let Ok(profiles) = fs::read_dir(base) {
                for profile in profiles.flatten() {
                    if profile.file_name() == "Default"
                        || profile
                            .file_name()
                            .to_string_lossy()
                            .starts_with("Profile ")
                    {
                        for suffix in ["Cache", "Code Cache", "GPUCache"] {
                            scopes.push((
                                format!("{name} · {suffix}"),
                                profile.path().join(suffix),
                                7,
                            ));
                        }
                    }
                }
            }
        }
    }
    scopes
        .into_iter()
        .filter_map(|(name, path, days)| fs::canonicalize(path).ok().map(|p| (name, p, days)))
        .collect()
}
pub fn scan_scopes(browser_cache: bool, stop: &AtomicBool) -> Result<Scan, String> {
    let mut all = Scan {
        root: user_temp()?,
        ..Default::default()
    };
    for (_, root, days) in cleanup_scopes(browser_cache) {
        if stop.load(Ordering::Relaxed) {
            all.incomplete = true;
            break;
        }
        let scan = scan_root(&root, stop)?;
        all.visited += scan.visited;
        all.skipped += scan.skipped;
        all.incomplete |= scan.incomplete;
        all.files.extend(scan.files.into_iter().filter(|f| {
            SystemTime::now()
                .duration_since(f.modified.max(f.created))
                .is_ok_and(|age| age >= Duration::from_secs(days * 86400))
        }));
        if all.visited >= 100_000 || all.files.len() >= 20_000 {
            all.incomplete = true;
            all.files.truncate(20_000);
            break;
        }
    }
    all.files.sort_by_key(|f| std::cmp::Reverse(f.size));
    Ok(all)
}
pub fn scan_root(root: &Path, stop: &AtomicBool) -> Result<Scan, String> {
    let root = fs::canonicalize(root).map_err(|e| e.to_string())?;
    let mut scan = Scan {
        root: root.clone(),
        ..Default::default()
    };
    let mut dirs = VecDeque::from([(root, 0)]);
    let now = SystemTime::now();
    'walk: while let Some((dir, depth)) = dirs.pop_front() {
        if stop.load(Ordering::Relaxed) {
            scan.incomplete = true;
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            scan.skipped += 1;
            continue;
        };
        for entry in entries {
            if stop.load(Ordering::Relaxed)
                || scan.visited >= MAX_ENTRIES
                || scan.files.len() >= MAX_CANDIDATES
            {
                scan.incomplete = true;
                break 'walk;
            }
            scan.visited += 1;
            let Ok(entry) = entry else {
                scan.skipped += 1;
                continue;
            };
            let path = entry.path();
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                scan.skipped += 1;
                continue;
            };
            if !ordinary(&metadata) {
                scan.skipped += 1;
                continue;
            }
            if metadata.is_dir() {
                if depth < 16 {
                    dirs.push_back((path, depth + 1));
                } else {
                    scan.incomplete = true;
                }
            } else if metadata.is_file() && metadata.len() > 0 {
                let Ok(modified) = metadata.modified() else {
                    continue;
                };
                let Ok((created, created_stamp)) = creation(&metadata) else {
                    continue;
                };
                if now
                    .duration_since(modified.max(created))
                    .is_ok_and(|age| age >= MIN_AGE)
                {
                    scan.files.push(Candidate {
                        path,
                        size: metadata.len(),
                        modified,
                        created,
                        stamp: stamp(&metadata),
                        created_stamp,
                        selected: false,
                    });
                }
            }
        }
    }
    scan.files.sort_by_key(|f| std::cmp::Reverse(f.size));
    Ok(scan)
}
/// The UI passes only the reviewed scan; production roots are independently re-derived.
pub fn clean_user(scan: Scan, stop: Arc<AtomicBool>) -> Result<CleanResult, String> {
    let approved_root = user_temp()?;
    if !approved_root.eq(&scan.root) {
        return Err("The approved Temp directory changed; scan again".into());
    }
    Ok(clean_root(&approved_root, &scan.files, &stop))
}
pub fn clean_root(root: &Path, files: &[Candidate], stop: &AtomicBool) -> CleanResult {
    let mut result = CleanResult::default();
    for item in files.iter().filter(|c| c.selected) {
        if stop.load(Ordering::Relaxed) {
            result.skipped += 1;
            continue;
        }
        match delete_checked(root, item) {
            Ok(()) => {
                result.removed += 1;
                result.bytes = result.bytes.saturating_add(item.size);
            }
            Err(error) => {
                result.skipped += 1;
                if result.errors.len() < 20 {
                    result
                        .errors
                        .push(format!("{}: {error}", item.path.display()));
                }
            }
        }
    }
    result
}
fn delete_checked(root: &Path, item: &Candidate) -> Result<(), String> {
    operate_checked(root, item, None, true)
}
pub(crate) fn move_checked(
    root: &Path,
    item: &Candidate,
    target: &Path,
    old: bool,
) -> Result<(), String> {
    operate_checked(root, item, Some(target), old)
}
pub(crate) fn erase_checked(root: &Path, item: &Candidate) -> Result<(), String> {
    operate_checked(root, item, None, false)
}
#[cfg(windows)]
fn operate_checked(
    root: &Path,
    item: &Candidate,
    target: Option<&Path>,
    require_old: bool,
) -> Result<(), String> {
    use std::{ffi::c_void, os::windows::ffi::OsStrExt};
    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[repr(C)]
    #[derive(Default)]
    struct Information {
        attributes: u32,
        creation: FileTime,
        access: FileTime,
        write: FileTime,
        volume: u32,
        high: u32,
        low: u32,
        links: u32,
        index_high: u32,
        index_low: u32,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *const c_void,
            creation: u32,
            flags: u32,
            template: *mut c_void,
        ) -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn GetFileInformationByHandle(handle: *mut c_void, info: *mut c_void) -> i32;
        fn GetFinalPathNameByHandleW(
            handle: *mut c_void,
            path: *mut u16,
            len: u32,
            flags: u32,
        ) -> u32;
        fn SetFileInformationByHandle(
            handle: *mut c_void,
            class: i32,
            info: *const c_void,
            len: u32,
        ) -> i32;
    }
    struct Handle(*mut c_void);
    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    let root = fs::canonicalize(root).map_err(|e| e.to_string())?;
    if !inside(&item.path, &root) {
        return Err("Outside the reviewed directory".into());
    }
    if require_old
        && !SystemTime::now()
            .duration_since(item.modified.max(item.created))
            .is_ok_and(|d| d >= MIN_AGE)
    {
        return Err("File is too recent".into());
    }
    let name: Vec<_> = item.path.as_os_str().encode_wide().chain(Some(0)).collect();
    // Exclusive access skips open files. OPEN_REPARSE_POINT opens the link itself.
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
            0x00010000 | 0x80,
            0,
            std::ptr::null(),
            3,
            0x00200000,
            std::ptr::null_mut(),
        )
    };
    if raw == (-1_isize) as *mut c_void {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let handle = Handle(raw);
    let mut info = Information::default();
    if unsafe { GetFileInformationByHandle(handle.0, (&mut info as *mut Information).cast()) } == 0
    {
        return Err(std::io::Error::last_os_error().to_string());
    }
    if info.attributes & (0x400 | 0x10) != 0 || info.links != 1 {
        return Err("Links, directories and reparse points are excluded".into());
    }
    let size = (u64::from(info.high) << 32) | u64::from(info.low);
    let modified = (u64::from(info.write.high) << 32) | u64::from(info.write.low);
    let created = (u64::from(info.creation.high) << 32) | u64::from(info.creation.low);
    if size != item.size || modified != item.stamp || created != item.created_stamp {
        return Err("File changed since the scan; scan again".into());
    }
    let mut final_path = vec![0_u16; 32768];
    let len = unsafe {
        GetFinalPathNameByHandleW(
            handle.0,
            final_path.as_mut_ptr(),
            final_path.len() as u32,
            0,
        )
    } as usize;
    if len == 0 || len >= final_path.len() {
        return Err("Could not verify the final file location".into());
    }
    let final_path = PathBuf::from(String::from_utf16_lossy(&final_path[..len]));
    if !inside(&final_path, &root) {
        return Err("Final file location is outside the reviewed directory".into());
    }
    if let Some(target) = target {
        let parent = target.parent().ok_or("Missing destination folder")?;
        let parent = fs::canonicalize(parent).map_err(|e| e.to_string())?;
        let target = parent.join(target.file_name().ok_or("Missing filename")?);
        if target.exists() {
            return Err("Destination already exists; nothing was overwritten".into());
        }
        let name: Vec<u16> = target.as_os_str().encode_wide().collect();
        let bytes = 20 + name.len() * 2;
        let mut rename = vec![0_u64; bytes.div_ceil(8)];
        // x64 FILE_RENAME_INFO: flags@0, root handle@8, length@16, UTF-16 name@20.
        let buffer = unsafe {
            std::slice::from_raw_parts_mut(rename.as_mut_ptr().cast::<u8>(), rename.len() * 8)
        };
        buffer[16..20].copy_from_slice(&((name.len() * 2) as u32).to_le_bytes());
        for (index, c) in name.iter().enumerate() {
            buffer[20 + index * 2..22 + index * 2].copy_from_slice(&c.to_le_bytes());
        }
        if unsafe { SetFileInformationByHandle(handle.0, 3, rename.as_ptr().cast(), bytes as u32) }
            == 0
        {
            return Err(std::io::Error::last_os_error().to_string());
        }
        return Ok(());
    }
    let disposition = 1_u8; // FILE_DISPOSITION_INFO::DeleteFile is a Windows BOOLEAN.
    if unsafe { SetFileInformationByHandle(handle.0, 4, (&disposition as *const u8).cast(), 1) }
        == 0
    {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}
#[cfg(not(windows))]
fn operate_checked(
    _root: &Path,
    _item: &Candidate,
    _target: Option<&Path>,
    _old: bool,
) -> Result<(), String> {
    Err("Cleanup requires Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs::File, sync::atomic::AtomicU64};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn sandbox() -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "cleanmywindows-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        // Windows CI may expose TEMP with an 8.3 user-name alias. Production
        // scans use canonical roots, so fixtures must use the same path form.
        fs::canonicalize(p).unwrap()
    }
    fn old_file(path: &Path) {
        fs::write(path, b"test data").unwrap();
        let old = SystemTime::now() - Duration::from_secs(10 * 86400);
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(old))
            .unwrap();
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            #[repr(C)]
            struct FileTime {
                low: u32,
                high: u32,
            }
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn SetFileTime(
                    handle: *mut std::ffi::c_void,
                    created: *const FileTime,
                    accessed: *const FileTime,
                    modified: *const FileTime,
                ) -> i32;
            }
            let value = old
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
                / 100
                + 116_444_736_000_000_000_u128;
            let created = FileTime {
                low: value as u32,
                high: (value >> 32) as u32,
            };
            let file = File::options().write(true).open(path).unwrap();
            assert_ne!(
                unsafe {
                    SetFileTime(
                        file.as_raw_handle(),
                        &created,
                        std::ptr::null(),
                        std::ptr::null(),
                    )
                },
                0
            );
        }
    }
    #[cfg(windows)]
    #[test]
    fn newly_extracted_file_with_an_old_source_timestamp_is_excluded() {
        let dir = sandbox();
        let path = dir.join("fresh-installer.tmp");
        fs::write(&path, b"new installer with an old archive date").unwrap();
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_times(
                fs::FileTimes::new()
                    .set_modified(SystemTime::now() - Duration::from_secs(300 * 86400)),
            )
            .unwrap();
        let scan = scan_root(&dir, &AtomicBool::new(false)).unwrap();
        assert!(scan.files.is_empty());
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn directory_boundary_is_component_based() {
        assert!(inside(
            Path::new(r"C:\User\Temp\a.tmp"),
            Path::new(r"C:\User\Temp")
        ));
        assert!(!inside(
            Path::new(r"C:\User\Temporary\a.tmp"),
            Path::new(r"C:\User\Temp")
        ));
        assert!(!inside(
            Path::new(r"C:\User\Temp"),
            Path::new(r"C:\User\Temp")
        ));
    }
    #[test]
    fn scan_preserves_recent_files_and_defaults_to_unselected() {
        let dir = sandbox();
        let old = dir.join("old.tmp");
        let new = dir.join("new.tmp");
        old_file(&old);
        fs::write(&new, b"recent").unwrap();
        let scan = scan_root(&dir, &AtomicBool::new(false)).unwrap();
        assert_eq!(scan.files.len(), 1);
        assert!(!scan.files[0].selected);
        assert_eq!(scan.files[0].size, 9);
        fs::remove_file(old).unwrap();
        fs::remove_file(new).unwrap();
        fs::remove_dir(dir).unwrap();
    }
    #[cfg(windows)]
    #[test]
    fn deletion_rejects_changed_and_outside_files() {
        let dir = sandbox();
        let other = sandbox();
        let path = dir.join("old.tmp");
        old_file(&path);
        let mut scan = scan_root(&dir, &AtomicBool::new(false)).unwrap();
        scan.files[0].selected = true;
        fs::write(&path, b"changed").unwrap();
        let result = clean_root(&scan.root, &scan.files, &AtomicBool::new(false));
        assert_eq!(result.removed, 0);
        assert!(path.exists());
        let outside = other.join("old.tmp");
        old_file(&outside);
        let mut outside_scan = scan_root(&other, &AtomicBool::new(false)).unwrap();
        outside_scan.files[0].selected = true;
        let result = clean_root(&scan.root, &outside_scan.files, &AtomicBool::new(false));
        assert_eq!(result.removed, 0);
        assert!(outside.exists());
        fs::remove_file(path).unwrap();
        fs::remove_file(outside).unwrap();
        fs::remove_dir(dir).unwrap();
        fs::remove_dir(other).unwrap();
    }
    #[cfg(windows)]
    #[test]
    fn exclusive_delete_skips_locked_file_then_removes_reviewed_file() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = sandbox();
        let path = dir.join("old.tmp");
        old_file(&path);
        let mut scan = scan_root(&dir, &AtomicBool::new(false)).unwrap();
        scan.files[0].selected = true;
        let locked = File::options()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        assert_eq!(
            clean_root(&scan.root, &scan.files, &AtomicBool::new(false)).removed,
            0
        );
        drop(locked);
        assert_eq!(
            clean_root(&scan.root, &scan.files, &AtomicBool::new(false)).removed,
            1
        );
        assert!(!path.exists());
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn cancelled_scan_is_explicitly_partial() {
        let dir = sandbox();
        let scan = scan_root(&dir, &AtomicBool::new(true)).unwrap();
        assert!(scan.incomplete);
        fs::remove_dir(dir).unwrap();
    }
    #[cfg(windows)]
    #[test]
    fn held_files_can_be_restored_without_overwriting_an_existing_file() {
        let dir = sandbox();
        let held = dir.join("held");
        fs::create_dir(&held).unwrap();
        let original = dir.join("old.tmp");
        old_file(&original);
        let info = capture(&original).unwrap();
        let target = held.join("data.held");
        move_checked(&dir, &info, &target, true).unwrap();
        assert!(!original.exists());
        assert_eq!(fs::read(&target).unwrap(), b"test data");
        let mut restored = info.clone();
        restored.path = target.clone();
        fs::write(&original, b"keep me").unwrap();
        assert!(move_checked(&held, &restored, &original, false).is_err());
        assert_eq!(fs::read(&original).unwrap(), b"keep me");
        fs::remove_file(&original).unwrap();
        move_checked(&held, &restored, &original, false).unwrap();
        assert_eq!(fs::read(&original).unwrap(), b"test data");
        fs::remove_file(original).unwrap();
        fs::remove_dir(held).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
