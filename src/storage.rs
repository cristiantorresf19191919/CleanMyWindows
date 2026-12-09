use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::SystemTime,
};
#[derive(Clone)]
pub struct FileInfo {
    pub path: PathBuf,
    pub size: u64,
    pub modified: SystemTime,
}
#[derive(Clone)]
pub struct Bucket {
    pub name: String,
    pub path: PathBuf,
    pub bytes: u64,
    pub count: usize,
}
#[derive(Default, Clone)]
pub struct Analysis {
    pub root: PathBuf,
    pub total: u64,
    pub files: Vec<FileInfo>,
    pub folders: Vec<Bucket>,
    pub types: Vec<Bucket>,
    pub empty_folders: Vec<PathBuf>,
    pub skipped: usize,
    pub partial: bool,
}
#[derive(Clone)]
pub struct DuplicateGroup {
    pub size: u64,
    pub paths: Vec<PathBuf>,
}
#[derive(Default, Clone)]
pub struct Duplicates {
    pub groups: Vec<DuplicateGroup>,
    pub read_bytes: u64,
    pub skipped: usize,
    pub partial: bool,
}
pub fn downloads() -> PathBuf {
    PathBuf::from(std::env::var_os("USERPROFILE").unwrap_or_else(|| ".".into())).join("Downloads")
}
pub fn ordinary(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        !m.is_symlink() && m.file_attributes() & 0x400 == 0
    }
    #[cfg(not(windows))]
    {
        !m.is_symlink()
    }
}
pub fn analyze(root: &Path, stop: &AtomicBool) -> Result<Analysis, String> {
    let root = fs::canonicalize(root).map_err(|e| format!("Choose an accessible folder: {e}"))?;
    if !root.is_dir() {
        return Err("Storage analysis needs a folder".into());
    }
    let mut result = Analysis {
        root: root.clone(),
        ..Default::default()
    };
    let mut dirs = VecDeque::from([(root.clone(), 0)]);
    let mut visited = 0_usize;
    let mut folders = BTreeMap::<String, Bucket>::new();
    let mut types = BTreeMap::<String, Bucket>::new();
    'walk: while let Some((dir, depth)) = dirs.pop_front() {
        if stop.load(Ordering::Relaxed) {
            result.partial = true;
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            result.skipped += 1;
            continue;
        };
        let mut empty = true;
        for entry in entries {
            empty = false;
            if stop.load(Ordering::Relaxed) || visited >= 100_000 || result.files.len() >= 50_000 {
                result.partial = true;
                break 'walk;
            }
            visited += 1;
            let Ok(entry) = entry else {
                result.skipped += 1;
                continue;
            };
            let path = entry.path();
            let Ok(m) = fs::symlink_metadata(&path) else {
                result.skipped += 1;
                continue;
            };
            if !ordinary(&m) {
                result.skipped += 1;
                continue;
            }
            if m.is_dir() {
                if depth < 32 {
                    dirs.push_back((path, depth + 1));
                } else {
                    result.partial = true;
                }
                continue;
            }
            if !m.is_file() {
                continue;
            }
            let Ok(modified) = m.modified() else {
                result.skipped += 1;
                continue;
            };
            let relative = path.strip_prefix(&root).map_err(|e| e.to_string())?;
            let first = relative
                .components()
                .next()
                .map(|v| v.as_os_str().to_string_lossy().to_string())
                .unwrap_or_default();
            let nested = relative.components().count() > 1;
            let name = if nested {
                first.clone()
            } else {
                "Files in this folder".into()
            };
            let bucket = folders.entry(name.clone()).or_insert_with(|| Bucket {
                name,
                path: if nested {
                    root.join(first)
                } else {
                    root.clone()
                },
                bytes: 0,
                count: 0,
            });
            bucket.bytes = bucket.bytes.saturating_add(m.len());
            bucket.count += 1;
            let kind = path
                .extension()
                .map(|s| format!(".{}", s.to_string_lossy().to_lowercase()))
                .unwrap_or_else(|| "No extension".into());
            let bucket = types.entry(kind.clone()).or_insert_with(|| Bucket {
                name: kind,
                path: root.clone(),
                bytes: 0,
                count: 0,
            });
            bucket.bytes = bucket.bytes.saturating_add(m.len());
            bucket.count += 1;
            result.total = result.total.saturating_add(m.len());
            result.files.push(FileInfo {
                path,
                size: m.len(),
                modified,
            });
        }
        if empty && dir != root {
            result.empty_folders.push(dir);
        }
    }
    result.files.sort_by_key(|f| std::cmp::Reverse(f.size));
    result.folders = folders.into_values().collect();
    result.folders.sort_by_key(|f| std::cmp::Reverse(f.bytes));
    result.types = types.into_values().collect();
    result.types.sort_by_key(|f| std::cmp::Reverse(f.bytes));
    Ok(result)
}
fn digest(info: &FileInfo, stop: &AtomicBool) -> Result<blake3::Hash, String> {
    let mut options = fs::File::options();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1).custom_flags(0x00200000 | 0x08000000);
    }
    let mut file = options.open(&info.path).map_err(|e| e.to_string())?;
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    if !ordinary(&metadata)
        || metadata.len() != info.size
        || metadata.modified().ok() != Some(info.modified)
    {
        return Err("File changed or is a link".into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        #[repr(C)]
        #[derive(Default)]
        struct Info {
            attrs: u32,
            times: [u32; 6],
            volume: u32,
            size_high: u32,
            size_low: u32,
            links: u32,
            index_high: u32,
            index_low: u32,
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetFileInformationByHandle(
                handle: *mut std::ffi::c_void,
                info: *mut std::ffi::c_void,
            ) -> i32;
        }
        let mut i = Info::default();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), (&mut i as *mut Info).cast()) }
            == 0
            || i.links != 1
        {
            return Err("Hard-linked or unavailable file".into());
        }
    }
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0; 1024 * 1024];
    loop {
        if stop.load(Ordering::Relaxed) {
            return Err("Cancelled".into());
        }
        let n = file.read(&mut buffer).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    Ok(hasher.finalize())
}
pub fn duplicates(analysis: &Analysis, stop: &AtomicBool) -> Duplicates {
    let mut sizes = BTreeMap::<u64, Vec<&FileInfo>>::new();
    for f in &analysis.files {
        if f.size > 0 {
            sizes.entry(f.size).or_default().push(f);
        }
    }
    let mut result = Duplicates::default();
    let mut digests = BTreeMap::<(u64, String), Vec<PathBuf>>::new();
    for (size, files) in sizes.into_iter().filter(|(_, f)| f.len() > 1) {
        for f in files {
            if stop.load(Ordering::Relaxed)
                || result.read_bytes.saturating_add(size) > 8 * 1024_u64.pow(3)
            {
                result.partial = true;
                return finish_duplicates(result, digests);
            }
            if size > 2 * 1024_u64.pow(3) {
                result.skipped += 1;
                continue;
            }
            result.read_bytes += size;
            match digest(f, stop) {
                Ok(hash) => {
                    digests
                        .entry((size, hash.to_hex().to_string()))
                        .or_default()
                        .push(f.path.clone());
                }
                Err(_) => {
                    result.skipped += 1;
                }
            }
        }
    }
    result.partial = analysis.partial;
    finish_duplicates(result, digests)
}
fn finish_duplicates(
    mut result: Duplicates,
    groups: BTreeMap<(u64, String), Vec<PathBuf>>,
) -> Duplicates {
    result.groups = groups
        .into_iter()
        .filter(|(_, p)| p.len() > 1)
        .map(|((size, _), paths)| DuplicateGroup { size, paths })
        .collect();
    result.groups.sort_by_key(|g| {
        std::cmp::Reverse(
            g.size
                .saturating_mul(g.paths.len().saturating_sub(1) as u64),
        )
    });
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn content_comparison_checks_content_not_just_name_or_size() {
        let root = std::env::temp_dir().join(format!("cmw-storage-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        for (name, data) in [("a", b"same"), ("b", b"same"), ("c", b"diff")] {
            fs::write(root.join(name), data).unwrap();
        }
        let scan = analyze(&root, &AtomicBool::new(false)).unwrap();
        let result = duplicates(&scan, &AtomicBool::new(false));
        assert_eq!(result.groups.len(), 1);
        assert_eq!(result.groups[0].paths.len(), 2);
        for name in ["a", "b", "c"] {
            fs::remove_file(root.join(name)).unwrap();
        }
        fs::remove_dir(root).unwrap();
    }
    #[test]
    fn cancelled_analysis_is_partial() {
        let root = std::env::temp_dir().join(format!("cmw-cancel-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("x"), b"x").unwrap();
        let scan = analyze(&root, &AtomicBool::new(true)).unwrap();
        assert!(scan.partial);
        fs::remove_file(root.join("x")).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
