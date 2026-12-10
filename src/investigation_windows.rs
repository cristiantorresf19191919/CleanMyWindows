use super::*;
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
};

fn drain(mut stream: impl Read, limit: usize) -> (Vec<u8>, bool) {
    let mut data = Vec::new();
    let mut truncated = false;
    let mut buffer = [0_u8; 8192];
    while let Ok(n) = stream.read(&mut buffer) {
        if n == 0 {
            break;
        }
        let remaining = limit.saturating_sub(data.len());
        if n > remaining {
            truncated = true;
        }
        data.extend_from_slice(&buffer[..n.min(remaining)]);
    }
    (data, truncated)
}
fn script(script: &str, input: &[u8], stop: &AtomicBool, timeout: u64) -> Result<Vec<u8>, String> {
    use std::os::windows::process::CommandExt;
    let system = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let exe =
        std::path::PathBuf::from(system).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let mut child = Command::new(exe)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        // PowerShell 7 may pass its incompatible built-in modules to Windows
        // PowerShell 5.1. Let the helper establish its own native module path.
        .env_remove("PSModulePath")
        .creation_flags(0x08000000 | 0x00004000)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Windows metadata helper could not start: {e}"))?;
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let out = std::thread::spawn(move || drain(stdout, 4 * 1024 * 1024));
    let err = std::thread::spawn(move || drain(stderr, 64 * 1024));
    if let Some(mut stdin) = child.stdin.take()
        && let Err(e) = stdin.write_all(input)
    {
        let _ = child.kill();
        let _ = child.wait();
        let _ = out.join();
        let _ = err.join();
        return Err(format!("Metadata request could not be written: {e}"));
    }
    let began = Instant::now();
    let mut interrupted = false;
    let exit = loop {
        if stop.load(Ordering::Relaxed) || began.elapsed() > Duration::from_secs(timeout) {
            interrupted = true;
            let _ = child.kill();
            break child.wait().ok();
        }
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(_) => {
                let _ = child.kill();
                break child.wait().ok();
            }
        }
    };
    let (bytes, truncated) = out.join().map_err(|_| "Metadata output reader stopped")?;
    let _ = err.join();
    if interrupted {
        return Err("Metadata collection cancelled or timed out; coverage is incomplete.".into());
    }
    if truncated {
        return Err("Metadata exceeded the 4 MiB output budget; coverage is incomplete.".into());
    }
    if !exit.is_some_and(|s| s.success()) {
        return Err("A Windows metadata query failed; no safe status is inferred.".into());
    }
    Ok(bytes)
}
pub(super) fn probe(stop: &AtomicBool) -> Result<Probe, String> {
    let bytes = script(include_str!("investigation_probe.ps1"), &[], stop, 35)?;
    serde_json::from_slice(&bytes)
        .map_err(|_| "Windows metadata output was incomplete or could not be parsed.".into())
}
pub(super) fn files(paths: &[String], stop: &AtomicBool) -> Result<Vec<FileEvidence>, String> {
    if paths.is_empty() {
        return Ok(vec![]);
    }
    let request =
        serde_json::to_vec(&serde_json::json!({"paths":paths})).map_err(|e| e.to_string())?;
    let bytes = script(include_str!("investigation_files.ps1"), &request, stop, 40)?;
    serde_json::from_slice(&bytes)
        .map_err(|_| "File provenance output was incomplete or could not be parsed.".into())
}
#[link(name = "user32")]
unsafe extern "system" {
    fn GetForegroundWindow() -> isize;
    fn GetWindowThreadProcessId(window: isize, pid: *mut u32) -> u32;
}
pub(super) fn foreground() -> u32 {
    let mut pid = 0;
    unsafe {
        GetWindowThreadProcessId(GetForegroundWindow(), &mut pid);
    };
    pid
}
#[repr(C)]
struct Power {
    ac: u8,
    battery_flag: u8,
    battery_percent: u8,
    reserved: u8,
    life: u32,
    full_life: u32,
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemPowerStatus(status: *mut Power) -> i32;
}
pub(super) fn ac_power() -> Option<bool> {
    let mut p = Power {
        ac: 255,
        battery_flag: 255,
        battery_percent: 255,
        reserved: 0,
        life: 0,
        full_life: 0,
    };
    if unsafe { GetSystemPowerStatus(&mut p) } == 0 {
        return None;
    }
    match p.ac {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}
#[repr(C)]
struct ProcessEntry {
    size: u32,
    usage: u32,
    pid: u32,
    heap: usize,
    module: u32,
    threads: u32,
    parent: u32,
    priority: i32,
    flags: u32,
    name: [u16; 260],
}
#[repr(C)]
#[derive(Default)]
struct FileTime {
    low: u32,
    high: u32,
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> isize;
    fn Process32FirstW(snapshot: isize, entry: *mut ProcessEntry) -> i32;
    fn Process32NextW(snapshot: isize, entry: *mut ProcessEntry) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
    fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    fn GetProcessTimes(
        process: isize,
        creation: *mut FileTime,
        exit: *mut FileTime,
        kernel: *mut FileTime,
        user: *mut FileTime,
    ) -> i32;
    fn GetExitCodeProcess(process: isize, code: *mut u32) -> i32;
    fn QueryFullProcessImageNameW(
        process: isize,
        flags: u32,
        path: *mut u16,
        size: *mut u32,
    ) -> i32;
}
struct NativeHandle(isize);
impl Drop for NativeHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0 as *mut std::ffi::c_void);
        }
    }
}
fn live_identity(pid: u32) -> Option<(u64, u64, String)> {
    let raw = unsafe { OpenProcess(0x1000, 0, pid) };
    if raw == 0 {
        return None;
    }
    let handle = NativeHandle(raw);
    let mut code = 0;
    if unsafe { GetExitCodeProcess(handle.0, &mut code) } == 0 || code != 259 {
        return None;
    }
    let (mut created, mut exited, mut kernel, mut user) = (
        FileTime::default(),
        FileTime::default(),
        FileTime::default(),
        FileTime::default(),
    );
    if unsafe { GetProcessTimes(handle.0, &mut created, &mut exited, &mut kernel, &mut user) } == 0
    {
        return None;
    }
    let ticks = (u64::from(created.high) << 32) | u64::from(created.low);
    let start = ticks.checked_sub(116_444_736_000_000_000)? / 10_000_000;
    let mut path = vec![0_u16; 32768];
    let mut length = path.len() as u32;
    let path = if unsafe { QueryFullProcessImageNameW(handle.0, 0, path.as_mut_ptr(), &mut length) }
        != 0
    {
        String::from_utf16_lossy(&path[..length as usize])
    } else {
        String::new()
    };
    Some((start, ticks, path))
}
/// Independent list comparison. A missing path or a denied handle is coverage
/// loss, not a hidden-process verdict. Stable creation times and repeated
/// snapshots guard against ordinary process churn and PID reuse.
pub(super) fn cross_check(
    system: &sysinfo::System,
) -> Result<(Vec<(u64, VisibilityFinding)>, usize), String> {
    let raw = unsafe { CreateToolhelp32Snapshot(2, 0) };
    if raw == 0 || raw == -1 {
        return Err(
            "Native process enumeration was unavailable; hidden-process visibility is limited."
                .into(),
        );
    }
    let snapshot = NativeHandle(raw);
    let mut entry: ProcessEntry = unsafe { std::mem::zeroed() };
    entry.size = std::mem::size_of::<ProcessEntry>() as u32;
    if unsafe { Process32FirstW(snapshot.0, &mut entry) } == 0 {
        return Err("Native process enumeration did not return a usable snapshot.".into());
    }
    let mut native = BTreeMap::new();
    loop {
        if entry.pid != 0 {
            let len = entry
                .name
                .iter()
                .position(|v| *v == 0)
                .unwrap_or(entry.name.len());
            native.insert(entry.pid, String::from_utf16_lossy(&entry.name[..len]));
        }
        if native.len() > 4096 {
            return Err("Native process snapshot exceeded its 4096-entry budget.".into());
        }
        if unsafe { Process32NextW(snapshot.0, &mut entry) } == 0 {
            break;
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "System clock is unavailable")?
        .as_secs();
    let mut candidates = vec![];
    let mut misses = 0;
    for (pid, name) in &native {
        if system.process(sysinfo::Pid::from_u32(*pid)).is_some() {
            continue;
        }
        if let Some((start, ticks, path)) = live_identity(*pid) {
            if now.saturating_sub(start) >= 5 {
                candidates.push((
                    ticks,
                    VisibilityFinding {
                        identity: Identity { pid: *pid, start },
                        name: name.clone(),
                        path,
                        source: "native_only".into(),
                        consecutive_snapshots: 0,
                        span_seconds: 0.,
                    },
                ));
            }
        } else {
            misses += 1;
        }
    }
    for (pid, process) in system
        .processes()
        .iter()
        .filter(|(pid, _)| pid.as_u32() != 0 && !native.contains_key(&pid.as_u32()))
    {
        if let Some((start, ticks, path)) = live_identity(pid.as_u32()) {
            if start == process.start_time() && now.saturating_sub(start) >= 5 {
                candidates.push((
                    ticks,
                    VisibilityFinding {
                        identity: Identity {
                            pid: pid.as_u32(),
                            start,
                        },
                        name: process.name().to_string_lossy().into_owned(),
                        path,
                        source: "telemetry_only".into(),
                        consecutive_snapshots: 0,
                        span_seconds: 0.,
                    },
                ));
            }
        } else {
            misses += 1;
        }
    }
    Ok((candidates, misses))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn multiple_file_paths_stay_separate_and_are_never_shell_commands() {
        let root = std::env::temp_dir().join(format!(
            "cmw-provenance-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let a = root.join("first '& literal.txt");
        let b = root.join("second.txt");
        std::fs::write(&a, b"first fixture").unwrap();
        std::fs::write(&b, b"second fixture").unwrap();
        let paths = vec![a.display().to_string(), b.display().to_string()];
        let result = files(&paths, &AtomicBool::new(false)).unwrap();
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].path, paths[0]);
        assert_eq!(result[1].path, paths[1]);
        for evidence in &result {
            assert_eq!(evidence.sha256.len(), 64, "{evidence:?}");
        }
        std::fs::remove_file(a).unwrap();
        std::fs::remove_file(b).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
}
