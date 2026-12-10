//! Defender integration is read-only except for the explicitly requested, no-remediation scan.
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct SecurityStatus {
    pub antivirus: Option<bool>,
    pub realtime: Option<bool>,
    pub signatures_age: Option<u64>,
    pub mode: String,
    pub providers: Vec<String>,
    pub firewalls: Vec<Firewall>,
    pub errors: Vec<String>,
    pub services: Vec<BackgroundEntry>,
    pub tasks: Vec<BackgroundEntry>,
}
#[derive(Clone, Default, Deserialize, Serialize)]
pub struct BackgroundEntry {
    pub name: String,
    pub state: String,
    pub command: String,
}
#[derive(Clone, Default, Deserialize, Serialize)]
pub struct Firewall {
    pub name: String,
    pub enabled: bool,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    NoDetectionsReported,
    ReviewRequired,
    Incomplete,
}
#[derive(Clone)]
pub struct ThreatReport {
    pub target: PathBuf,
    pub verdict: Verdict,
    pub exit_code: Option<i32>,
    pub output: String,
    pub seconds: f32,
    pub cancelled: bool,
}
pub fn scan_args(target: &Path) -> Vec<std::ffi::OsString> {
    vec![
        "-Scan".into(),
        "-ScanType".into(),
        "3".into(),
        "-File".into(),
        target.as_os_str().to_owned(),
        "-DisableRemediation".into(),
        "-CpuThrottling".into(),
    ]
}
pub fn verdict(exit: Option<i32>, cancelled: bool) -> Verdict {
    if cancelled {
        Verdict::Incomplete
    } else {
        match exit {
            Some(0) => Verdict::NoDetectionsReported,
            Some(2) => Verdict::ReviewRequired,
            _ => Verdict::Incomplete,
        }
    }
}
pub fn engine() -> Result<PathBuf, String> {
    let root =
        PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into()))
            .join(r"Microsoft\Windows Defender\Platform");
    let mut versions: Vec<_> = std::fs::read_dir(&root)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(|c: char| c.is_ascii_digit())
        })
        .map(|e| e.path())
        .collect();
    versions.sort();
    for path in versions.into_iter().rev() {
        let file = path.join("MpCmdRun.exe");
        if file.is_file() {
            return Ok(file);
        }
    }
    let file = PathBuf::from(
        std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into()),
    )
    .join(r"Windows Defender\MpCmdRun.exe");
    if file.is_file() {
        Ok(file)
    } else {
        Err("Microsoft Defender's scan engine was not found. No alternative scanner was silently substituted.".into())
    }
}
fn command(program: &Path) -> Command {
    let mut c = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x08000000 | 0x00004000);
    }
    c
}
fn bounded_read(mut input: impl Read) -> String {
    let mut output = Vec::new();
    let mut chunk = [0; 8192];
    while let Ok(n) = input.read(&mut chunk) {
        if n == 0 {
            break;
        }
        let space = (256 * 1024_usize).saturating_sub(output.len());
        output.extend_from_slice(&chunk[..n.min(space)]);
    }
    if output.starts_with(&[0xff, 0xfe]) {
        let chars: Vec<_> = output[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect();
        String::from_utf16_lossy(&chars)
    } else {
        String::from_utf8_lossy(&output).replace('\0', "")
    }
}
fn run(
    mut command: Command,
    cancel: &AtomicBool,
    timeout: Duration,
) -> Result<(Option<i32>, String, bool), String> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let stdout = child.stdout.take().ok_or("Scanner output is unavailable")?;
    let stderr = child
        .stderr
        .take()
        .ok_or("Scanner error output is unavailable")?;
    let out = thread::spawn(move || bounded_read(stdout));
    let err = thread::spawn(move || bounded_read(stderr));
    let start = Instant::now();
    let mut cancelled = false;
    let status = loop {
        if cancel.load(Ordering::Relaxed) || start.elapsed() > timeout {
            cancelled = true;
            let _ = child.kill();
            break child.wait().map_err(|e| e.to_string())?;
        }
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        thread::sleep(Duration::from_millis(150));
    };
    let output = format!(
        "{}\n{}",
        out.join().unwrap_or_default(),
        err.join().unwrap_or_default()
    );
    Ok((status.code(), output, cancelled))
}
pub fn scan(target: &Path, stop: Arc<AtomicBool>) -> Result<ThreatReport, String> {
    scan_bounded(target, &stop, Duration::from_secs(45 * 60))
}
pub fn scan_bounded(
    target: &Path,
    stop: &AtomicBool,
    timeout: Duration,
) -> Result<ThreatReport, String> {
    let target = std::fs::canonicalize(target)
        .map_err(|e| format!("Choose an existing file or folder: {e}"))?;
    let start = Instant::now();
    let mut c = command(&engine()?);
    c.args(scan_args(&target));
    let (exit_code, output, cancelled) = run(c, stop, timeout)?;
    Ok(ThreatReport {
        verdict: verdict(exit_code, cancelled),
        target,
        exit_code,
        output,
        seconds: start.elapsed().as_secs_f32(),
        cancelled,
    })
}
pub fn status(stop: &AtomicBool) -> Result<SecurityStatus, String> {
    let powershell =
        PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()))
            .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let script = r#"
$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$r=@{antivirus=$null;realtime=$null;signatures_age=$null;mode='';providers=@();firewalls=@();services=@();tasks=@();errors=@()}
try {$d=Get-MpComputerStatus; $r.antivirus=[bool]$d.AntivirusEnabled;$r.realtime=[bool]$d.RealTimeProtectionEnabled;$r.signatures_age=[long]$d.AntivirusSignatureAge;$r.mode=[string]$d.AMRunningMode} catch {$r.errors+=('Defender status: '+$_.Exception.Message)}
try {$r.providers=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | ForEach-Object {[string]$_.displayName})} catch {$r.errors+=('Provider inventory: '+$_.Exception.Message)}
try {$r.firewalls=@(Get-NetFirewallProfile | ForEach-Object {@{name=[string]$_.Name;enabled=($_.Enabled -eq 1)}})} catch {$r.errors+=('Firewall status: '+$_.Exception.Message)}
try {$r.services=@(Get-CimInstance Win32_Service -Filter "StartMode='Auto'" | Sort-Object DisplayName | Select-Object -First 200 | ForEach-Object {@{name=[string]$_.DisplayName;state=[string]$_.State;command=[string]$_.PathName}})} catch {$r.errors+=('Automatic services: '+$_.Exception.Message)}
try {$r.tasks=@(Get-ScheduledTask | Where-Object {$_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled'} | Select-Object -First 200 | ForEach-Object {@{name=([string]$_.TaskPath+[string]$_.TaskName);state=[string]$_.State;command=([string]($_.Actions.Execute -join '; '))}})} catch {$r.errors+=('Scheduled tasks: '+$_.Exception.Message)}
$r | ConvertTo-Json -Depth 4 -Compress
"#;
    let mut c = command(&powershell);
    c.env_remove("PSModulePath");
    c.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    let (code, output, cancelled) = run(c, stop, Duration::from_secs(30))?;
    if cancelled {
        return Err("Security status check was cancelled or timed out".into());
    }
    if code != Some(0) {
        return Err(format!(
            "Security status unavailable: {}",
            output.chars().take(1000).collect::<String>()
        ));
    }
    serde_json::from_str(output.trim_start_matches('\u{feff}').trim())
        .map_err(|e| format!("Could not read Windows security status: {e}"))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scan_is_always_custom_and_no_remediation() {
        let a = scan_args(Path::new(r"C:\Users\test\a & b"));
        assert_eq!(a[2], "3");
        assert!(a.contains(&"-DisableRemediation".into()));
        assert_eq!(a[4], r"C:\Users\test\a & b");
        assert!(!a.contains(&"-Remove".into()));
    }
    #[test]
    fn scan_errors_are_not_reported_as_clean_or_as_confirmed_malware() {
        assert_eq!(verdict(Some(2), false), Verdict::ReviewRequired);
        assert_eq!(verdict(Some(5), false), Verdict::Incomplete);
        assert_eq!(verdict(Some(0), true), Verdict::Incomplete);
    }
}
