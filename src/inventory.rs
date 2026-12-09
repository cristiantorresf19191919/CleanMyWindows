use crate::model::{InstalledApp, Inventory, Startup};
#[cfg(windows)]
pub fn collect() -> Inventory {
    use winreg::{RegKey, enums::*};
    let mut result = Inventory::default();
    let startup_key = r"Software\Microsoft\Windows\CurrentVersion\Run";
    for (hive, label, flags) in [
        (HKEY_CURRENT_USER, "Your account", KEY_WOW64_64KEY),
        (HKEY_LOCAL_MACHINE, "All users · 64-bit", KEY_WOW64_64KEY),
        (HKEY_LOCAL_MACHINE, "All users · 32-bit", KEY_WOW64_32KEY),
    ] {
        let parent = RegKey::predef(hive);
        if let Ok(run) = parent.open_subkey_with_flags(startup_key, KEY_READ | flags) {
            let approved = parent
                .open_subkey_with_flags(
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                    KEY_READ | flags,
                )
                .ok();
            for (name, _) in run.enum_values().flatten() {
                let command: String = run.get_value(&name).unwrap_or_default();
                if command.is_empty() {
                    continue;
                }
                let state = approved
                    .as_ref()
                    .and_then(|key| key.get_raw_value(&name).ok())
                    .and_then(|v| match v.bytes.first() {
                        Some(2 | 6) => Some(true),
                        Some(3 | 7) => Some(false),
                        _ => None,
                    });
                result.startup.push(Startup {
                    name,
                    command,
                    source: label.into(),
                    enabled: state,
                });
            }
        }
        if let Ok(apps) = parent.open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_READ | flags,
        ) {
            for key in apps.enum_keys().flatten() {
                let Ok(key) = apps.open_subkey_with_flags(key, KEY_READ | flags) else {
                    continue;
                };
                if key.get_value::<u32, _>("SystemComponent").unwrap_or(0) == 1 {
                    continue;
                }
                let name: String = key.get_value("DisplayName").unwrap_or_default();
                if name.is_empty() {
                    continue;
                }
                result.apps.push(InstalledApp {
                    name,
                    publisher: key.get_value("Publisher").unwrap_or_default(),
                    version: key.get_value("DisplayVersion").unwrap_or_default(),
                    size: key
                        .get_value::<u32, _>("EstimatedSize")
                        .ok()
                        .map(|v| v as u64 * 1024),
                });
            }
        }
    }
    if let Some(roaming) = std::env::var_os("APPDATA") {
        let folder = std::path::PathBuf::from(roaming)
            .join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        if let Ok(entries) = std::fs::read_dir(folder) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("lnk") || e.eq_ignore_ascii_case("url"))
                {
                    result.startup.push(Startup {
                        name: path
                            .file_stem()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned(),
                        command: path.display().to_string(),
                        source: "Your Startup folder".into(),
                        enabled: None,
                    });
                }
            }
        }
    }
    result.startup.sort_by_key(|e| e.name.to_lowercase());
    result.apps.sort_by_key(|e| e.name.to_lowercase());
    result
        .apps
        .dedup_by(|a, b| a.name.eq_ignore_ascii_case(&b.name) && a.version == b.version);
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    result.restart_pending = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
    ]
    .iter()
    .any(|p| {
        machine
            .open_subkey_with_flags(p, KEY_READ | KEY_WOW64_64KEY)
            .is_ok()
    });
    result.warnings.push("Desktop app registry entries only; Microsoft Store apps and portable apps may be absent. Reported app sizes are estimates.".into());
    result.warnings.push("Startup approval status can be unavailable. Use Windows Startup settings for the authoritative enabled state and impact.".into());
    result
}
#[cfg(not(windows))]
pub fn collect() -> Inventory {
    Inventory::default()
}

#[derive(Clone, Copy)]
pub enum Tool {
    Storage,
    Startup,
    Apps,
    Update,
    Reliability,
    TaskManager,
    Drives,
    Security,
    Services,
    Tasks,
}
pub fn open(tool: Tool) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::{ffi::c_void, os::windows::ffi::OsStrExt};
        #[link(name = "shell32")]
        unsafe extern "system" {
            fn ShellExecuteW(
                window: *mut c_void,
                operation: *const u16,
                file: *const u16,
                parameters: *const u16,
                directory: *const u16,
                show: i32,
            ) -> isize;
        }
        let (target, args) = match tool {
            Tool::Storage => ("ms-settings:storagesense".into(), None),
            Tool::Startup => ("ms-settings:startupapps".into(), None),
            Tool::Apps => ("ms-settings:appsfeatures".into(), None),
            Tool::Update => ("ms-settings:windowsupdate".into(), None),
            Tool::TaskManager => (system_exe("Taskmgr.exe"), None),
            Tool::Reliability => (system_exe("perfmon.exe"), Some("/rel")),
            Tool::Drives => (system_exe("dfrgui.exe"), None),
            Tool::Security => ("windowsdefender:".into(), None),
            Tool::Services => (system_exe("services.msc"), None),
            Tool::Tasks => (system_exe("taskschd.msc"), None),
        };
        let wide = |s: &std::ffi::OsStr| s.encode_wide().chain(Some(0)).collect::<Vec<_>>();
        let file = wide(std::ffi::OsStr::new(&target));
        let operation = wide(std::ffi::OsStr::new("open"));
        let parameters = args.map(|s| wide(std::ffi::OsStr::new(s)));
        let status = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                operation.as_ptr(),
                file.as_ptr(),
                parameters.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
                std::ptr::null(),
                1,
            )
        };
        if status <= 32 {
            Err(format!("Windows could not open the tool (code {status})"))
        } else {
            Ok(())
        }
    }
    #[cfg(not(windows))]
    {
        let _ = tool;
        Err("Requires Windows".into())
    }
}
#[cfg(windows)]
fn system_exe(file: &str) -> String {
    std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()))
        .join("System32")
        .join(file)
        .display()
        .to_string()
}
pub fn reveal(path: &std::path::Path) -> Result<(), String> {
    let path = std::fs::canonicalize(path).map_err(|e| e.to_string())?;
    let mut command = std::process::Command::new(system_exe("explorer.exe"));
    if path.is_file() {
        command.arg("/select,");
    }
    command.arg(path);
    command.spawn().map_err(|e| e.to_string())?;
    Ok(())
}
#[cfg(windows)]
pub fn browse(folder: bool) -> Result<Option<std::path::PathBuf>, String> {
    use windows::{
        Win32::{
            Foundation::HWND,
            System::Com::{
                CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
                CoTaskMemFree, CoUninitialize,
            },
            UI::Shell::{
                FOS_FORCEFILESYSTEM, FOS_PICKFOLDERS, FileOpenDialog, IFileOpenDialog,
                SIGDN_FILESYSPATH,
            },
        },
        core::w,
    };
    unsafe {
        let initialized = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
        struct Guard(bool);
        impl Drop for Guard {
            fn drop(&mut self) {
                if self.0 {
                    unsafe {
                        CoUninitialize();
                    }
                }
            }
        }
        let _guard = Guard(initialized);
        let dialog: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| e.to_string())?;
        let mut options = dialog.GetOptions().map_err(|e| e.to_string())? | FOS_FORCEFILESYSTEM;
        if folder {
            options |= FOS_PICKFOLDERS;
        }
        dialog.SetOptions(options).map_err(|e| e.to_string())?;
        dialog
            .SetTitle(if folder {
                w!("Choose a folder to review")
            } else {
                w!("Choose a file to review")
            })
            .map_err(|e| e.to_string())?;
        if let Err(e) = dialog.Show(HWND(std::ptr::null_mut())) {
            if e.code().0 as u32 == 0x800704c7 {
                return Ok(None);
            }
            return Err(e.to_string());
        }
        let item = dialog.GetResult().map_err(|e| e.to_string())?;
        let text = item
            .GetDisplayName(SIGDN_FILESYSPATH)
            .map_err(|e| e.to_string())?;
        let result = text.to_string().map_err(|e| e.to_string());
        CoTaskMemFree(Some(text.0.cast()));
        Ok(Some(result?.into()))
    }
}
#[cfg(not(windows))]
pub fn browse(_folder: bool) -> Result<Option<std::path::PathBuf>, String> {
    Ok(None)
}
