#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
mod design;
mod views;
fn main() -> eframe::Result {
    let args: Vec<_> = std::env::args().collect();
    if args.iter().any(|a| a == "--investigate") {
        let value = |flag: &str| {
            args.iter()
                .position(|a| a == flag)
                .and_then(|i| args.get(i + 1))
        };
        let context = match value("--context").map(String::as_str) {
            Some("idle") => cleanmywindows::investigation::Context::Idle,
            Some("gaming") => cleanmywindows::investigation::Context::Gaming,
            _ => cleanmywindows::investigation::Context::General,
        };
        let options = cleanmywindows::investigation::Options {
            seconds: value("--seconds")
                .and_then(|v| v.parse().ok())
                .unwrap_or(60),
            context,
            scan_candidates: !args.iter().any(|a| a == "--no-defender"),
        };
        let stop = std::sync::atomic::AtomicBool::new(false);
        match cleanmywindows::investigation::run(options, &stop, |_| {}) {
            Ok(report) => {
                let saved = if let Some(path) = value("--output") {
                    cleanmywindows::vault::save_json(std::path::Path::new(path), &report)
                } else {
                    cleanmywindows::investigation::save(&report)
                };
                if let Err(e) = saved {
                    eprintln!("Could not save investigation: {e}");
                    std::process::exit(2);
                }
                println!(
                    "Observation complete: {}; mining indicators: {}; resource hotspots: {}; coverage warnings: {}",
                    report.completed,
                    report.mining_count(),
                    report.hotspot_count(),
                    report.errors.len()
                );
                if !report.completed {
                    std::process::exit(3);
                }
            }
            Err(e) => {
                eprintln!("Investigation could not complete: {e}");
                std::process::exit(2);
            }
        }
        return Ok(());
    }
    let Some(_instance) = single_instance() else {
        return Ok(());
    };
    eframe::run_native(
        "CleanMyWindows",
        eframe::NativeOptions {
            viewport: eframe::egui::ViewportBuilder::default()
                .with_title("CleanMyWindows")
                .with_icon(design::icon())
                .with_inner_size([1240., 740.])
                .with_min_inner_size([1060., 680.]),
            ..Default::default()
        },
        Box::new(|cc| Ok(Box::new(views::CleanApp::new(cc)))),
    )
}
#[cfg(windows)]
fn single_instance() -> Option<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    let path = cleanmywindows::vault::root()
        .ok()?
        .parent()?
        .join("app.lock");
    match std::fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .custom_flags(0x00200000)
        .open(path)
    {
        Ok(file) => Some(file),
        Err(_) => {
            #[link(name = "user32")]
            unsafe extern "system" {
                fn FindWindowW(class: *const u16, title: *const u16) -> *mut std::ffi::c_void;
                fn ShowWindow(window: *mut std::ffi::c_void, command: i32) -> i32;
                fn SetForegroundWindow(window: *mut std::ffi::c_void) -> i32;
            }
            let title: Vec<u16> = "CleanMyWindows".encode_utf16().chain(Some(0)).collect();
            unsafe {
                let window = FindWindowW(std::ptr::null(), title.as_ptr());
                if !window.is_null() {
                    ShowWindow(window, 9);
                    SetForegroundWindow(window);
                }
            }
            None
        }
    }
}
#[cfg(not(windows))]
fn single_instance() -> Option<()> {
    Some(())
}
