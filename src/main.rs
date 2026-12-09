#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
mod views;
fn main() -> eframe::Result {
    let Some(_instance) = single_instance() else {
        return Ok(());
    };
    eframe::run_native(
        "CleanMyWindows",
        eframe::NativeOptions {
            viewport: eframe::egui::ViewportBuilder::default()
                .with_title("CleanMyWindows")
                .with_icon(icon())
                .with_inner_size([1240., 850.])
                .with_min_inner_size([1060., 720.]),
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
fn icon() -> eframe::egui::IconData {
    eframe::egui::IconData {
        rgba: include_bytes!("../assets/app.rgba").to_vec(),
        width: 64,
        height: 64,
    }
}
