//! `keestart`: the GUI/management application.
//!
//! The only binary that writes the working directory (see plan.md's
//! Architecture section). Manages main-DB entries, the active entry,
//! autostart, and reset (Phase 6 in `plan.md`).

#![forbid(unsafe_code)]

use eframe::egui;

mod app;
mod protector;

fn main() -> eframe::Result<()> {
    #[cfg(target_os = "macos")]
    reroute_to_signed_app_if_available();

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([560.0, 420.0])
            .with_min_inner_size([480.0, 360.0]),
        ..Default::default()
    };
    eframe::run_native(
        "KeeStart",
        native_options,
        Box::new(|_cc| Ok(Box::new(app::App::new()))),
    )
}

/// On macOS, if the current process is running from a bare (unsigned or
/// session-only) binary but a signed `.app` bundle with the required
/// provisioning profile exists in the same directory, automatically exec
/// the `.app` bundle's binary instead so the user always gets persistent
/// SEP key storage.
#[cfg(target_os = "macos")]
fn reroute_to_signed_app_if_available() {
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::Command;

    let Ok(exe) = std::env::current_exe() else {
        return;
    };

    // If we're already inside Contents/MacOS, we're running from the .app
    // bundle — nothing to do.
    if exe
        .ancestors()
        .any(|a| a.file_name().is_some_and(|n| n == "Contents"))
    {
        return;
    }

    let app = exe.parent().unwrap_or(Path::new(".")).join("keestart.app");
    let app_binary = app.join("Contents/MacOS/keestart");
    if !app_binary.is_file() {
        return;
    }

    // Quick check: does the bundle have the required entitlements?
    let has_entitlement = Command::new("codesign")
        .args(["-d", "--entitlements", "-"])
        .arg(&app)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("keychain-access-groups"))
        .unwrap_or(false);

    if has_entitlement {
        eprintln!("keestart: auto-rerouting to signed keestart.app");
        let err = Command::new(&app_binary)
            .args(std::env::args().skip(1))
            .exec();
        // exec() only returns on error
        eprintln!("keestart: could not exec keestart.app: {err}");
        std::process::exit(1);
    }
}
