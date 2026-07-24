//! `keestart`: the combined GUI/management application AND login launcher.
//!
//! Single binary with two modes:
//! - **Normal mode** (no args): egui/eframe GUI. The only mode that writes
//!   the working directory (see plan.md's Architecture section). Manages
//!   main-DB entries, the active entry, autostart, and reset.
//! - **`--open` mode**: GUI-less login launcher (replaces the former
//!   `keestart-open` binary). Unwraps the sealed secret, opens the private
//!   store, resolves the active entry, spawns ONE `keepassxc` process,
//!   then exits. Invoked by autostart with `--open` and no other arguments.

#![forbid(unsafe_code)]

use std::io::Write as _;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use keestart_core::handover;
use keestart_core::workdir::Workdir;

pub mod app;
mod protector;

#[cfg(target_os = "macos")]
mod macos_cert;

/// Application entry point.
///
/// Dispatches between two modes based on CLI arguments:
/// - `--open` flag → `run_login_open()` (login launcher, exits after spawning)
/// - No `--open` flag → `eframe::run_native()` (GUI)
fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();

    // ── Dispatch: --open mode vs GUI mode ────────────────────────────
    if args.iter().any(|a| a == "--open") {
        // --open mode: one-shot login launcher (non-interactive).
        // Runs `keestart --open` at login via autostart — unwraps the
        // sealed secret, opens the private store, spawns KeePassXC, exits.
        #[cfg(target_os = "macos")]
        {
            // On macOS, check certificate + auto-renew BEFORE running the
            // login flow. The SEP key requires a valid code signature.
            let cert_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                macos_cert::check_and_renew_if_needed(&args);
            }));
            if let Err(panic) = cert_result {
                eprintln!("keestart: certificate check panicked: {panic:?}");
            }
        }
        run_login_open();
        // run_login_open always exits (process::exit), but the compiler
        // doesn't know that.
        std::process::exit(0);
    }

    // ── GUI mode ─────────────────────────────────────────────────────
    #[cfg(target_os = "macos")]
    {
        // Certificate check runs BEFORE the GUI so we can re-exec into
        // the signed .app bundle if needed. Must run on the main thread
        // because exec() replaces the entire process.
        let cert_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            macos_cert::check_and_renew_if_needed(&args);
        }));
        if let Err(panic) = cert_result {
            eprintln!("keestart: certificate check panicked: {panic:?}");
        }
        // If we're running from a bare binary next to a signed .app,
        // exec the .app's binary instead.
        reroute_to_signed_app_if_available();
    }

    // ── Load icon from embedded PNG (all platforms) ──────────────────
    // `build.rs` copies a 512×512 PNG into keestart/ at compile time.
    let icon = load_app_icon();

    // ── Launch the egui/eframe GUI window ────────────────────────────
    let native_options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([560.0, 420.0])
            .with_min_inner_size([480.0, 360.0])
            .with_icon(icon),
        ..Default::default()
    };
    eframe::run_native(
        "KeeStart",
        native_options,
        Box::new(|_cc| Ok(Box::new(app::App::new()))),
    )
}

/// One-shot login launcher (see plan.md's `keestart --open` dataflow).
///
/// Replaces the former `keestart-open` binary. The entire flow is:
/// resolve workdir → construct per-OS Protector →
/// handover::open_active_entry (unwrap → open store → resolve active entry
/// → spawn keepassxc → exit).
///
/// Logs to both stderr and `<workdir>/login.log` (redacted).
/// Exits with code 0 on success, 1 on failure.
fn run_login_open() {
    // Resolve the tool-owned working directory (fails if no per-OS data dir).
    let workdir = match Workdir::resolve() {
        Ok(workdir) => workdir,
        Err(err) => {
            eprintln!("keestart: could not resolve working directory: {err}");
            std::process::exit(1);
        }
    };

    // Construct the per-OS hardware-backed Protector backend.
    #[cfg(target_os = "windows")]
    let protector = keestart_core::windows_hello::WindowsHelloProtector::new();
    #[cfg(target_os = "macos")]
    let protector = keestart_core::mac_secure_enclave::MacSecureEnclaveProtector::new();
    // Linux TPM2+PIN backend is not yet implemented — fail closed.
    #[cfg(all(unix, not(target_os = "macos"), not(target_os = "windows")))]
    let protector = {
        struct NoProtectorAvailable;
        impl Protector for NoProtectorAvailable {
            fn capability(&self) -> Result<(), keestart_core::protector::ProtectorError> {
                Err(keestart_core::protector::ProtectorError::Unavailable)
            }
            fn provision(&self, _: &str) -> Result<(), keestart_core::protector::ProtectorError> {
                Err(keestart_core::protector::ProtectorError::Unavailable)
            }
            fn wrap(
                &self,
                _: &str,
                _: &keestart_core::secret::MasterSecret,
            ) -> Result<
                keestart_core::protector::SealedBlob,
                keestart_core::protector::ProtectorError,
            > {
                Err(keestart_core::protector::ProtectorError::Unavailable)
            }
            fn unwrap(
                &self,
                _: &str,
                _: &keestart_core::protector::SealedBlob,
            ) -> Result<keestart_core::secret::MasterSecret, keestart_core::protector::ProtectorError>
            {
                Err(keestart_core::protector::ProtectorError::Unavailable)
            }
            fn delete(&self, _: &str) -> Result<(), keestart_core::protector::ProtectorError> {
                Err(keestart_core::protector::ProtectorError::Unavailable)
            }
        }
        NoProtectorAvailable
    };

    // Run the one-shot handover flow: unwrap → open store → resolve active
    // entry → spawn keepassxc.
    match handover::open_active_entry(&protector, &workdir) {
        Ok(()) => {
            log_status(&workdir, "opened active entry");
        }
        Err(err) => {
            log_status(&workdir, &format!("failed: {err}"));
            std::process::exit(1);
        }
    }
}

/// Append a redacted status line to `<workdir>/login.log`, and echo to stderr.
///
/// Never logs secrets (only human-readable status messages). The login.log
/// file is append-only and lives in the tool-owned working directory.
fn log_status(workdir: &Workdir, message: &str) {
    eprintln!("keestart: {message}");
    if !workdir.root().is_dir() {
        return;
    }
    // Timestamp in Unix epoch seconds for easy sorting and minimal overhead.
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(workdir.root().join("login.log"))
    {
        let _ = writeln!(file, "{timestamp} {message}");
    }
}

/// On macOS, if the current process is running from a bare (unsigned or
/// session-only) binary but a signed `.app` bundle with the required
/// provisioning profile exists in the same directory, automatically exec
/// the `.app` bundle's binary instead so the user always gets persistent
/// SEP key storage without manual .app launching.
///
/// The check avoids re-execing if we're already inside `Contents/MacOS`,
/// which would indicate we're already running from the .app bundle.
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

    // Look for keestart.app next to the bare binary's directory.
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
        // exec() replaces the current process — only returns on error.
        let err = Command::new(&app_binary)
            .args(std::env::args().skip(1))
            .exec();
        eprintln!("keestart: could not exec keestart.app: {err}");
        std::process::exit(1);
    }
    // No signed app bundle found — proceed with the current binary (session-only).
}

/// Load the app icon from the embedded KeeStartLogo.png.
///
/// Returns an [`Arc`]`<IconData>` suitable for eframe's
/// `ViewportBuilder::with_icon`, falling back to a 1×1 transparent
/// icon if the embedded PNG cannot be decoded.
fn load_app_icon() -> Arc<egui::IconData> {
    const PNG: &[u8] = std::include_bytes!("../KeeStartLogo.png");
    match image::load_from_memory(PNG) {
        Ok(img) => {
            let rgba = img.to_rgba8();
            let (width, height) = rgba.dimensions();
            Arc::new(egui::IconData {
                rgba: rgba.into_raw(),
                width,
                height,
            })
        }
        Err(e) => {
            eprintln!("keestart: failed to decode icon: {e}");
            Arc::new(egui::IconData {
                rgba: vec![0, 0, 0, 0],
                width: 1,
                height: 1,
            })
        }
    }
}
