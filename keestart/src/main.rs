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
        // Runs at login via autostart — unwraps sealed secret, opens
        // private store, spawns KeePassXC, exits.
        // On macOS, ensure_ready() verifies code signing certs BEFORE
        // the login flow (SEP key requires valid signature).
        protector::ensure_ready(&args);
        run_login_open();
        std::process::exit(0);
    }

    // ── GUI mode ─────────────────────────────────────────────────────
    // Platform-specific prerequisite checks run BEFORE the GUI.
    // On macOS: certificate verification + auto-renew + re-exec into
    // signed .app bundle if needed. Must run on main thread (exec()).
    protector::ensure_ready(&args);

    // ── Load icon from embedded PNG (all platforms) ──────────────────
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

    // Construct the per-OS hardware-backed Protector backend via the
    // centralized factory (no platform-specific cfg here).
    let protector = protector::make_protector();

    // Run the one-shot handover flow: unwrap → open store → resolve active
    // entry → spawn keepassxc.
    match handover::open_active_entry(&*protector, &workdir) {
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
