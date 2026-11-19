//! `keestart`: the combined GUI/management application AND login launcher.
//!
//! Single binary with four modes:
//! - **Normal mode** (no args): egui/eframe GUI. The only mode that writes
//!   the working directory (see ARCHITECTURE.md's Architecture section). Manages
//!   main-DB entries, the active entry, autostart, and reset.
//! - **`--autostart` mode**: full GUI; on successful unlock, spawns ONE
//!   `keepassxc` process and exits. This is the universal auto-open mode used
//!   by autostart on all platforms — the window stays on top so the unlock
//!   prompt is never missed among other login windows.
//! - **`--open` mode**: non-interactive CLI login launcher (for manual/scripted
//!   use). Unwraps the sealed secret, opens the private store, resolves the
//!   active entry, spawns ONE `keepassxc` process, then exits. No window.
//! - **`--uninstall` mode**: full hardware + data reset, invoked by the
//!   per-platform uninstall scripts before they remove the binary.

#![forbid(unsafe_code)]
// Windows GUI subsystem: don't open a console window when launched from the
// Start Menu / Explorer. The --open login path logs to `login.log` (stderr
// has no console here, which is fine — it is meant to be quiet at login).
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use std::fs::File;
use std::io::Write as _;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use keestart_core::kdbx::Store;
use keestart_core::protector::SealedBlob;
use keestart_core::secret::master_secret_to_password;
use keestart_core::workdir::Workdir;

pub mod app;
mod platform;
mod protector;

#[cfg(target_os = "macos")]
mod macos_cert;

/// Application entry point.
///
/// Dispatches between four modes based on CLI arguments:
/// - `--open` flag → `run_login_open()` (non-interactive CLI login launcher)
/// - `--uninstall` flag → `run_uninstall()` (hardware + data reset)
/// - `--autostart` flag → full GUI, exits after unlock → spawn KeePassXC (all platforms)
/// - No flag → `eframe::run_native()` (GUI, normal management mode)
fn main() -> eframe::Result<()> {
    install_panic_hook();
    let args: Vec<String> = std::env::args().collect();

    // ── Dispatch: --open mode (non-interactive CLI) ──────────────────
    if args.iter().any(|a| a == "--open") {
        protector::ensure_ready(&args);
        // Self-heal: if the OS autostart entry still points at an old
        // location (the app was moved, or macOS re-exec'd into a signed
        // .app), re-register so login works. No GUI here — result is
        // logged to login.log by the open flow.
        reroute_autostart();
        run_login_open();
        std::process::exit(0);
    }

    // ── Dispatch: --uninstall mode (full hardware + data reset) ──────
    // Used by the per-platform uninstall scripts BEFORE they remove the
    // binary. Performs the same cleanup as the GUI's "Reset all":
    // deregister autostart, delete the hardware-backed Protector key
    // (TPM handle / Secure Enclave key / Windows Hello credential), and
    // remove the private store files. Has to run from the still-present
    // binary, which is why the scripts invoke it first.
    if args.iter().any(|a| a == "--uninstall") {
        protector::ensure_ready(&args);
        run_uninstall();
        std::process::exit(0);
    }

    // ── Autostart mode: GUI with auto-spawn on unlock (all platforms) ─
    let autostart_mode = args.iter().any(|a| a == "--autostart");

    // ── GUI mode ─────────────────────────────────────────────────────
    // Platform-specific prerequisite checks run BEFORE the GUI.
    // On macOS: certificate verification + auto-renew + re-exec into
    // signed .app bundle if needed. Must run on main thread (exec()).
    protector::ensure_ready(&args);

    // Self-heal: keep the OS autostart entry pointing at the current
    // executable. Runs after signing/reroute so the stored path is the
    // final (signed .app) path. If the entry was repaired, set a one-shot
    // env var that App::new() turns into a notification.
    if reroute_autostart() {
        std::env::set_var("KEESTART_AUTOSTART_HEALED", "1");
    }

    // ── Load icon from embedded PNG (all platforms) ──────────────────
    let icon = load_app_icon();

    // ── Launch the egui/eframe GUI window ────────────────────────────
    let mut viewport = eframe::egui::ViewportBuilder::default()
        .with_inner_size([560.0, 420.0])
        .with_min_inner_size([480.0, 360.0])
        .with_icon(icon);
    // In autostart mode the window stays on top so the user always sees the
    // Locked screen and can't miss the unlock prompt among other login windows.
    if autostart_mode {
        viewport = viewport.with_always_on_top();
    }
    let native_options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "KeeStart",
        native_options,
        Box::new(move |_cc| Ok(Box::new(app::App::new(autostart_mode)))),
    )
}

/// One-shot login launcher (see ARCHITECTURE.md's `keestart --open` dataflow).
///
/// Steps (each logged individually to `<workdir>/login.log`):
/// 1. resolve workdir
/// 2. construct per-OS Protector
/// 3. read + parse sealed blob
/// 4. unwrap master secret (Touch ID / Hello / PIN prompt)
/// 5. derive store password + decrypt `store.kdbx`
/// 6. resolve active entry from store
/// 7. resolve KeePassXC binary path
/// 8. read entry password from store
/// 9. spawn KeePassXC with `--pw-stdin`
/// 10. confirm KeePassXC process is actually alive (poll up to 3s)
///
/// Logs to both stderr and `<workdir>/login.log` (redacted).
/// Exits with code 0 on success, 1 on failure.
fn run_login_open() {
    // ── Step 1: Resolve the working directory ────────────────────
    let workdir = match Workdir::resolve() {
        Ok(workdir) => {
            log(&workdir, "keestart --open: workdir resolved");
            workdir
        }
        Err(err) => {
            eprintln!("keestart: could not resolve working directory: {err}");
            std::process::exit(1);
        }
    };

    // ── Step 2: Build the per-OS Protector ───────────────────────
    let protector = protector::make_protector();
    log(&workdir, "keestart --open: protector created");

    // ── Step 2b: Collect PIN on Linux (no-op on other platforms) ─
    protector::prompt_pin_for_login(&*protector);

    // ── Step 3: Read and parse the sealed blob from disk ─────────
    let sealed = match (|| -> Result<_, String> {
        let bytes = workdir
            .read_sealed_blob()
            .map_err(|e| format!("read sealed blob: {e}"))?;
        let sealed =
            SealedBlob::from_bytes(&bytes).map_err(|e| format!("parse sealed blob: {e}"))?;
        Ok(sealed)
    })() {
        Ok(s) => {
            log(&workdir, "keestart --open: sealed blob read and parsed");
            s
        }
        Err(err) => {
            log(&workdir, &format!("keestart --open: {err}"));
            std::process::exit(1);
        }
    };

    // ── Step 4: Unwrap master secret via hardware auth ───────────
    let master_secret = match protector.unwrap(keestart_core::protector::KEY_ID, &sealed) {
        Ok(ms) => {
            log(
                &workdir,
                "keestart --open: master secret unwrapped (Touch ID / Hello)",
            );
            ms
        }
        Err(err) => {
            log(&workdir, &format!("keestart --open: unwrap failed: {err}"));
            std::process::exit(1);
        }
    };

    // ── Step 5: Derive store password + open store.kdbx ──────────
    let store_password = master_secret_to_password(&master_secret);
    let store = match (|| -> Result<_, String> {
        let mut file =
            File::open(workdir.store_path()).map_err(|e| format!("open store.kdbx: {e}"))?;
        let store = Store::open(&mut file, &store_password)
            .map_err(|e| format!("decrypt store.kdbx: {e}"))?;
        Ok(store)
    })() {
        Ok(s) => {
            log(
                &workdir,
                "keestart --open: store.kdbx decrypted successfully",
            );
            s
        }
        Err(err) => {
            log(&workdir, &format!("keestart --open: {err}"));
            std::process::exit(1);
        }
    };

    // ── Step 6: Resolve active entry from store ──────────────────
    let active_id = match store.active_entry() {
        Some(id) => {
            log(&workdir, "keestart --open: active entry resolved");
            id
        }
        None => {
            log(&workdir, "keestart --open: no active entry configured");
            std::process::exit(1);
        }
    };
    let entry = match store.entries().find(|e| e.id == active_id) {
        Some(e) => e,
        None => {
            log(
                &workdir,
                "keestart --open: active entry ID not found in store",
            );
            std::process::exit(1);
        }
    };

    // Defense-in-depth: the store is HMAC-integrity-protected and only the GUI
    // (which validates absolute paths) writes it, but re-validate here so a
    // tampered/legacy store can never make us pass a relative path to spawn.
    if !entry.main_db_path.is_absolute() {
        log(
            &workdir,
            "keestart --open: active entry main-DB path is not absolute — refusing to spawn",
        );
        std::process::exit(1);
    }
    if let Some(keyfile) = &entry.keyfile_path {
        if !keyfile.is_absolute() {
            log(
                &workdir,
                "keestart --open: active entry keyfile path is not absolute — refusing to spawn",
            );
            std::process::exit(1);
        }
    }

    // ── Step 7: Resolve KeePassXC path from store settings ───────
    let keepassxc_path = match store.keepassxc_path() {
        Some(path) => {
            log(
                &workdir,
                &format!("keestart --open: keepassxc path: {}", path.display()),
            );
            path
        }
        None => {
            log(
                &workdir,
                "keestart --open: no keepassxc path configured in store",
            );
            std::process::exit(1);
        }
    };

    // ── Step 8: Read entry password from store ──────────────────
    let password = match store.entry_password(active_id) {
        Ok(pw) => {
            log(&workdir, "keestart --open: entry password read from store");
            pw
        }
        Err(err) => {
            log(
                &workdir,
                &format!("keestart --open: could not read entry password: {err}"),
            );
            std::process::exit(1);
        }
    };

    // ── Step 9: Spawn KeePassXC with --pw-stdin ─────────────────
    match keestart_core::keepassxc::spawn(
        &keepassxc_path,
        &entry.main_db_path,
        entry.keyfile_path.as_deref(),
        &password,
    ) {
        Ok(_child) => {
            log(
                &workdir,
                &format!(
                    "keestart --open: keepassxc spawned (db: {}) — checking process...",
                    entry.main_db_path.display()
                ),
            );

            // ── Step 10: Verify the process is actually running ────
            // KeePassXC may take a moment to initialize after spawn.
            // Retry up to 3 seconds (6 attempts × 500ms) to confirm
            // it's alive before we exit.
            let mut running = false;
            for attempt in 1..=6 {
                std::thread::sleep(std::time::Duration::from_millis(500));
                if let Some(pid) = keestart_core::keepassxc::is_running(&keepassxc_path) {
                    log(
                        &workdir,
                        &format!(
                            "keestart --open: keepassxc confirmed running (PID: {}, attempt {attempt}) — exiting",
                            pid
                        ),
                    );
                    running = true;
                    break;
                }
            }
            if !running {
                log(
                    &workdir,
                    "keestart --open: keepassxc process NOT found after 3s — spawn may have failed silently",
                );
                std::process::exit(1);
            }
        }
        Err(err) => {
            log(
                &workdir,
                &format!("keestart --open: keepassxc spawn failed: {err}"),
            );
            std::process::exit(1);
        }
    }
}

/// Perform a full uninstall-side reset (invoked by the per-platform uninstall
/// scripts BEFORE they remove the binary): deregister autostart, delete the
/// hardware-backed Protector key (TPM handle / Secure Enclave key / Windows
/// Hello credential), and remove the private store files.
///
/// Mirrors the GUI's "Reset all" path so uninstalling leaves no stale
/// hardware keys behind. All steps are best-effort — errors are logged to
/// stderr but never block the uninstall (and the exit code stays 0 so the
/// script continues to remove the binary).
fn run_uninstall() {
    let workdir = match Workdir::resolve() {
        Ok(w) => w,
        Err(e) => {
            eprintln!("keestart --uninstall: could not resolve working directory: {e}");
            return;
        }
    };
    let protector = protector::make_protector();

    // Deregister autostart.
    if let Err(e) = keestart_core::autostart::deregister() {
        eprintln!("keestart --uninstall: autostart deregister failed: {e}");
    } else {
        eprintln!("keestart --uninstall: autostart deregistered");
    }

    // Delete the hardware-backed Protector key (TPM/SEP/Hello credential).
    // Pass the sealed blob so backends that need it (e.g. Linux TPM reads
    // the base handle from the blob payload) can locate their key.
    let blob = workdir
        .read_sealed_blob()
        .ok()
        .and_then(|b| SealedBlob::from_bytes(&b).ok());
    if let Err(e) = protector.delete(keestart_core::protector::KEY_ID, blob.as_ref()) {
        eprintln!("keestart --uninstall: protector key deletion failed: {e}");
    } else {
        eprintln!("keestart --uninstall: hardware protector key deleted");
    }

    // Remove the private store files (best-effort).
    for p in [workdir.store_path(), workdir.sealed_blob_path()] {
        match std::fs::remove_file(&p) {
            Ok(()) => eprintln!("keestart --uninstall: removed {}", p.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("keestart --uninstall: already absent {}", p.display());
            }
            Err(e) => eprintln!(
                "keestart --uninstall: could not remove {}: {e}",
                p.display()
            ),
        }
    }
    eprintln!("keestart --uninstall: reset complete");
}

/// Self-heal the OS autostart entry so it points at the current executable.
///
/// Returns `true` if a stale entry was found at another path and re-registered
/// here. No-op (returns `false`) when autostart is not registered or already
/// points at the current binary.
fn reroute_autostart() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    matches!(
        keestart_core::autostart::auto_reroute(&exe),
        Ok(keestart_core::autostart::RerouteOutcome::ReRegistered)
    )
}

/// Append a timestamped line to stderr AND `<workdir>/login.log`.
///
/// Never logs secrets — only human-readable status messages and file paths.
/// The login.log file is append-only and lives in the tool-owned working
/// directory. On failure to write the file, the message is only echoed to
/// stderr (no crash — the function is best-effort).
fn log(workdir: &Workdir, message: &str) {
    eprintln!("keestart: {message}");

    // Timestamp in Unix epoch seconds for easy sorting and minimal overhead.
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    // Ensure the workdir exists before trying to write to it.
    if !workdir.root().is_dir() {
        return;
    }

    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(workdir.root().join("login.log"))
    {
        let _ = writeln!(file, "{timestamp} {message}");
    }
}

/// Install a panic hook that writes the panic message and backtrace to a
/// file. The Windows GUI-subsystem build has no console, so panics are
/// otherwise completely silent. This is a debugging aid.
fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // Write to a fixed, easy-to-find location.
        let path = std::env::var_os("LOCALAPPDATA")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("KeeStart")
            .join("panic.log");
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let backtrace = std::backtrace::Backtrace::force_capture();
        let msg = format!(
            "=== KeeStart panic at {} ===\n{info}\n\nBacktrace:\n{backtrace}\n",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        );
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            let _ = writeln!(f, "{msg}");
        }
        default_hook(info);
    }));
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
