//! Locked screen: existing store needs unlock.
//!
//! Shows the Auth section in orange (locked), an "Authenticate" button,
//! and handles unlock errors (including key mismatch detection with a
//! "Reset" option).

use eframe::egui;

use keestart_core::kdbx::Store;
use keestart_core::protector::{Protector, SealedBlob, KEY_ID};
use keestart_core::secret::master_secret_to_password;
use keestart_core::workdir::Workdir;

use crate::app::common::*;
use crate::app::unlocked::{MainScreen, UnlockedState};

/// Render the Locked screen content.
///
/// Shows an "Authenticate" button that triggers the OS authentication
/// prompt (Touch ID / Windows Hello / TPM PIN). On success, the sealed
/// master secret is unwrapped and the store is decrypted.
///
/// Also handles:
/// - **Signing notes**: one-shot notifications about code signing renewal
///   (shown once via `signing_note.take()`).
/// - **Key mismatch errors**: if the hardware-backed key changed (e.g. the
///   user reinstalled macOS), a "Reset" button appears to start fresh.
///
/// Returns a screen transition:
/// - `Screen::Main` when the store is successfully unlocked
/// - `Screen::Initialize` when the user resets to start fresh
pub fn render_locked(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    error: &mut Option<String>,
    notifications: &mut Vec<Notification>,
    signing_note: &mut Option<String>,
) -> Option<super::Screen> {
    // Show the one-shot signing notification if present (e.g. after auto-renew).
    // `.take()` clears it so it only appears once.
    if let Some(note) = signing_note.take() {
        notifications.push(notify(NotificationKind::Success(note)));
    }

    let mut unlocked_main: Option<Box<MainScreen>> = None;
    let mut reset_to_initialize = false;

    // ── Authenticate button row ──────────────────────────────────────
    ui.horizontal(|ui| {
        ui.label("\u{2022}");
        ui.label("A private store already exists. Authenticate to unlock it.");
        let btn = ui.button("Authenticate").on_hover_text(
            "Prompts for Windows Hello / Touch ID / TPM PIN to unlock the private store.",
        );
        if btn.clicked() {
            // The unlock function reads the sealed blob from disk, asks the
            // hardware-backed Protector to unwrap it, and opens the store.
            match unlock(protector, workdir) {
                Ok(main) => {
                    notifications.push(notify(NotificationKind::Success(
                        "Store unlocked".to_string(),
                    )));
                    unlocked_main = Some(main);
                }
                Err(e) => {
                    notifications.push(notify(NotificationKind::Error(format!(
                        "Unlock failed: {e}"
                    ))));
                }
            }
        }
    });

    // ── Key mismatch: the encrypted store can't be decrypted ─────────
    // This happens when the hardware-backed key changed (OS reinstall,
    // hardware change, or key deletion). The old sealed blob is useless.
    if let Some(err) = error {
        // Heuristic: check for known decryption failure signatures.
        let is_key_mismatch = err.contains("decrypt")
            || err.contains("aes-gcm")
            || err.contains("-69")
            || err.contains("AuthFailed");
        if is_key_mismatch {
            ui.colored_label(
                COLOR_WARNING,
                "Hardware key changed. The stored credentials \
                 cannot be decrypted. Reset and start fresh.",
            );
            ui.horizontal(|ui| {
                let reset_btn = ui
                    .button("Reset")
                    .on_hover_text("Delete the old store and key, then set up from scratch.");
                if reset_btn.clicked() {
                    // perform_reset_all removes the store, sealed blob, and protector key.
                    if let Err(e) = perform_reset_all(protector, workdir) {
                        notifications.push(notify(NotificationKind::Error(e)));
                    } else {
                        notifications.push(notify(NotificationKind::Success(
                            "Store reset. Set up again.".to_string(),
                        )));
                        reset_to_initialize = true;
                    }
                }
            });
        }
    }

    // ── Return the appropriate transition ────────────────────────────
    if reset_to_initialize {
        return Some(super::Screen::Initialize);
    }
    if let Some(main) = unlocked_main {
        return Some(super::Screen::Main(main));
    }
    None
}

/// Unlock the store by reading the sealed blob, asking the protector to
/// unwrap it, then decrypting and parsing `store.kdbx`.
///
/// Steps:
/// 1. Read the sealed blob from disk (`<workdir>/sealed.dat`).
/// 2. Parse it into a `SealedBlob` (backend tag + payload).
/// 3. Ask the hardware-backed protector to unwrap → master secret.
///    This triggers the OS auth prompt (Touch ID / Windows Hello / PIN).
/// 4. Derive the store password from the master secret (lowercase hex).
/// 5. Open and decrypt `store.kdbx` with that password.
/// 6. Return a fully-initialized `MainScreen` with the decrypted store.
fn unlock(protector: &dyn Protector, workdir: &Workdir) -> Result<Box<MainScreen>, String> {
    // ── Read + parse the sealed blob ────────────────────────────────
    let bytes = workdir.read_sealed_blob().map_err(|e| e.to_string())?;
    let sealed = SealedBlob::from_bytes(&bytes).map_err(|e| e.to_string())?;

    // ── Unwrap via hardware-backed auth (Touch ID / Hello / PIN) ────
    let master_secret = protector
        .unwrap(KEY_ID, &sealed)
        .map_err(|e| e.to_string())?;

    // ── Derive password + open store ──────────────────────────────
    let password = master_secret_to_password(&master_secret);
    let mut file = std::fs::File::open(workdir.store_path()).map_err(|e| e.to_string())?;
    let store = Store::open(&mut file, &password).map_err(|e| e.to_string())?;

    // ── Build a MainScreen from the unlocked state ────────────────
    Ok(Box::new(MainScreen::unlocked(UnlockedState {
        store,
        master_secret,
    })))
}
