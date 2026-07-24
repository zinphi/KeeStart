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
/// Returns a transition request if the user unlocks the store or resets.
pub fn render_locked(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    error: &mut Option<String>,
    notifications: &mut Vec<Notification>,
    signing_note: &mut Option<String>,
) -> Option<super::Screen> {
    // If there's a signing note (code signing was just renewed), add it as a notification once.
    if let Some(note) = signing_note.take() {
        notifications.push(notify(NotificationKind::Success(note)));
    }
    let mut unlocked_main: Option<Box<MainScreen>> = None;
    let mut reset_to_initialize = false;

    ui.horizontal(|ui| {
        ui.label("\u{2022}");
        ui.label("A private store already exists. Authenticate to unlock it.");
        let btn = ui.button("Authenticate").on_hover_text(
            "Prompts for Windows Hello / Touch ID / TPM PIN to unlock the private store.",
        );
        if btn.clicked() {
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

    // Display inline error for key mismatch (needs special UI with Reset button).
    if let Some(err) = error {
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

    if reset_to_initialize {
        return Some(super::Screen::Initialize);
    }
    if let Some(main) = unlocked_main {
        return Some(super::Screen::Main(main));
    }
    None
}

/// Unlock the store by unwrapping the sealed secret and opening `store.kdbx`.
fn unlock(protector: &dyn Protector, workdir: &Workdir) -> Result<Box<MainScreen>, String> {
    let bytes = workdir.read_sealed_blob().map_err(|e| e.to_string())?;
    let sealed = SealedBlob::from_bytes(&bytes).map_err(|e| e.to_string())?;
    let master_secret = protector
        .unwrap(KEY_ID, &sealed)
        .map_err(|e| e.to_string())?;
    let password = master_secret_to_password(&master_secret);
    let mut file = std::fs::File::open(workdir.store_path()).map_err(|e| e.to_string())?;
    let store = Store::open(&mut file, &password).map_err(|e| e.to_string())?;
    Ok(Box::new(MainScreen::unlocked(UnlockedState {
        store,
        master_secret,
    })))
}
