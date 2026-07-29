//! Locked screen: existing store needs unlock.
//!
//! Shows the Auth section in orange (locked) with an "Authenticate" button
//! rendered inline in the auth row by `mod.rs`. Handles unlock errors and
//! key mismatch detection ("Reset" option).

use eframe::egui;

use keestart_core::kdbx::Store;
use keestart_core::protector::{Protector, SealedBlob, KEY_ID};
use keestart_core::secret::master_secret_to_password;
use keestart_core::workdir::Workdir;

use crate::app::common::*;
use crate::app::unlocked::{MainScreen, UnlockedState};

/// Attempt unlock.
pub fn unlock(protector: &dyn Protector, workdir: &Workdir) -> Result<Box<MainScreen>, String> {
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

/// Render the key-mismatch / reset section below the auth row.
pub fn render_key_mismatch(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    error: &mut Option<String>,
    notifications: &mut Vec<Notification>,
) -> bool {
    let mut reset = false;
    if let Some(err) = error {
        let is_key_mismatch = err.contains("decrypt")
            || err.contains("aes-gcm")
            || err.contains("-69")
            || err.contains("AuthFailed")
            || err.contains("lockout")
            || err.contains("integrity");
        if is_key_mismatch {
            ui.colored_label(
                COLOR_WARNING,
                "Hardware key changed. The stored credentials \
                 cannot be decrypted. Reset and start fresh.",
            );
            ui.horizontal(|ui| {
                if ui
                    .button("Reset")
                    .on_hover_text("Delete the old store and key, then set up from scratch.")
                    .clicked()
                {
                    if let Err(e) = perform_reset_all(protector, workdir) {
                        notifications.push(notify(NotificationKind::Error(e)));
                    } else {
                        notifications.push(notify(NotificationKind::Success(
                            "Store reset. Set up again.".to_string(),
                        )));
                        reset = true;
                    }
                }
            });
        }
    }
    reset
}
