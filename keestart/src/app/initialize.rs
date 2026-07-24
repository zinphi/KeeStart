//! Initialize screen: guided two-step first-run setup.
//!
//! Step [1]: Create a hardware-backed key for this device.
//! Step [2]: Seal the master secret with that key.

use eframe::egui;

use keestart_core::kdbx::Store;
use keestart_core::protector::{Protector, KEY_ID};
use keestart_core::pwgen;
use keestart_core::secret::master_secret_to_password;
use keestart_core::workdir::Workdir;

use crate::app::common::*;
use crate::app::unlocked::{MainScreen, UnlockedState};

/// Render the Initialize screen: guided two-step first-run setup.
///
/// The initialize phase (`0` = not started, `1` = key created, `2` = completed)
/// drives which step is active. Returns an optional screen transition:
/// - `Screen::Fatal` on unrecoverable errors
/// - `Screen::Main` when both steps complete (transitions to unlocked mode)
///
/// **Step [1]**: Create a hardware-backed key via the OS Protector
/// (Windows Hello / Touch ID / TPM PIN).
///
/// **Step [2]**: Generate a CSPRNG master secret, seal it with the key
/// from step 1, and create the encrypted store on disk.
pub fn render_initialize(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    phase: &mut u8,
) -> Option<super::Screen> {
    let mut transition: Option<super::Screen> = None;

    // ── Step [1]: Create hardware-backed key ─────────────────────────
    // Checkmark if done, step number if not yet started.
    let step1_done = *phase >= 1;
    ui.horizontal(|ui| {
        if step1_done {
            ui.colored_label(COLOR_SUCCESS, "\u{2713}");
        } else {
            ui.label("[1]");
        }
        // Platform-specific label: Windows Hello / Touch ID / TPM.
        ui.label(protector_step1_label());
        if !step1_done {
            let btn = ui
                .button("Create key")
                .on_hover_text(protector_step1_tooltip());
            if btn.clicked() {
                // provisioning creates a new hardware-backed key for this device.
                match protector.provision(KEY_ID) {
                    Ok(()) => *phase = 1,
                    Err(e) => {
                        // Key creation failure is fatal — can't proceed.
                        transition = Some(super::Screen::Fatal(format!("Key creation failed: {e}")))
                    }
                }
            }
        }
    });

    // If step 1 failed, return immediately (don't show step 2).
    if transition.is_some() {
        return transition;
    }

    // ── Step [2]: Seal the master secret ─────────────────────────────
    // Only available once step 1 is complete (phase == 1).
    let step2_done = *phase >= 2;
    ui.horizontal(|ui| {
        if step2_done {
            ui.colored_label(COLOR_SUCCESS, "\u{2713}");
        } else {
            ui.label("[2]");
        }
        ui.label("Seal the master secret with that key");
        if *phase == 1 && !step2_done {
            let btn = ui.button("Seal").on_hover_text(protector_step2_tooltip());
            if btn.clicked() {
                // Generate a full-entropy 256-bit master secret.
                match pwgen::generate_master_secret() {
                    Ok(master_secret) => {
                        // Encrypt the secret with the hardware-backed key.
                        match protector.wrap(KEY_ID, &master_secret) {
                            Ok(sealed) => {
                                let password = master_secret_to_password(&master_secret);
                                // Persist: write sealed blob + encrypted store to disk.
                                if let Err(e) = workdir
                                    .ensure_created()
                                    .and_then(|_| workdir.write_sealed_blob(&sealed.to_bytes()))
                                    .and_then(|_| {
                                        // Create an empty store (no entries yet).
                                        let store = Store::new();
                                        workdir.write_store(&store, &password)
                                    })
                                {
                                    transition = Some(super::Screen::Fatal(format!(
                                        "could not write store: {e}"
                                    )));
                                } else {
                                    // Both steps complete — transition to unlocked main screen.
                                    *phase = 2;
                                    let main = MainScreen::unlocked(UnlockedState {
                                        store: Store::new(),
                                        master_secret,
                                    });
                                    transition = Some(super::Screen::Main(Box::new(main)));
                                }
                            }
                            Err(e) => {
                                transition =
                                    Some(super::Screen::Fatal(format!("Sealing failed: {e}")))
                            }
                        }
                    }
                    Err(e) => {
                        transition = Some(super::Screen::Fatal(format!(
                            "could not generate master secret: {e}"
                        )))
                    }
                }
            }
        }
    });

    transition
}
