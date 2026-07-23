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
/// Takes the current `phase` (0 = not started, 1 = key created, 2 = sealed)
/// and returns an optional transition plus the new phase value.
pub fn render_initialize(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    phase: &mut u8,
) -> Option<super::Screen> {
    let mut transition: Option<super::Screen> = None;

    // Step [1]: Create key.
    let step1_done = *phase >= 1;
    ui.horizontal(|ui| {
        if step1_done {
            ui.colored_label(COLOR_SUCCESS, "\u{2713}");
        } else {
            ui.label("[1]");
        }
        ui.label(protector_step1_label());
        if !step1_done {
            let btn = ui
                .button("Create key")
                .on_hover_text(protector_step1_tooltip());
            if btn.clicked() {
                match protector.provision(KEY_ID) {
                    Ok(()) => *phase = 1,
                    Err(e) => {
                        transition = Some(super::Screen::Fatal(format!("Key creation failed: {e}")))
                    }
                }
            }
        }
    });
    if transition.is_some() {
        return transition;
    }

    // Step [2]: Seal master secret.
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
                match pwgen::generate_master_secret() {
                    Ok(master_secret) => match protector.wrap(KEY_ID, &master_secret) {
                        Ok(sealed) => {
                            let password = master_secret_to_password(&master_secret);
                            if let Err(e) = workdir
                                .ensure_created()
                                .and_then(|_| workdir.write_sealed_blob(&sealed.to_bytes()))
                                .and_then(|_| {
                                    let store = Store::new();
                                    workdir.write_store(&store, &password)
                                })
                            {
                                transition = Some(super::Screen::Fatal(format!(
                                    "could not write store: {e}"
                                )));
                            } else {
                                *phase = 2;
                                let main = MainScreen::unlocked(UnlockedState {
                                    store: Store::new(),
                                    master_secret,
                                });
                                transition = Some(super::Screen::Main(Box::new(main)));
                            }
                        }
                        Err(e) => {
                            transition = Some(super::Screen::Fatal(format!("Sealing failed: {e}")))
                        }
                    },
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
