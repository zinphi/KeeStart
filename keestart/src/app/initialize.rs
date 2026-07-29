//! Initialize screen: platform-aware first-run setup.
//!
//! On Windows Hello (two-step): separate "Create key" + "Seal" steps.
//! On macOS SEP / Linux TPM (single-step): one "Set up" button.

use eframe::egui;

use keestart_core::kdbx::Store;
use keestart_core::protector::{Protector, KEY_ID};
use keestart_core::pwgen;
use keestart_core::secret::master_secret_to_password;
use keestart_core::workdir::Workdir;

use crate::app::common::*;

/// Render the Initialize screen: guided first-run setup.
///
/// On platforms with `two_step_init` (Windows Hello), shows two separate
/// steps: [1] Create key, [2] Seal master secret — each triggers a Windows
/// Hello auth prompt.
///
/// On single-step platforms (macOS SEP, Linux TPM), one button handles
/// provision + generate + wrap + store creation atomically.
#[allow(clippy::too_many_arguments)]
pub fn render_initialize(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    two_step: bool,
    phase: &mut u8,
    pin_buf: &mut String,
    pin_confirm_buf: &mut String,
    pin_reveal: &mut bool,
    selected_slot: &mut Option<u32>,
    notifications: &mut Vec<Notification>,
) -> Option<super::Screen> {
    if two_step {
        render_two_step_init(
            ui,
            protector,
            workdir,
            phase,
            pin_buf,
            pin_confirm_buf,
            pin_reveal,
            selected_slot,
        )
    } else {
        render_single_step_init(
            ui,
            protector,
            workdir,
            phase,
            pin_buf,
            pin_confirm_buf,
            pin_reveal,
            selected_slot,
            notifications,
        )
    }
}

/// Two-step initialization (Windows Hello): separate Create key + Seal steps.
#[allow(clippy::too_many_arguments)]
fn render_two_step_init(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    phase: &mut u8,
    pin_buf: &mut String,
    pin_confirm_buf: &mut String,
    pin_reveal: &mut bool,
    selected_slot: &mut Option<u32>,
) -> Option<super::Screen> {
    let mut transition: Option<super::Screen> = None;

    // ── Step [1]: Create hardware-backed key ─────────────────────────
    let step1_done = *phase >= 1;
    ui.horizontal(|ui| {
        if step1_done {
            ui.colored_label(COLOR_SUCCESS, "\u{2713}");
        } else {
            ui.label("[1]");
        }
        ui.label(protector.step1_label());
        if !step1_done {
            let btn = ui
                .button("Create key")
                .on_hover_text(protector.step1_tooltip());
            if btn.clicked() {
                if let Some(slot) = *selected_slot {
                    protector.set_preferred_slot(slot);
                }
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

    // ── Step [2]: Seal the master secret ─────────────────────────────
    let step2_done = *phase >= 2;
    ui.horizontal(|ui| {
        if step2_done {
            ui.colored_label(COLOR_SUCCESS, "\u{2713}");
        } else {
            ui.label("[2]");
        }
        ui.label("Seal the master secret with that key");
        if *phase == 1 && !step2_done {
            let btn = ui.button("Seal").on_hover_text(protector.step2_tooltip());
            if btn.clicked() {
                match complete_seal_and_store(
                    protector,
                    workdir,
                    pin_buf,
                    pin_confirm_buf,
                    pin_reveal,
                ) {
                    Ok(main) => {
                        *phase = 2;
                        transition = Some(super::Screen::Main(Box::new(main)));
                    }
                    Err(e) => {
                        transition = Some(super::Screen::Fatal(e));
                    }
                }
            }
        }
    });

    transition
}

/// Single-step initialization (macOS SEP, Linux TPM): provision + seal in one button.
#[allow(clippy::too_many_arguments)]
fn render_single_step_init(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    _workdir: &Workdir,
    phase: &mut u8,
    pin_buf: &mut String,
    pin_confirm_buf: &mut String,
    pin_reveal: &mut bool,
    selected_slot: &mut Option<u32>,
    notifications: &mut Vec<Notification>,
) -> Option<super::Screen> {
    let mut transition: Option<super::Screen> = None;

    if *phase >= 1 {
        return None; // already done
    }

    // Title: keep step1_label but without numbering.
    ui.label(protector.step1_label());

    // Single-step description text (no separator, just a new line).
    ui.label(protector.single_step_description());

    // PIN input + Set up button all in one row (Linux TPM only).
    if protector.auth_prompt_kind() == keestart_core::protector::AuthPromptKind::Pin {
        ui.separator();
        ui.horizontal(|ui| {
            ui.label("PIN:");
            let pw_flag = !*pin_reveal;
            ui.add(
                egui::TextEdit::singleline(pin_buf)
                    .password(pw_flag)
                    .desired_width(100.0),
            );
            ui.label("Confirm:");
            ui.add(
                egui::TextEdit::singleline(pin_confirm_buf)
                    .password(pw_flag)
                    .desired_width(100.0),
            );
            if ui
                .button("\u{1F441}")
                .on_hover_text("Toggle PIN visibility")
                .clicked()
            {
                *pin_reveal = !*pin_reveal;
            }

            ui.add_space(16.0);

            if ui
                .button("Set up")
                .on_hover_text(protector.step1_tooltip())
                .clicked()
            {
                let pin = pin_buf.trim();
                let confirm = pin_confirm_buf.trim();
                if pin.is_empty() {
                    notifications.push(notify(NotificationKind::Error(
                        "PIN must not be empty".to_string(),
                    )));
                    return;
                }
                if pin != confirm {
                    notifications.push(notify(NotificationKind::Error(
                        "PIN and confirmation do not match".to_string(),
                    )));
                    return;
                }
                transition = Some(super::Screen::Working(
                    "Creating TPM key and sealing master secret…\nPlease be patient, this may take a few seconds.".to_string(),
                ));
            }
        });

        // Slot selection info + Manage TPM Slots button (below PIN).
        ui.separator();
        if let Some(slot) = *selected_slot {
            ui.horizontal(|ui| {
                ui.colored_label(COLOR_INFO, format!("Using TPM slot: {slot:#010x}"));
                if ui
                    .button("Manage TPM Slots")
                    .on_hover_text("View and manage TPM persistent handle slots.")
                    .clicked()
                {
                    transition = Some(super::Screen::SlotManager {
                        return_to: super::ReturnScreen::Initialize,
                    });
                }
            });
        }
    } else {
        // macOS: just a Set up button.
        ui.horizontal(|ui| {
            if ui
                .button("Set up")
                .on_hover_text(protector.step1_tooltip())
                .clicked()
            {
                transition = Some(super::Screen::Working(
                    "Creating key… Please be patient.".to_string(),
                ));
            }
        });
    }

    transition
}

/// Provision a key, generate a master secret, seal it, and create the store.
/// Used by single-step init (Linux/macOS).
#[allow(dead_code)]
fn provision_and_seal(
    protector: &dyn Protector,
    workdir: &Workdir,
    pin_buf: &mut String,
    pin_confirm_buf: &mut String,
    pin_reveal: &mut bool,
    selected_slot: Option<u32>,
) -> Result<crate::app::unlocked::MainScreen, String> {
    let pin = pin_buf.trim();

    // Apply selected slot before provision.
    if let Some(slot) = selected_slot {
        protector.set_preferred_slot(slot);
    }

    protector.set_pin(secrecy::SecretString::from(pin.to_string()));
    protector
        .provision(KEY_ID)
        .map_err(|e| format!("Key creation failed: {e}"))?;

    // Re-set PIN before wrap (consumed by provision).
    protector.set_pin(secrecy::SecretString::from(pin.to_string()));
    complete_seal_and_store(protector, workdir, pin_buf, pin_confirm_buf, pin_reveal)
}

/// Blocking TPM provision + seal for use after the Working screen.
/// The caller must have already called `set_pin` and `set_preferred_slot`.
pub fn provision_and_seal_thread(
    protector: &dyn Protector,
    workdir: &Workdir,
    pin: &str,
    selected_slot: Option<u32>,
) -> Result<crate::app::unlocked::MainScreen, String> {
    if let Some(slot) = selected_slot {
        protector.set_preferred_slot(slot);
    }

    protector.set_pin(secrecy::SecretString::from(pin.to_string()));
    protector
        .provision(KEY_ID)
        .map_err(|e| format!("Key creation failed: {e}"))?;

    protector.set_pin(secrecy::SecretString::from(pin.to_string()));

    let master_secret = pwgen::generate_master_secret()
        .map_err(|e| format!("could not generate master secret: {e}"))?;
    let sealed = protector
        .wrap(KEY_ID, &master_secret)
        .map_err(|e| format!("Sealing failed: {e}"))?;
    let password = master_secret_to_password(&master_secret);
    workdir
        .ensure_created()
        .and_then(|_| workdir.write_sealed_blob(&sealed.to_bytes()))
        .and_then(|_| {
            let store = Store::new();
            workdir.write_store(&store, &password)
        })
        .map_err(|e| format!("could not write store: {e}"))?;

    Ok(crate::app::unlocked::MainScreen::unlocked(
        crate::app::unlocked::UnlockedState {
            store: Store::new(),
            master_secret,
        },
    ))
}

/// Generate master secret, wrap it, write sealed blob + store to disk.
/// Used both by two-step init step 2 and single-step init.
fn complete_seal_and_store(
    protector: &dyn Protector,
    workdir: &Workdir,
    pin_buf: &mut String,
    pin_confirm_buf: &mut String,
    pin_reveal: &mut bool,
) -> Result<crate::app::unlocked::MainScreen, String> {
    let master_secret = pwgen::generate_master_secret()
        .map_err(|e| format!("could not generate master secret: {e}"))?;
    let sealed = protector
        .wrap(KEY_ID, &master_secret)
        .map_err(|e| format!("Sealing failed: {e}"))?;
    let password = master_secret_to_password(&master_secret);
    workdir
        .ensure_created()
        .and_then(|_| workdir.write_sealed_blob(&sealed.to_bytes()))
        .and_then(|_| {
            let store = Store::new();
            workdir.write_store(&store, &password)
        })
        .map_err(|e| format!("could not write store: {e}"))?;

    // Clear PIN buffers after successful initialization.
    pin_buf.clear();
    pin_confirm_buf.clear();
    *pin_reveal = false;

    Ok(crate::app::unlocked::MainScreen::unlocked(
        crate::app::unlocked::UnlockedState {
            store: Store::new(),
            master_secret,
        },
    ))
}
