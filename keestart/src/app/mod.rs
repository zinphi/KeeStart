//! The GUI's state machine and screens.
//!
//! Organized into sub-modules by concern:
//! - `common` — shared constants, UI helpers, color definitions
//! - `initialize` — first-run setup screen
//! - `locked` — unlock screen
//! - `unlocked` — main management screen orchestrator
//! - `auth_section` — protector row (lock button, timeout slider)
//! - `keepassxc_section` — KeePassXC path row
//! - `autostart_section` — autostart checkbox
//! - `entries_section` — entry list + action buttons
//! - `forms` — Add/Modify entry forms
//! - `confirm` — confirmation dialogs (remove, switch, reset)
//! - `switch` — SwitchPhase state machine, polling, process lifecycle

pub mod auth_section;
pub mod autostart_section;
pub mod common;
pub mod confirm;
pub mod entries_section;
pub mod forms;
pub mod initialize;
pub mod keepassxc_section;
pub mod locked;
pub mod switch;
pub mod unlocked;

use eframe::egui;

use keestart_core::protector::Protector;
use keestart_core::workdir::Workdir;

use crate::protector::make_protector;

use common::*;
use unlocked::MainScreen;

/// Check whether code signing was performed during this launch.
#[cfg(target_os = "macos")]
fn signing_performed() -> bool {
    crate::macos_cert::take_signing_performed()
}

#[cfg(not(target_os = "macos"))]
fn signing_performed() -> bool {
    false
}

/// Trigger a manual code signing renewal. Returns an error message on failure.
#[cfg(target_os = "macos")]
fn renew_certificate() -> Result<(), String> {
    let app = crate::macos_cert::find_app_bundle()
        .ok_or_else(|| "Not inside an .app bundle".to_string())?;
    // Set env var so sign_or_renew() always runs xcodebuild (forces fresh cert + profile).
    std::env::set_var("KEESTART_MANUAL_RENEW", "1");
    let result = crate::macos_cert::sign_or_renew(&app).map(|_| ());
    std::env::remove_var("KEESTART_MANUAL_RENEW");
    result
}

#[cfg(not(target_os = "macos"))]
fn renew_certificate() -> Result<(), String> {
    Err("Code signing is only available on macOS".to_string())
}

/// Retrieve any stored code signing error (macOS only).
#[cfg(target_os = "macos")]
fn get_signing_error() -> Option<String> {
    crate::macos_cert::take_signing_error()
}

/// Stub for non-macOS platforms.
#[cfg(not(target_os = "macos"))]
fn get_signing_error() -> Option<String> {
    None
}

/// Render the certificate validity display and manual renew button, right-aligned
/// on the auth row. Only shown on macOS in the Locked screen.
fn render_cert_validity(ui: &mut egui::Ui, notifications: &mut Vec<Notification>) {
    #[cfg(target_os = "macos")]
    {
        if let Some(validity) = crate::macos_cert::cert_remaining_secs() {
            let time_text = {
                let days = validity / 86400;
                let hours = (validity % 86400) / 3600;
                if days > 0 {
                    format!("{days}d {hours}h")
                } else {
                    format!("{hours}h")
                }
            };
            // Green if > 1d, orange if < 1d, red if expired.
            let time_color = if validity == 0 {
                COLOR_ERROR
            } else if validity > 86400 {
                COLOR_SUCCESS
            } else {
                COLOR_WARNING
            };
            ui.label("Signature validity: ");
            ui.colored_label(time_color, time_text);
            if ui
                .button("Renew")
                .on_hover_text(
                    "Manually renew the code signing certificate and provisioning profile.",
                )
                .clicked()
            {
                match renew_certificate() {
                    Ok(()) => {
                        notifications.push(notify(NotificationKind::Success(
                            "Code signing renewed. Restart the app for changes to take effect."
                                .to_string(),
                        )));
                    }
                    Err(e) => {
                        notifications.push(notify(NotificationKind::Error(e)));
                    }
                }
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (ui, notifications);
    }
}

// ---------------------------------------------------------------------------
// Application state machine
// ---------------------------------------------------------------------------

/// Top-level application state, holding the workdir, protector, and current screen.
pub struct App {
    workdir: Option<Workdir>,
    protector: Box<dyn Protector>,
    screen: Screen,
    /// Initialization phase: 0 = not started, 1 = key created, 2 = sealed.
    /// Reset to 0 whenever we transition into the Initialize screen.
    init_phase: u8,
    /// Notifications shared across all screens (locked, initialize, main).
    pub notifications: Vec<Notification>,
}

/// The five possible screens in the GUI state machine.
pub enum Screen {
    /// Unrecoverable error (workdir resolution failure, etc.). Shows a red error message.
    Fatal(String),
    /// No hardware-backed auth available (TPM/SEP absent). Shows instructions.
    Refused(String),
    /// Store exists but is locked — needs Protector.unwrap() to proceed.
    Locked {
        error: Option<String>,
        signing_note: Option<String>,
    },
    /// Guided first-run setup (two-step init: provision key, seal secret).
    Initialize,
    /// The full management screen (entries, autostart, settings).
    Main(Box<MainScreen>),
}

impl App {
    /// Create a new application instance.
    ///
    /// Resolves the working directory, probes Protector capability, and
    /// transitions to the appropriate initial screen.
    #[must_use]
    pub fn new() -> Self {
        let protector = make_protector();
        let workdir = match Workdir::resolve() {
            Ok(workdir) => workdir,
            Err(e) => {
                return Self {
                    workdir: None,
                    protector,
                    screen: Screen::Fatal(format!("could not resolve the working directory: {e}")),
                    init_phase: 0,
                    notifications: Vec::new(),
                };
            }
        };

        // Check if signing was performed during launch.
        let signing_just_performed = signing_performed();
        let signing_note = if signing_just_performed {
            Some("Code signing was renewed".to_string())
        } else {
            None
        };

        let screen = match protector.capability() {
            Err(_) => {
                // Check if there's a stored signing error from macos_cert.
                let signing_msg = get_signing_error();
                let msg = match signing_msg {
                    Some(e) => format!(
                        "Code signing error: {e}\n\n\
                         KeeStart requires a valid Apple Development certificate for the \
                         Secure Enclave backend. Please open Xcode → Preferences → Accounts \
                         and ensure your Apple ID is signed in."
                    ),
                    None => format!(
                        "KeeStart requires Windows Hello (TPM-backed), macOS Touch ID/Secure \
                         Enclave, or a Linux TPM2 with a PIN. Please enroll one of these and \
                         restart KeeStart."
                    ),
                };
                Screen::Refused(msg)
            }
            Ok(()) => {
                if workdir.store_path().is_file() {
                    Screen::Locked {
                        error: None,
                        signing_note,
                    }
                } else {
                    Screen::Initialize
                }
            }
        };
        Self {
            workdir: Some(workdir),
            protector,
            screen,
            init_phase: 0,
            notifications: Vec::new(),
        }
    }
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

/// eframe trait implementation: renders the GUI each frame.
impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                let transition = match &mut self.screen {
                    Screen::Fatal(message) => {
                        render_title_bar(ui);
                        ui.colored_label(COLOR_ERROR, format!("Fatal error: {message}"));
                        None
                    }
                    Screen::Refused(message) => {
                        render_title_bar(ui);
                        ui.colored_label(
                            COLOR_ERROR,
                            "No usable hardware-backed authentication was found.",
                        );
                        ui.label(message.as_str());
                        None
                    }
                    Screen::Locked {
                        error,
                        signing_note,
                    } => {
                        let workdir = self.workdir.as_ref().expect("workdir resolved when Locked");
                        render_title_bar(ui);
                        ui.separator();
                        ui.horizontal(|ui| {
                            render_auth_row(
                                ui,
                                COLOR_AUTH_LOCKED,
                                "Locked. Authenticate to unlock the private store.",
                            );
                            render_cert_validity(ui, &mut self.notifications);
                        });
                        ui.separator();
                        let transition = locked::render_locked(
                            ui,
                            self.protector.as_ref(),
                            workdir,
                            error,
                            &mut self.notifications,
                            &mut *signing_note,
                        );
                        render_screen_notifications(ui, &mut self.notifications);
                        transition
                    }
                    Screen::Initialize => {
                        let workdir = self
                            .workdir
                            .as_ref()
                            .expect("workdir resolved when Initialize");
                        render_title_bar(ui);
                        ui.separator();
                        render_auth_row(
                            ui,
                            COLOR_AUTH_UNINIT,
                            "Not yet initialized. Use the steps below to set it up.",
                        );
                        ui.separator();
                        let transition = initialize::render_initialize(
                            ui,
                            self.protector.as_ref(),
                            workdir,
                            &mut self.init_phase,
                        );
                        render_screen_notifications(ui, &mut self.notifications);
                        transition
                    }
                    Screen::Main(main) => {
                        let workdir = self.workdir.as_ref().expect("workdir resolved when Main");
                        let locked =
                            unlocked::render_main(ui, self.protector.as_ref(), workdir, main);
                        // Main screen manages its own notifications internally.
                        if locked {
                            Some(Screen::Locked {
                                error: None,
                                signing_note: None,
                            })
                        } else if !workdir.store_path().is_file() {
                            Some(Screen::Initialize)
                        } else {
                            None
                        }
                    }
                };
                if let Some(next) = transition {
                    // Reset init phase when entering Initialize screen.
                    if matches!(&next, Screen::Initialize) {
                        self.init_phase = 0;
                    }
                    self.screen = next;
                }
            });
        });
    }
}
