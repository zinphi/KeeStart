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

use crate::protector;

use common::*;
use unlocked::MainScreen;

/// Format seconds into a human-readable time duration string.
fn format_seconds(secs: u64) -> String {
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    if days > 0 {
        format!("{days}d {hours}h")
    } else {
        format!("{hours}h")
    }
}

/// Render the platform integrity status and manual renewal button,
/// right-aligned on the auth row. On macOS this shows code signing
/// certificate validity plus a "Renew" button. On other platforms
/// nothing is rendered (placeholder for future Hello/TPM status).
fn render_integrity_status(
    ui: &mut egui::Ui,
    notifications: &mut Vec<Notification>,
    pending_renew: &mut bool,
) {
    // cert_remaining_secs() returns None on non-macOS → nothing shown.
    if let Some(validity) = crate::protector::cert_remaining_secs() {
        // Format the remaining time as "Xd Yh".
        let time_text = {
            let days = validity / 86400;
            let hours = (validity % 86400) / 3600;
            if days > 0 {
                format!("{days}d {hours}h")
            } else {
                format!("{hours}h")
            }
        };

        // Color-coded: green (>1d), orange (<1d), red (expired).
        let time_color = if validity == 0 {
            COLOR_ERROR
        } else if validity > 86400 {
            COLOR_SUCCESS
        } else {
            COLOR_WARNING
        };

        // Build hover tooltip showing individual cert + profile expiry.
        let tooltip = {
            let cert = crate::protector::cert_remaining_secs_only()
                .map(format_seconds)
                .unwrap_or_else(|| "N/A".to_string());
            let profile = crate::protector::profile_remaining_secs_only()
                .map(format_seconds)
                .unwrap_or_else(|| "N/A".to_string());
            format!("Certificate: {cert}\nProfile: {profile}")
        };

        // Render the status label and Renew button inline.
        ui.label("Signature validity: ");
        let resp = ui.colored_label(time_color, time_text);
        resp.on_hover_text(tooltip);

        if ui
            .button("Renew")
            .on_hover_text("Manually renew the code signing certificate and provisioning profile.")
            .clicked()
        {
            notifications.push(notify(NotificationKind::Success(
                "Renewing code signing certificate and provisioning profile…".to_string(),
            )));
            // Defer the blocking renewal to the start of the *next* frame
            // so egui has a chance to paint the "Renewing…" notification.
            *pending_renew = true;
        }
    }
}

// ---------------------------------------------------------------------------
// Application state machine
// ---------------------------------------------------------------------------

/// Top-level application state, holding the workdir, protector, and current screen.
pub struct App {
    /// The tool-owned per-OS working directory (`None` on fatal resolution errors).
    /// Contains `store.kdbx`, `sealed.dat`, and `login.log`.
    workdir: Option<Workdir>,
    /// The per-OS hardware-backed protector (Windows Hello / Secure Enclave / TPM2).
    /// Created once at startup via `make_protector()` and reused throughout the
    /// application lifetime.
    protector: Box<dyn Protector>,
    /// The currently-visible screen in the GUI state machine.
    screen: Screen,
    /// Initialization phase: 0 = not started, 1 = key created, 2 = sealed.
    /// Reset to 0 whenever we transition into the Initialize screen.
    init_phase: u8,
    /// Notifications shared across all screens (locked, initialize, main).
    /// Rendered at the bottom of every screen via `render_screen_notifications`.
    pub notifications: Vec<Notification>,
    /// Set to `true` when the user clicks "Renew" so the next frame
    /// runs the blocking renewal after painting the notification.
    pending_renew: bool,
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
        // ── 1. Build the per-OS hardware-backed protector ───────────
        let protector = protector::make_protector();

        // ── 2. Resolve the working directory ─────────────────────────
        // This finds (or fails to find) the platform-specific data dir.
        let workdir = match Workdir::resolve() {
            Ok(workdir) => workdir,
            Err(e) => {
                // Unrecoverable — can't proceed without a workdir.
                return Self {
                    workdir: None,
                    protector,
                    screen: Screen::Fatal(format!("could not resolve the working directory: {e}")),
                    init_phase: 0,
                    notifications: Vec::new(),
                    pending_renew: false,
                };
            }
        };

        // ── 3. Check if a signing was performed (macOS auto-renew) ───
        // This produces a one-shot notification shown on the Locked screen.
        // Returns None on non-macOS platforms.
        let signing_note = protector::take_signing_status();

        // ── 4. Determine the initial screen based on state ──────────
        let screen = match protector.capability() {
            Err(_) => {
                // No hardware-backed auth available — show Refused screen.
                // On macOS, also check if a signing error was stored.
                let signing_msg = protector::take_signing_error();
                let msg = match signing_msg {
                    Some(e) => format!(
                        "Code signing error: {e}\n\n\
                         KeeStart requires a valid Apple Development certificate for the \
                         Secure Enclave backend. Please open Xcode → Preferences → Accounts \
                         and ensure your Apple ID is signed in."
                    ),
                    None => "KeeStart requires Windows Hello (TPM-backed), macOS Touch ID/Secure \
                         Enclave, or a Linux TPM2 with a PIN. Please enroll one of these and \
                         restart KeeStart."
                        .to_string(),
                };
                Screen::Refused(msg)
            }
            Ok(()) => {
                // Hardware auth is available — check if a store already exists.
                if workdir.store_path().is_file() {
                    // Store exists: show Locked screen (needs unwrap).
                    Screen::Locked {
                        error: None,
                        signing_note,
                    }
                } else {
                    // No store yet: show Initialize screen (first-run setup).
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
            pending_renew: false,
        }
    }
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

/// eframe trait implementation: renders the GUI each frame.
///
/// The UI is a top-level state machine dispatching to one of five screens:
/// - **Fatal**: unrecoverable error (red message, no interaction)
/// - **Refused**: no hardware auth available (red message + instructions)
/// - **Locked**: store exists but needs authentication (orange auth row)
/// - **Initialize**: first-run two-step setup (provision key + seal secret)
/// - **Main**: fully unlocked management screen
///
/// Screen transitions are driven by the return value of each render function:
/// `Some(Screen::X)` triggers a transition to screen X on the next frame.
impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // ── Deferred certificate renewal (macOS) ─────────────────────
        // If the user clicked "Renew" last frame, run the blocking renewal
        // *now* — after the "Renewing…" notification has been painted.
        if self.pending_renew {
            self.pending_renew = false;
            match protector::renew_certificate() {
                Ok(()) => {}
                Err(e) => {
                    self.notifications.push(notify(NotificationKind::Error(e)));
                }
            }
            // renew_certificate() calls reexec_into_app on success, which
            // replaces the process — so we only reach this point on error.
            ui.ctx().request_repaint();
            return;
        }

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
                            render_integrity_status(
                                ui,
                                &mut self.notifications,
                                &mut self.pending_renew,
                            );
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
