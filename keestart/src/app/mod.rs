//! The GUI's state machine and screens.

pub mod auth_section;
pub mod autostart_section;
pub mod common;
pub mod confirm;
pub mod entries_section;
pub mod forms;
pub mod initialize;
pub mod keepassxc_section;
pub mod locked;
pub mod slot_manager;
pub mod switch;
pub mod unlocked;

use eframe::egui;

use keestart_core::protector::Protector;
use keestart_core::workdir::Workdir;

use crate::protector;

use common::*;
use unlocked::MainScreen;

fn format_seconds(secs: u64) -> String {
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    if days > 0 {
        format!("{days}d {hours}h")
    } else {
        format!("{hours}h")
    }
}

fn render_integrity_status(
    ui: &mut egui::Ui,
    notifications: &mut Vec<Notification>,
    pending_renew: &mut bool,
    cached_cert_secs: &mut Option<u64>,
    cached_profile_secs: &mut Option<u64>,
    last_cert_refresh: &mut std::time::Instant,
) {
    // Refresh the underlying macOS certificate/profile queries at most once
    // per minute — each query spawns `security`/`openssl` subprocesses.
    // On non-macOS both functions return `None` and this whole section no-ops.
    let now = std::time::Instant::now();
    if now.duration_since(*last_cert_refresh).as_secs() >= 60 {
        *last_cert_refresh = now;
        *cached_cert_secs = crate::protector::cert_remaining_secs_only();
        *cached_profile_secs = crate::protector::profile_remaining_secs_only();
    }
    // The overall `Signature validity` reflects the EARLIER of the two —
    // whichever expires first determines when a renewal is needed.
    let validity = match (*cached_cert_secs, *cached_profile_secs) {
        (Some(c), Some(p)) => Some(c.min(p)),
        (Some(c), None) => Some(c),
        (None, Some(p)) => Some(p),
        (None, None) => None,
    };
    if let Some(validity) = validity {
        let time_text = {
            let days = validity / 86400;
            let hours = (validity % 86400) / 3600;
            if days > 0 {
                format!("{days}d {hours}h")
            } else {
                format!("{hours}h")
            }
        };
        let time_color = if validity == 0 {
            COLOR_ERROR
        } else if validity > 86400 {
            COLOR_SUCCESS
        } else {
            COLOR_WARNING
        };
        let tooltip = {
            let cert = cached_cert_secs.map(format_seconds).unwrap_or("N/A".into());
            let profile = cached_profile_secs
                .map(format_seconds)
                .unwrap_or("N/A".into());
            format!("Certificate: {cert}\nProfile: {profile}")
        };
        ui.label("Signature validity: ");
        let resp = ui.colored_label(time_color, time_text);
        resp.on_hover_text(tooltip);
        if ui
            .button("Renew")
            .on_hover_text("Manually renew the code signing certificate and provisioning profile.")
            .clicked()
        {
            notifications.push(notify(NotificationKind::Success(
                "Renewing code signing…".into(),
            )));
            *pending_renew = true;
        }
    }
}

pub struct App {
    workdir: Option<Workdir>,
    protector: Box<dyn Protector>,
    screen: Screen,
    init_phase: u8,
    two_step_init: bool,
    pub notifications: Vec<Notification>,
    pending_renew: bool,
    pin_buf: String,
    pin_confirm_buf: String,
    pin_reveal: bool,
    lockout_warned: bool,
    init_lockout_shown: bool,
    /// Cached TPM lockout status, updated only when it can change: on entry
    /// to the Locked screen and after a failed auth attempt (event-driven,
    /// never polled per frame).
    cached_lockout: Option<keestart_core::protector::LockoutStatus>,
    /// Cached macOS code-signing certificate validity (seconds remaining),
    /// refreshed at most once per minute. `None` on non-macOS.
    cached_cert_secs: Option<u64>,
    /// Cached macOS provisioning-profile validity (seconds remaining),
    /// refreshed alongside `cached_cert_secs`.
    cached_profile_secs: Option<u64>,
    /// When the code-signing validity cache was last refreshed.
    last_cert_refresh: std::time::Instant,
    /// Whether the Initialze screen's one-shot TPM slot scan has run.
    /// Guards against re-scanning (16 TPM ops) every frame when no free
    /// slot exists or the scan fails.
    slots_scanned: bool,
    /// When `true`, launched with `--autostart`. After successful unlock
    /// on the Locked screen, spawn KeePassXC and exit instead of showing
    /// the Main management screen.
    autostart_mode: bool,
    selected_slot: Option<u32>,
    cached_slots: Option<Vec<keestart_core::protector::SlotInfo>>,
    tpm_work_pending: bool,
    confirm_reset: bool,
    pending_delete_slot: Option<u32>,
    active_slot_base: Option<u32>,
    /// Whether to auto-focus the PIN field on the Locked screen on the next frame.
    pin_focus_requested: bool,
    /// Whether to auto-focus the Authenticate button on the Locked screen on the
    /// next frame (Windows Hello / macOS, where there is no PIN field).
    authenticate_focus_requested: bool,
}

pub enum Screen {
    Fatal(String),
    Refused(String),
    Locked {
        error: Option<String>,
        signing_note: Option<String>,
    },
    Initialize,
    Working(String),
    SlotManager {
        return_to: ReturnScreen,
    },
    Main(Box<MainScreen>),
}

#[derive(Clone)]
pub enum ReturnScreen {
    Initialize,
    /// Returns to the locked/auth screen. Also used when entering Slot Manager
    /// from the Unlocked (Main) screen: the store is intentionally locked (master
    /// secret zeroized, PIN buffers cleared) before entering slot administration.
    /// Re-authentication is required to return — this is safe because all secrets
    /// are destroyed, avoiding the complexity of reconstructing MainScreen state.
    Locked,
}

impl App {
    /// Create the App.
    ///
    /// `autostart_mode` should be `true` when launched with `--autostart`.
    #[must_use]
    pub fn new(autostart_mode: bool) -> Self {
        let protector = protector::make_protector();
        let two_step = protector.needs_two_step_init();

        let workdir = match Workdir::resolve() {
            Ok(w) => w,
            Err(e) => {
                return Self {
                    workdir: None,
                    protector,
                    screen: Screen::Fatal(format!("could not resolve the working directory: {e}")),
                    init_phase: 0,
                    two_step_init: two_step,
                    notifications: Vec::new(),
                    pending_renew: false,
                    pin_buf: String::new(),
                    pin_confirm_buf: String::new(),
                    pin_reveal: false,
                    lockout_warned: false,
                    init_lockout_shown: false,
                    cached_lockout: None,
                    cached_cert_secs: None,
                    cached_profile_secs: None,
                    last_cert_refresh: std::time::Instant::now()
                        - std::time::Duration::from_secs(61),
                    slots_scanned: false,
                    autostart_mode,
                    selected_slot: None,
                    cached_slots: None,
                    tpm_work_pending: false,
                    confirm_reset: false,
                    pending_delete_slot: None,
                    active_slot_base: None,
                    pin_focus_requested: false,
                    authenticate_focus_requested: false,
                }
            }
        };
        let signing_note = protector::take_signing_status();
        // Consume the one-shot autostart self-heal notification (if the app
        // was moved, or macOS re-exec'd into a signed .app, autostart was
        // re-registered to the current location).
        let autostart_heal_note = protector::take_autostart_heal_status();
        let mut notifications = Vec::new();
        if let Some(note) = autostart_heal_note {
            notifications.push(notify(NotificationKind::Info(note)));
        }
        let screen = match protector.capability() {
            Err(keestart_core::protector::ProtectorError::PrivilegeRequired) => {
                // Show the exact setcap command with this binary's real path,
                // so the user can copy-paste it instead of editing a placeholder.
                let exe = std::env::current_exe()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| "/path/to/keestart".to_string());
                Screen::Refused(format!(
                    "TPM device exists but is not accessible.\n\
                 Grant access by running (once after each update):\n\
                 sudo setcap cap_dac_override=ep {exe}\n\n\
                 After running the command, restart KeeStart."
                ))
            }
            Err(_) => {
                let msg = protector::take_signing_error().map_or(
                    "KeeStart requires Windows Hello (TPM-backed), macOS Touch ID/Secure Enclave, or a Linux TPM2 with a PIN. Please enroll one of these and restart KeeStart.".into(),
                    |e| format!("Code signing error: {e}\n\nKeeStart requires a valid Apple Development certificate for the Secure Enclave backend. Please open Xcode → Preferences → Accounts and ensure your Apple ID is signed in."),
                );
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
        // On first launch, request focus on the PIN field immediately —
        // no screen transition will happen to trigger this otherwise.
        let pin_focus_requested = matches!(screen, Screen::Locked { .. } | Screen::Initialize);

        // Query the TPM lockout state once when starting on the Locked screen
        // (event-driven — it only changes via this app's own auth attempts).
        let initial_lockout = if matches!(screen, Screen::Locked { .. }) {
            protector.lockout_status()
        } else {
            None
        };

        Self {
            workdir: Some(workdir),
            protector,
            screen,
            init_phase: 0,
            two_step_init: two_step,
            notifications,
            pending_renew: false,
            pin_buf: String::new(),
            pin_confirm_buf: String::new(),
            pin_reveal: false,
            lockout_warned: false,
            init_lockout_shown: false,
            cached_lockout: initial_lockout,
            cached_cert_secs: None,
            cached_profile_secs: None,
            last_cert_refresh: std::time::Instant::now() - std::time::Duration::from_secs(61),
            slots_scanned: false,
            autostart_mode,
            selected_slot: None,
            cached_slots: None,
            tpm_work_pending: false,
            confirm_reset: false,
            pending_delete_slot: None,
            active_slot_base: None,
            pin_focus_requested,
            authenticate_focus_requested: false,
        }
    }
}

impl Default for App {
    fn default() -> Self {
        Self::new(false)
    }
}

// ---------------------------------------------------------------------------
// Free helper functions
// ---------------------------------------------------------------------------

/// After successful unlock in autostart mode: spawn KeePassXC and exit.
///
/// Extracts the active entry from the just-unlocked store, spawns
/// keepassxc with the entry's credentials, and calls `process::exit(0)`.
/// This is a free function (not a method on App) to avoid borrow-checker
/// conflicts with the closures in the UI code.
fn spawn_and_exit(main: &MainScreen) {
    let Some(state) = &main.unlocked else {
        std::process::exit(1);
    };

    let Some(active_id) = state.store.active_entry() else {
        std::process::exit(1);
    };

    let entry = state.store.entries().find(|e| e.id == active_id);
    let Some(entry) = entry else {
        std::process::exit(1);
    };

    let password = match state.store.entry_password(active_id) {
        Ok(pw) => pw,
        Err(_) => {
            std::process::exit(1);
        }
    };

    let kx_path = match &main.keepassxc_path {
        Some(p) => p.clone(),
        None => {
            std::process::exit(1);
        }
    };

    match keestart_core::keepassxc::spawn(
        &kx_path,
        &entry.main_db_path,
        entry.keyfile_path.as_deref(),
        &password,
    ) {
        Ok(_) => std::process::exit(0),
        Err(_) => std::process::exit(1),
    }
}

// ---------------------------------------------------------------------------
// Helper methods on App (called when no conflicting borrows exist)
// ---------------------------------------------------------------------------

impl App {
    /// Execute pending TPM provisioning after the Working screen was painted.
    fn execute_tpm_work(&mut self) {
        let workdir = self.workdir.as_ref().expect("workdir exists");
        let pin = self.pin_buf.trim().to_string();
        let selected_slot = self.selected_slot;
        let result = initialize::provision_and_seal_thread(
            self.protector.as_ref(),
            workdir,
            &pin,
            selected_slot,
        );
        match result {
            Ok(main) => {
                self.pin_buf.clear();
                self.pin_confirm_buf.clear();
                self.pin_reveal = false;
                self.init_phase = 1;
                if let Some(slot) = selected_slot {
                    self.active_slot_base = Some(slot);
                }
                self.screen = Screen::Main(Box::new(main));
            }
            Err(e) => {
                self.screen = Screen::Fatal(e);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// eframe::App implementation
// ---------------------------------------------------------------------------

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // Handle asynchronous certificate renewal.
        if self.pending_renew {
            self.pending_renew = false;
            if let Err(e) = protector::renew_certificate() {
                self.notifications.push(notify(NotificationKind::Error(e)));
            }
            ui.ctx().request_repaint();
            return;
        }

        // Execute TPM work after Working screen (two-frame pattern).
        if self.tpm_work_pending {
            self.tpm_work_pending = false;
            self.execute_tpm_work();
            // Clear any stale focus before the Working screen gives way to
            // Main/Fatal — the same accesskit-safety as the next_screen path.
            ui.memory_mut(|mem| mem.stop_text_input());
            ui.ctx().request_repaint();
            return;
        }

        let protector_ref = self.protector.as_ref();

        // ── Auto-focus PIN fields when entering Locked or Initialize ──
        // This flag is set when the screen transitions to Locked or
        // Initialize, and cleared after requesting focus on the first
        // frame. Using a stable egui Id ensures the focus persists
        // across frames.
        //
        // The PIN field only exists on Linux (TPM2+PIN); Windows Hello and
        // macOS use an OS-provided prompt, so those screens render no PIN
        // field. Requesting focus on a non-existent widget leaves a dangling
        // focus ID that makes accesskit panic ("Focused ID is not in the node
        // list"). Only request focus when the field will actually be rendered.
        if self.pin_focus_requested {
            self.pin_focus_requested = false;
            let is_pin =
                protector_ref.auth_prompt_kind() == keestart_core::protector::AuthPromptKind::Pin;
            match &self.screen {
                Screen::Locked { .. } if is_pin => {
                    ui.memory_mut(|mem| mem.request_focus(egui::Id::unique("locked_pin")));
                }
                // Windows Hello / macOS (OS-provided prompt): focus the
                // Authenticate button so the user can press Enter to unlock.
                // The actual focus is requested when the button is rendered
                // (via `authenticate_focus_requested`), so no custom ID is needed.
                Screen::Locked { .. } => {
                    self.authenticate_focus_requested = true;
                }
                // The PIN field only exists on Linux (TPM2+PIN). Windows Hello
                // and macOS render no PIN field on Initialize (two-step init /
                // single "Set up" button), so requesting focus on `init_pin`
                // would leave a dangling focus ID that makes accesskit panic
                // ("Focused ID is not in the node list"). Only request focus
                // when the field will actually be rendered.
                Screen::Initialize if is_pin => {
                    ui.memory_mut(|mem| mem.request_focus(egui::Id::unique("init_pin")));
                }
                Screen::Initialize => {}
                _ => {}
            }
        }

        let workdir_ref = self.workdir.as_ref();
        // Clone the cached lockout so the render closure can both read it
        // (for the tooltip) and mutate `self.cached_lockout` (on auth failure)
        // without a conflicting borrow.
        let lockout = self.cached_lockout.clone();

        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                let mut next_screen: Option<Screen> = None;
                let mut notify_items: Vec<Notification> = Vec::new();
                let enter_pressed = ui.input(|i| {
                    i.events
                        .iter()
                        .any(|e| matches!(e, egui::Event::Key { key: egui::Key::Enter, pressed: true, .. }))
                });

                match &mut self.screen {
                    Screen::Fatal(message) => {
                        render_title_bar(ui);
                        ui.colored_label(COLOR_ERROR, format!("Fatal error: {message}"));
                    }
                    Screen::Refused(message) => {
                        render_title_bar(ui);
                        ui.colored_label(COLOR_ERROR, "No usable hardware-backed authentication was found.");
                        ui.label(message.as_str());
                    }
                    Screen::Working(message) => {
                        render_title_bar(ui);
                        ui.separator();
                        ui.colored_label(COLOR_INFO, message);
                        ui.separator();
                        ui.label("The window may appear frozen — this is expected. Please wait…");
                        self.tpm_work_pending = true;
                        ui.ctx().request_repaint();
                    }
                    Screen::Locked { error, signing_note } => {
                        let workdir = workdir_ref.expect("workdir resolved when Locked");
                        // Read active slot base from sealed blob (once).
                        if self.active_slot_base.is_none() && workdir.sealed_blob_path().is_file() {
                            if let Ok(bytes) = std::fs::read(workdir.sealed_blob_path()) {
                                if let Ok(blob) = keestart_core::protector::SealedBlob::from_bytes(&bytes) {
                                    if let Some(slot_bytes) = blob.payload().get(0..4) {
                                        if let Ok(arr) = <[u8; 4]>::try_from(slot_bytes) {
                                            self.active_slot_base = Some(u32::from_le_bytes(arr));
                                        }
                                    }
                                }
                            }
                        }

                        render_title_bar(ui);
                        ui.separator();

                        // Is PIN auth (shows text field)?
                        let is_pin = protector_ref.auth_prompt_kind()
                            == keestart_core::protector::AuthPromptKind::Pin;

                        // Auth row.
                        ui.horizontal(|ui| {
                            ui.label("Auth:");
                            let locked_tooltip = protector_threat_tooltip(
                                protector_ref,
                                lockout.clone(),
                            );
                            let resp = ui.colored_label(COLOR_AUTH_LOCKED, protector_full_label(protector_ref));
                            resp.on_hover_text(format!("Locked. Authenticate to unlock.\n{}", locked_tooltip));
                            if is_pin {
                                let pw_flag = !self.pin_reveal;
                                ui.add_space(4.0);
                                ui.label("PIN:");
                                let pin_edit = egui::TextEdit::singleline(&mut self.pin_buf)
                                    .password(pw_flag)
                                    .desired_width(80.0)
                                    .id(egui::Id::unique("locked_pin"));
                                let pin_resp = ui.add(pin_edit);
                                if pin_resp.lost_focus() && enter_pressed {
                                    pin_resp.request_focus();
                                }
                                if ui.button("\u{1F441}").on_hover_text("Toggle PIN visibility").clicked() {
                                    self.pin_reveal = !self.pin_reveal;
                                }
                            }
                            ui.add_space(8.0);
                            let authenticate_btn = ui
                                .button("Authenticate")
                                .on_hover_text("Unlock the private store (Touch ID / Windows Hello / TPM PIN).");
                            // Focus the Authenticate button on Windows/macOS so the
                            // user can press Enter to unlock.
                            if self.authenticate_focus_requested {
                                self.authenticate_focus_requested = false;
                                authenticate_btn.request_focus();
                            }
                            if authenticate_btn.clicked()
                                || (is_pin && enter_pressed && !self.pin_buf.trim().is_empty())
                            {
                                protector_ref.set_pin(secrecy::SecretString::from(self.pin_buf.clone()));
                                match locked::unlock(protector_ref, workdir) {
                                    Ok(main) => {
                                        self.pin_buf.clear();
                                        self.pin_reveal = false;
                                        if self.autostart_mode {
                                            // Autostart: spawn KeePassXC and exit immediately.
                                            spawn_and_exit(&main);
                                            // unreachable — spawn_and_exit calls process::exit
                                        }
                                        next_screen = Some(Screen::Main(main));
                                    }
                                    Err(e) => {
                                        notify_items.push(notify(NotificationKind::Error(format!("Unlock failed:\n{e}"))));
                                        // A failed auth attempt can change the DA lockout
                                        // counter — refresh once and warn (event-driven).
                                        self.cached_lockout = self.protector.lockout_status();
                                        maybe_warn_lockout(
                                            self.cached_lockout.as_ref(),
                                            &mut notify_items,
                                            &mut self.lockout_warned,
                                        );
                                        *error = Some(e);
                                    }
                                }
                                *signing_note = None;
                            }
                            render_integrity_status(
                                ui,
                                &mut self.notifications,
                                &mut self.pending_renew,
                                &mut self.cached_cert_secs,
                                &mut self.cached_profile_secs,
                                &mut self.last_cert_refresh,
                            );
                        });

                        if locked::render_key_mismatch(ui, protector_ref, workdir, error, &mut self.notifications) {
                            next_screen = Some(Screen::Initialize);
                        }
                        if let Some(note) = signing_note.take() {
                            notify_items.push(notify(NotificationKind::Success(note)));
                        }

                        // Reset + TPM Manager section.
                        ui.separator();
                        ui.colored_label(COLOR_WARNING, "Forgot your PIN or hardware changed?");
                        ui.horizontal(|ui| {
                            if ui.button("Reset all").on_hover_text(
                                    "WARNING: This deletes KeeStart's private store and hardware key. Your KeePassXC databases are NOT affected.",
                                ).clicked() {
                                self.confirm_reset = true;
                            }
                            if protector_ref.slot_management_capable()
                                && ui.button("Manage TPM Slots").on_hover_text("View and manage TPM persistent handle slots.").clicked() {
                                next_screen = Some(Screen::SlotManager { return_to: ReturnScreen::Locked });
                            }
                        });

                        if self.confirm_reset {
                            ui.colored_label(COLOR_WARNING, "This deletes ALL secrets KeeStart stores locally on this device:");
                            ui.label("\u{2022} the private store with all registered main-database credentials");
                            ui.label("\u{2022} the hardware-protected master secret and its Protector key");
                            ui.label("\u{2022} the autostart registration");
                            ui.colored_label(COLOR_INFO, "Your KeePassXC database files on disk are NOT touched.");
                            ui.horizontal(|ui| {
                                if ui.button("Reset all").clicked() {
                                    self.confirm_reset = false;
                                    match perform_reset_all(protector_ref, workdir) {
                                        Ok(()) => {
                                            notify_items.push(notify(NotificationKind::Success(
                                                "Store reset. Set up again.".to_string(),
                                            )));
                                            next_screen = Some(Screen::Initialize);
                                        }
                                        Err(e) => {
                                            notify_items.push(notify(NotificationKind::Error(e)));
                                        }
                                    }
                                }
                                if ui.button("Cancel").clicked() {
                                    self.confirm_reset = false;
                                }
                            });
                        }

                        render_screen_notifications(ui, &mut self.notifications);
                    }
                    Screen::Initialize => {
                        let workdir = workdir_ref.expect("workdir resolved when Initialize");
                        render_title_bar(ui);
                        ui.separator();
                        render_auth_row(ui, protector_ref, COLOR_AUTH_UNINIT, "Not yet initialized. Use the steps below to set it up.");
                        ui.separator();

                        if !self.init_lockout_shown {
                            self.init_lockout_shown = true;
                            if let Some(warning) = protector_ref.lockout_status().and_then(|s| s.lockout_warning) {
                                self.notifications.push(notify(NotificationKind::Error(warning)));
                            }
                        }

                        // Scan the TPM slot table at most once per Initialize
                        // entry — 16 blocking TPM operations, never per frame.
                        if !self.slots_scanned && protector_ref.slot_management_capable() {
                            self.slots_scanned = true;
                            if self.selected_slot.is_none() {
                                if let Ok(slots) = protector_ref.scan_slots() {
                                    self.selected_slot = slots
                                        .iter()
                                        .find(|s| s.status == keestart_core::protector::SlotStatus::Empty)
                                        .map(|s| s.base_handle);
                                }
                            }
                        }

                        let t = initialize::render_initialize(
                            ui, protector_ref, workdir, self.two_step_init,
                            &mut self.init_phase, &mut self.pin_buf, &mut self.pin_confirm_buf,
                            &mut self.pin_reveal, &mut self.selected_slot, &mut self.notifications,
                            enter_pressed,
                        );
                        if let Some(next) = t {
                            next_screen = Some(next);
                        }
                        render_screen_notifications(ui, &mut self.notifications);
                    }
                    Screen::SlotManager { return_to } => {
                        let show_select = matches!(return_to, ReturnScreen::Initialize);
                        let ret = return_to.clone();
                        render_title_bar(ui);
                        ui.separator();

                        if self.cached_slots.is_none() {
                            self.cached_slots = protector_ref.scan_slots().ok();
                        }

                        let action = slot_manager::render_slot_manager_cached(
                            ui, protector_ref, self.cached_slots.as_ref(),
                            &mut self.selected_slot, show_select,
                            &mut self.pending_delete_slot, &mut self.notifications,
                            self.active_slot_base,
                        );
                        match action {
                            Some(slot_manager::SlotManagerAction::SlotDeleted(_)) => {
                                self.cached_slots = None;
                            }
                            Some(slot_manager::SlotManagerAction::ActiveSlotDestroyed) => {
                                let workdir = workdir_ref.expect("workdir resolved");
                                match perform_reset_all(protector_ref, workdir) {
                                    Ok(()) => {
                                        self.active_slot_base = None;
                                        self.cached_slots = None;
                                        self.notifications.push(notify(NotificationKind::Success(
                                            "Active slot deleted — full reset performed. Set up again.".to_string(),
                                        )));
                                        next_screen = Some(Screen::Initialize);
                                    }
                                    Err(e) => {
                                        self.notifications.push(notify(NotificationKind::Error(e)));
                                    }
                                }
                            }
                            Some(slot_manager::SlotManagerAction::Back) => {
                                self.cached_slots = None;
                                next_screen = match ret {
                                    ReturnScreen::Initialize => Some(Screen::Initialize),
                                    ReturnScreen::Locked => Some(Screen::Locked { error: None, signing_note: None }),
                                };
                            }
                            None => {}
                        }
                        render_screen_notifications(ui, &mut self.notifications);
                    }
                    Screen::Main(main) => {
                        let workdir = workdir_ref.expect("workdir resolved when Main");
                        // No TPM interactions on the Main screen — the store is
                        // already unlocked and lockout state only matters at
                        // unlock time (event-driven on the Locked screen).
                        use unlocked::MainAction;
                        let action = unlocked::render_main(ui, protector_ref, workdir, main, enter_pressed);
                        if main.open_slot_manager {
                            main.open_slot_manager = false;
                            // Slot Manager entry from Unlocked intentionally redirects to
                            // Locked on return — see ReturnScreen::Locked doc comment.
                            next_screen = Some(Screen::SlotManager { return_to: ReturnScreen::Locked });
                        } else {
                            match action {
                                MainAction::Lock => {
                                    self.pin_buf.clear();
                                    self.lockout_warned = false;
                                    next_screen = Some(Screen::Locked { error: None, signing_note: None });
                                }
                                MainAction::Reset => {
                                    // The user completed "Reset all" — abandon the
                                    // stale MainScreen and go straight to setup, with
                                    // the same confirmation the Locked-screen reset shows.
                                    self.notifications.push(notify(NotificationKind::Success(
                                        "Store reset. Set up again.".to_string(),
                                    )));
                                    next_screen = Some(Screen::Initialize);
                                }
                                MainAction::None => {
                                    if main.store_missing {
                                        next_screen = Some(Screen::Initialize);
                                    }
                                }
                            }
                        }
                    }
                }

                self.notifications.append(&mut notify_items);
                if let Some(next) = next_screen {
                    // Clearing focus on a screen transition is required: the
                    // previously-focused widget (e.g. the Lock button) is
                    // removed from the tree, and a stale focus ID that is no
                    // longer in the node list makes accesskit panic ("Focused
                    // ID is not in the node list"). The next screen then
                    // re-requests focus on its own input (PIN field on Linux).
                    ui.memory_mut(|mem| mem.stop_text_input());
                    if matches!(&next, Screen::Initialize) {
                        self.init_phase = 0;
                        self.pin_buf.clear();
                        self.pin_confirm_buf.clear();
                        self.pin_reveal = false;
                        // `init_lockout_shown` is intentionally NOT reset here:
                        // re-entering Initialize after Slot Manager (or after a
                        // key-mismatch redirect) must not re-surface the one-time
                        // DA-lockout warning. It stays false only on a fresh session.
                        self.slots_scanned = false;
                        self.pin_focus_requested = true;
                    } else if matches!(&next, Screen::Locked { .. }) {
                        // Lockout state only changes via this app's own auth
                        // attempts during unlock — refresh once on entry.
                        self.cached_lockout = self.protector.lockout_status();
                        self.pin_focus_requested = true;
                    }
                    self.screen = next;
                }
            });
        });
    }
}
