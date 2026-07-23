//! MainScreen state and the main management screen orchestrator.
//!
//! The `MainScreen` struct holds all unlocked-mode state. `render_main`
//! orchestrates the sections: auth, KeePassXC path, autostart, entries,
//! forms, confirmations, and the switch/close flow.

use std::path::PathBuf;
use std::time::Duration;

use eframe::egui;
use uuid::Uuid;
use zeroize::Zeroize;

use keestart_core::kdbx::Store;
use keestart_core::keepassxc;
use keestart_core::protector::Protector;
use keestart_core::secret::MasterSecret;
use keestart_core::workdir::Workdir;

use crate::app::common::*;
use crate::app::switch::{tick_switch, SwitchPhase, SwitchTarget};

pub struct UnlockedState {
    pub store: Store,
    pub master_secret: MasterSecret,
}

pub struct MainScreen {
    pub unlocked: Option<UnlockedState>,
    pub keepassxc_path: Option<PathBuf>,
    pub add_form: Option<super::forms::AddForm>,
    pub modify_form: Option<super::forms::ModifyForm>,
    pub notifications: Vec<Notification>,
    pub selected: Option<Uuid>,
    pub confirm_remove_target: Option<Uuid>,
    pub confirm_reset: bool,
    pub lock_requested: bool,
    pub pending_switch: Option<Uuid>,
    pub switch_phase: SwitchPhase,
    pub switch_target: Option<SwitchTarget>,
    pub last_activity: std::time::Instant,
    pub timeout_secs: u64,
}

impl MainScreen {
    pub fn first_run() -> Self {
        Self {
            unlocked: None,
            keepassxc_path: keepassxc::resolve_path(None).ok(),
            add_form: Some(super::forms::AddForm::new()),
            modify_form: None,
            notifications: Vec::new(),
            selected: None,
            confirm_remove_target: None,
            confirm_reset: false,
            lock_requested: false,
            pending_switch: None,
            switch_phase: SwitchPhase::Idle,
            switch_target: None,
            last_activity: std::time::Instant::now(),
            timeout_secs: 60,
        }
    }

    pub fn unlocked(unlocked: UnlockedState) -> Self {
        let keepassxc_path = unlocked
            .store
            .keepassxc_path()
            .or_else(|| keepassxc::resolve_path(None).ok());
        let selected = unlocked.store.active_entry();
        // Load persisted timeout from store (defaults to 60 if not set).
        let timeout_secs = unlocked.store.timeout_secs();
        Self {
            unlocked: Some(unlocked),
            keepassxc_path,
            add_form: None,
            modify_form: None,
            notifications: Vec::new(),
            selected,
            confirm_remove_target: None,
            confirm_reset: false,
            lock_requested: false,
            pending_switch: None,
            switch_phase: SwitchPhase::Idle,
            switch_target: None,
            last_activity: std::time::Instant::now(),
            timeout_secs,
        }
    }

    pub fn reset_idle(&mut self) {
        self.last_activity = std::time::Instant::now();
    }
}

/// Render the main management screen.
///
/// Returns `true` if the store was locked (transition to `Screen::Locked`).
pub fn render_main(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    main: &mut MainScreen,
) -> bool {
    if main.unlocked.is_some() {
        if ui.input(|i| {
            i.pointer.any_pressed()
                || i.events
                    .iter()
                    .any(|e| matches!(e, egui::Event::Key { .. }))
        }) {
            main.reset_idle();
        }
        // Only check timeout if auto-lock is enabled (timeout_secs > 0).
        if main.timeout_secs > 0
            && main.last_activity.elapsed() >= Duration::from_secs(main.timeout_secs)
        {
            main.lock_requested = true;
        }
    }

    if main.unlocked.is_some() {
        ui.ctx().request_repaint_after(Duration::from_secs(1));
    }

    tick_switch(workdir, main);

    render_title_bar(ui);
    ui.separator();
    crate::app::auth_section::render_protector_row(ui, workdir, main);
    ui.separator();
    crate::app::keepassxc_section::render_keepassxc_row(ui, workdir, main);
    ui.separator();
    crate::app::autostart_section::render_autostart_row(ui, main);
    ui.separator();
    crate::app::entries_section::render_entries(ui, workdir, main);

    if main.add_form.is_some() {
        let MainScreen {
            add_form,
            unlocked,
            keepassxc_path,
            notifications,
            selected,
            ..
        } = &mut *main;
        crate::app::forms::render_add_form(
            ui,
            protector,
            workdir,
            add_form,
            unlocked,
            keepassxc_path,
            notifications,
            selected,
        );
    }
    if main.modify_form.is_some() {
        let MainScreen {
            modify_form,
            unlocked,
            notifications,
            selected,
            ..
        } = &mut *main;
        crate::app::forms::render_modify_form(
            ui,
            workdir,
            modify_form,
            unlocked,
            notifications,
            selected,
        );
    }

    crate::app::confirm::render_confirm_remove(ui, workdir, main);
    crate::app::confirm::render_confirm_switch(ui, workdir, main);
    crate::app::confirm::render_confirm_reset(ui, protector, workdir, main);

    // --- Notification bar at the very bottom ---
    render_screen_notifications(ui, &mut main.notifications);

    // Handle manual lock or inactivity timeout.
    if main.lock_requested {
        main.lock_requested = false;
        if let Some(state) = &mut main.unlocked {
            state.master_secret.zeroize();
        }
        main.unlocked = None;
        main.switch_phase = SwitchPhase::Idle;
        main.notifications.clear();
        return true;
    }

    false
}
