//! MainScreen state and the main management screen orchestrator.
//!
//! The `MainScreen` struct holds all unlocked-mode state: the decrypted store,
//! the KeePassXC path, add/modify forms, notifications, and the switch/close
//! flow state machine. `render_main` orchestrates all the sub-sections in the
//! correct vertical layout.

use std::path::PathBuf;
use std::time::Duration;

use eframe::egui;
use uuid::Uuid;
use zeroize::Zeroize;

use keestart_core::autostart;
use keestart_core::kdbx::Store;
use keestart_core::keepassxc;
use keestart_core::protector::Protector;
use keestart_core::secret::MasterSecret;
use keestart_core::workdir::Workdir;

use crate::app::common::*;
use crate::app::switch::{tick_switch, SwitchPhase, SwitchTarget};

/// The decrypted, in-memory state of an unlocked store.
///
/// Contains the parsed `Store` (all entries, settings) and the raw 256-bit
/// `MasterSecret` needed to re-encrypt and persist changes back to disk.
pub struct UnlockedState {
    /// The parsed KDBX store with all entries, settings, and encrypted passwords.
    pub store: Store,
    /// The raw 256-bit CSPRNG master secret. Used to re-derive the store
    /// password when writing changes back to disk. Zeroized on lock.
    pub master_secret: MasterSecret,
}

/// The complete state of the main (unlocked) management screen.
///
/// This struct holds everything that's only relevant when the store is
/// unlocked — forms, confirmations, the switch/close state machine, idle
/// tracking, and per-screen notifications.
pub struct MainScreen {
    /// The unlocked store state (`None` while locked).
    pub unlocked: Option<UnlockedState>,
    /// Resolved path to the KeePassXC executable (`None` if not yet found).
    pub keepassxc_path: Option<PathBuf>,
    /// The inline "Add a main database" form (open when `Some`).
    pub add_form: Option<super::forms::AddForm>,
    /// The inline "Modify entry" form (open when `Some`).
    pub modify_form: Option<super::forms::ModifyForm>,
    /// Per-frame notifications for this screen (success/error messages).
    pub notifications: Vec<Notification>,
    /// The currently-selected entry ID in the entry list.
    pub selected: Option<Uuid>,
    /// When `Some`, the "Confirm remove" dialog is shown for this entry.
    pub confirm_remove_target: Option<Uuid>,
    /// When `true`, the "Reset all" confirmation dialog is shown.
    pub confirm_reset: bool,
    /// When `true`, transition to SlotManager (set by "Manage TPM Slots" button).
    pub open_slot_manager: bool,
    /// Set to `true` by the manual Lock button or auto-lock timeout.
    /// Handled at the end of `render_main`.
    pub lock_requested: bool,
    /// When `Some`, the user clicked "Open"/"Set active" while KeePassXC
    /// is running — the switch confirmation dialog is shown.
    pub pending_switch: Option<Uuid>,
    /// The switch/close state machine (polled every frame by `tick_switch`).
    pub switch_phase: SwitchPhase,
    /// The target entry to spawn after KeePassXC is closed.
    pub switch_target: Option<SwitchTarget>,
    /// Timestamp of the last user interaction (pointer or keyboard event).
    /// Used to implement auto-lock after inactivity.
    pub last_activity: std::time::Instant,
    /// Auto-lock timeout in seconds (0 = disabled, persisted in the store).
    pub timeout_secs: u64,
    /// Cached KeePassXC running status, refreshed every few seconds to keep
    /// the passive "currently open" marker fresh without a per-frame
    /// `/proc` scan.
    pub cached_keepassxc_running: bool,
    /// When `cached_keepassxc_running`/`store_missing` were last refreshed
    /// (used to throttle the underlying `/proc` scan; the active switch/close
    /// flow polls `is_running_by_pid` directly instead).
    last_cache_refresh: std::time::Instant,
    /// Cached `store.kdbx` existence — `true` if the file is missing.
    /// Refreshed on the same slow cadence as the KeePassXC-status poll.
    pub store_missing: bool,
    /// Cached autostart registration state. Refreshed only when the app
    /// itself registers/deregisters autostart — never polled per frame.
    pub cached_autostart: bool,
}

/// The outcome of a single frame of the main management screen.
///
/// Used by `App` to decide whether to stay on the Main screen, transition to
/// the Locked screen (store locked), or jump to the Initialize screen (the
/// user completed a full reset — the `MainScreen` state is no longer valid).
pub enum MainAction {
    /// Stay on the Main screen.
    None,
    /// The store was locked — transition to `Screen::Locked`.
    Lock,
    /// The user confirmed and completed "Reset all" — transition to
    /// `Screen::Initialize`.
    Reset,
}

impl MainScreen {
    /// Create a MainScreen from an already-unlocked store.
    ///
    /// Restores the KeePassXC path from the store's settings (falling back
    /// to auto-detection), selects the active entry, and loads the persisted
    /// timeout value. When the store holds no entries yet (the state right
    /// after first-time setup), the Add form is pre-opened so the user can
    /// immediately register their first database.
    #[must_use]
    pub fn unlocked(unlocked: UnlockedState) -> Self {
        // Restore KeePassXC path from store, or auto-detect.
        let keepassxc_path = unlocked
            .store
            .keepassxc_path()
            .or_else(|| keepassxc::resolve_path(None).ok());

        // Pre-select the active entry in the list.
        let selected = unlocked.store.active_entry();

        // Load persisted timeout from store (defaults to 60 if not set).
        let timeout_secs = unlocked.store.timeout_secs();

        // First-run: pre-open the Add form when no database is registered yet.
        let has_entries = unlocked.store.entries().next().is_some();
        let add_form = if has_entries {
            None
        } else {
            Some(super::forms::AddForm::default())
        };

        // Seed the autostart checkbox from the path-aware status: it reflects
        // `true` only when the OS entry points at the current executable
        // (not a stale path from a previous location).
        let cached_autostart = std::env::current_exe()
            .ok()
            .and_then(|exe| autostart::status(&exe).ok())
            .is_some_and(|s| s == autostart::AutostartStatus::RegisteredHere);

        Self {
            unlocked: Some(unlocked),
            keepassxc_path,
            add_form,
            modify_form: None,
            notifications: Vec::new(),
            selected,
            confirm_remove_target: None,
            confirm_reset: false,
            open_slot_manager: false,
            lock_requested: false,
            pending_switch: None,
            switch_phase: SwitchPhase::Idle,
            switch_target: None,
            last_activity: std::time::Instant::now(),
            timeout_secs,
            cached_keepassxc_running: false,
            // Expired so the first rendered frame refreshes the KeePassXC
            // running state immediately (the passive poll below is throttled
            // to ~5 s, but opening the Main screen is a critical transition
            // that must reflect reality at once).
            last_cache_refresh: std::time::Instant::now() - Duration::from_secs(5),
            store_missing: false,
            cached_autostart,
        }
    }

    /// Reset the idle timer to the current time.
    ///
    /// Called whenever the user interacts with the UI (pointer press or key
    /// event). Prevents the auto-lock from triggering.
    pub fn reset_idle(&mut self) {
        self.last_activity = std::time::Instant::now();
    }

    /// Refresh the passively-cached KeePassXC running state and the
    /// `store.kdbx` existence check immediately, resetting the throttle
    /// window.
    ///
    /// Used by both the periodic ~5 s poll and by critical transitions
    /// (Main screen open, after close/open/reload) so the UI never reflects
    /// a stale "currently open"/"store missing" state.
    pub fn refresh_status(&mut self, workdir: &Workdir) {
        self.cached_keepassxc_running = self
            .keepassxc_path
            .as_deref()
            .and_then(keepassxc::is_running)
            .is_some();
        // `store.kdbx` may be deleted externally (e.g. by a reset or manual
        // cleanup); a missing store means we must fall back to Initialize.
        self.store_missing = !workdir.store_path().is_file();
        self.last_cache_refresh = std::time::Instant::now();
    }
}

/// Render the main management screen.
///
/// This is the orchestrator for all unlocked-mode UI. Layout (top to bottom):
/// 1. Title bar ("KeeStart — Platform-secured...")
/// 2. Auth row (protector backend + Lock button + auto-lock timeout)
/// 3. KeePassXC path row (Found/Missing, Re-detect, Browse, Autostart)
/// 4. Entry list + action buttons
/// 5. Add/Modify forms (if open)
/// 6. Confirmation dialogs (remove, switch, reset)
/// 7. Notification bar
///
/// Also handles auto-lock: if `timeout_secs` is non-zero and no user
/// interaction has occurred within that time window, the store is locked.
///
/// Returns a [`MainAction`] describing the screen outcome for the caller.
pub fn render_main(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    main: &mut MainScreen,
    enter_pressed: bool,
) -> MainAction {
    // ── Auto-lock idle tracking ─────────────────────────────────────
    // Only track activity when the store is actually unlocked.
    if main.unlocked.is_some() {
        // Detect any user interaction (pointer press or keyboard event).
        if ui.input(|i| {
            i.pointer.any_pressed()
                || i.events
                    .iter()
                    .any(|e| matches!(e, egui::Event::Key { .. }))
        }) {
            main.reset_idle();
        }

        // Check if auto-lock timeout has elapsed (0 = disabled).
        if main.timeout_secs > 0
            && main.last_activity.elapsed() >= Duration::from_secs(main.timeout_secs)
        {
            main.lock_requested = true;
        }
    }

    // ── Request 1-second repaints for auto-lock countdown ───────────
    // This keeps the "Auto-lock: 42s" display updating in real-time.
    if main.unlocked.is_some() {
        ui.ctx().request_repaint_after(Duration::from_secs(1));
    }

    // ── Poll the KeePassXC close state machine ───────────────────────
    // Non-blocking: checks if KeePassXC has exited and spawns the target.
    tick_switch(workdir, main);

    // ── Refresh KeePassXC running status (throttled to ~5 s) ─────────
    // The /proc scan behind is_running() is expensive — keep it on a slow
    // cadence. The auto-lock countdown still repaints at 1 Hz above, but the
    // scan itself only runs every few seconds; critical transitions call
    // `refresh_status` directly for immediate freshness.
    let now = std::time::Instant::now();
    if now.duration_since(main.last_cache_refresh).as_millis() >= 5000 {
        main.refresh_status(workdir);
    }

    // ── Render all sections in order ─────────────────────────────────
    render_title_bar(ui);
    ui.separator();
    crate::app::auth_section::render_protector_row(ui, protector, workdir, main);
    ui.separator();
    crate::app::keepassxc_section::render_keepassxc_section(ui, workdir, main);
    ui.separator();
    crate::app::entries_section::render_entries(ui, workdir, main);

    // ── Add form (only rendered when open) ──────────────────────────
    if main.add_form.is_some() {
        // Destructure to borrow only the fields the form needs.
        let MainScreen {
            add_form,
            unlocked,
            keepassxc_path,
            notifications,
            selected,
            cached_autostart,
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
            cached_autostart,
            enter_pressed,
        );
    }

    // ── Modify form (only rendered when open) ───────────────────────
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

    // ── Confirmation dialogs (conditional) ──────────────────────────
    crate::app::confirm::render_confirm_remove(ui, workdir, main);
    crate::app::confirm::render_confirm_switch(ui, workdir, main);
    // Returns `true` when the user completed "Reset all" — the store and
    // protector key are gone, so this MainScreen must be abandoned.
    let reset = crate::app::confirm::render_confirm_reset(ui, protector, workdir, main);

    // ── Notification bar at the very bottom ─────────────────────────
    render_screen_notifications(ui, &mut main.notifications);

    // ── Reset all completed: transition to Initialize immediately ───
    // Do NOT keep this screen alive — it would briefly render an
    // "unlocked-stale" Main (orange auth, pre-opened Add dialog) until the
    // slow store-missing poll noticed the deletions and switched screens.
    if reset {
        main.unlocked = None;
        main.switch_phase = SwitchPhase::Idle;
        main.notifications.clear();
        return MainAction::Reset;
    }

    // ── Handle lock (manual button or auto-lock timeout) ────────────
    if main.lock_requested {
        main.lock_requested = false;

        // Zeroize the master secret to prevent memory leaks.
        if let Some(state) = &mut main.unlocked {
            state.master_secret.zeroize();
        }

        // Clear all volatile state — a fresh `MainScreen` will be created
        // when the user unlocks again.
        main.unlocked = None;
        main.switch_phase = SwitchPhase::Idle;
        main.notifications.clear();

        return MainAction::Lock;
    }

    MainAction::None
}
