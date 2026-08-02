//! Switch/Close flow: state machine, polling, and process lifecycle.
//!
//! The `SwitchPhase` state machine runs in the frameloop (no blocking threads).
//! On close: fire `--lock` + `request_close()`, poll until process exits or
//! deadline expires. On success, spawn the target entry.

use std::path::PathBuf;
use std::time::Duration;

use keestart_core::keepassxc;
use keestart_core::secret::SecretString;
use keestart_core::workdir::Workdir;

use crate::app::common::*;
use crate::app::unlocked::MainScreen;

/// The state machine controlling KeePassXC process lifecycle transitions.
///
/// Runs entirely in the egui frameloop — no blocking threads. The GUI calls
/// `tick_switch()` every frame to advance the state.
///
/// State transitions:
/// - `Idle` → `Closing` when user initiates a switch or close action
/// - `Closing` → `Idle` when KeePassXC exits (success) or deadline passes (failure)
pub enum SwitchPhase {
    /// No switch in progress — KeePassXC is either running or not.
    Idle,
    /// A graceful close is in progress. The `lock_child` process sends
    /// `keepassxc-cli lock` to lock the database before closing, and
    /// `keepassxc --request-close` has been sent to the main window.
    Closing {
        /// Subprocess that ran `keepassxc-cli lock` (non-blocking).
        /// Set to `None` when the child exits.
        lock_child: Option<std::process::Child>,
        /// The PID of the main KeePassXC window we're waiting on.
        pid: keepassxc::Pid,
        /// After this deadline, give up and show an error (default: 8 seconds).
        deadline: std::time::Instant,
    },
}

/// The target entry for a pending switch (what to spawn after closing).
/// The target entry for a pending switch (what to spawn after closing).
///
/// Stored when KeePassXC is currently running and the user wants to switch
/// to a different database. `tick_switch()` consumes this once the old
/// process has exited.
pub struct SwitchTarget {
    /// The human-readable entry title (shown in notifications).
    pub title: String,
    /// Absolute path to the `.kdbx` file to open.
    pub main_db_path: PathBuf,
    /// Optional absolute path to a keyfile for the database.
    pub keyfile_path: Option<PathBuf>,
    /// The database password (piped via stdin — never on argv).
    pub password: SecretString,
}

/// Poll the KeePassXC close state machine each frame.
///
/// Called from the main render loop. When in `SwitchPhase::Closing`:
/// 1. Check if the `--lock` child process has exited (non-blocking `try_wait`).
/// 2. Check if the main KeePassXC process has exited (via `is_running_by_pid`).
/// 3. If KeePassXC exited → spawn the target entry (if any).
/// 4. If the deadline passed → give up and show an error.
pub fn tick_switch(workdir: &Workdir, main: &mut MainScreen) {
    // Only run if we're actually in the Closing phase.
    let SwitchPhase::Closing {
        lock_child,
        pid,
        deadline,
    } = &mut main.switch_phase
    else {
        return;
    };

    // ── Step 1: check if the `--lock` child finished ─────────────────
    if let Some(child) = lock_child {
        match child.try_wait() {
            Ok(Some(_)) => *lock_child = None, // Child exited — done.
            Ok(None) => {}                     // Still running.
            Err(_) => *lock_child = None,      // Error — give up on the child.
        }
    }

    // ── Step 2: check if the main KeePassXC process exited ───────────
    if !keepassxc::is_running_by_pid(*pid) {
        // Process is gone — take the pending target and spawn it.
        let target = main.switch_target.take();
        main.switch_phase = SwitchPhase::Idle;
        // Dismiss the "Closing KeePassXC..." notification now that the close
        // is complete (the Closing notification has no automated cleanup and
        // would otherwise linger until its 30-second auto-dismiss).
        main.notifications
            .retain(|n| !matches!(n.kind, NotificationKind::Closing));
        if let Some(target) = target {
            spawn_target(workdir, main, &target);
        } else {
            // Pure close (no switch target) — notify the user that KeePassXC
            // was closed successfully.
            main.notifications.push(notify(NotificationKind::Success(
                "KeePassXC closed".to_string(),
            )));
        }
        // Critical transition: the close completed (and possibly a new instance
        // was spawned). Refresh the cached running state immediately instead of
        // waiting up to the 5 s passive poll for the "currently open" marker.
        main.refresh_status(workdir);
        return;
    }

    // ── Step 3: deadline check ───────────────────────────────────────
    if std::time::Instant::now() >= *deadline {
        main.switch_phase = SwitchPhase::Idle;
        main.switch_target = None;
        main.notifications.push(notify(NotificationKind::Error(
            "KeePassXC did not close in time.\nClose it manually and retry.".to_string(),
        )));
    }
}

/// Spawn the target KeePassXC process for a switch/activate action.
///
/// Called after KeePassXC has been successfully closed. Uses
/// `keepassxc::spawn` which pipes the password via stdin (never on argv).
fn spawn_target(_workdir: &Workdir, main: &mut MainScreen, target: &SwitchTarget) {
    // Guard: we can't spawn without knowing where KeePassXC is.
    let Some(kx_path) = &main.keepassxc_path else {
        main.notifications.push(notify(NotificationKind::Error(
            "KeePassXC path not detected yet".to_string(),
        )));
        return;
    };

    // Spawn KeePassXC with the target entry's credentials.
    match keepassxc::spawn(
        kx_path,
        &target.main_db_path,
        target.keyfile_path.as_deref(),
        &target.password,
    ) {
        Ok(_) => {
            main.notifications
                .push(notify(NotificationKind::Success(format!(
                    "Opening KeePassXC with '{}'",
                    target.title
                ))));
        }
        Err(e) => {
            main.notifications
                .push(notify(NotificationKind::Error(format!(
                    "Failed to relaunch KeePassXC:\n{e}"
                ))));
        }
    }
}

/// Close KeePassXC without reopening anything (used by the Close button).
///
/// Graceful close sequence:
/// 1. Run `keepassxc-cli lock` (non-blocking child process).
/// 2. Send `request_close` to the main window.
/// 3. Enter `SwitchPhase::Closing` with an 8-second deadline.
///
/// After the deadline passes, an error notification is shown.
pub fn close_keepassxc(_workdir: &Workdir, main: &mut MainScreen) {
    // Guard: can't close if we don't know where KeePassXC is.
    let Some(kx_path) = &main.keepassxc_path else {
        return;
    };

    // Only close if KeePassXC is actually running.
    if let Some(pid) = keepassxc::is_running(kx_path) {
        // Push a single "Closing" notification (not per-frame).
        main.notifications.push(notify(NotificationKind::Closing));

        // Fire `keepassxc-cli lock` to lock the database before closing.
        // This is non-blocking — we don't wait for it.
        let lock_child = std::process::Command::new(kx_path)
            .arg("--lock")
            .stdin(std::process::Stdio::null())
            .spawn()
            .ok();

        // Send the graceful close request to the main window.
        keepassxc::request_close(pid);

        // Enter the Closing phase with an 8-second deadline.
        main.switch_phase = SwitchPhase::Closing {
            lock_child,
            pid,
            deadline: std::time::Instant::now() + Duration::from_secs(8),
        };
    }
}

/// Close KeePassXC and reopen the active database.
///
/// Used by the Reload button in the KeePassXC section. Looks up the
/// active entry, triggers the close→spawn flow.
pub fn reload_active(_workdir: &Workdir, main: &mut MainScreen) {
    let Some(state) = &main.unlocked else {
        return;
    };

    let Some(active_id) = state.store.active_entry() else {
        main.notifications.push(notify(NotificationKind::Error(
            "No active database set".to_string(),
        )));
        return;
    };

    // Resolve KeePassXC path.
    let kx_path = match &main.keepassxc_path {
        Some(p) => p.clone(),
        None => {
            main.notifications.push(notify(NotificationKind::Error(
                "KeePassXC path not detected".to_string(),
            )));
            return;
        }
    };

    // Only proceed if KeePassXC is actually running.
    let Some(pid) = keepassxc::is_running(&kx_path) else {
        main.notifications.push(notify(NotificationKind::Error(
            "KeePassXC is not running".to_string(),
        )));
        return;
    };

    // Look up the active entry for credentials + target info.
    let entry = state.store.entries().find(|e| e.id == active_id);
    let Some(entry) = entry else {
        main.notifications.push(notify(NotificationKind::Error(
            "Active entry no longer exists".to_string(),
        )));
        return;
    };

    let password = match state.store.entry_password(active_id) {
        Ok(pw) => pw,
        Err(e) => {
            main.notifications
                .push(notify(NotificationKind::Error(e.to_string())));
            return;
        }
    };

    // Start the close→reopen flow.
    main.notifications.push(notify(NotificationKind::Closing));
    let lock_child = std::process::Command::new(&kx_path)
        .arg("--lock")
        .stdin(std::process::Stdio::null())
        .spawn()
        .ok();
    keepassxc::request_close(pid);

    main.switch_target = Some(SwitchTarget {
        title: entry.title.clone(),
        main_db_path: entry.main_db_path.clone(),
        keyfile_path: entry.keyfile_path.clone(),
        password,
    });
    main.switch_phase = SwitchPhase::Closing {
        lock_child,
        pid,
        deadline: std::time::Instant::now() + Duration::from_secs(8),
    };
}

/// Persist a new active entry in the store without opening anything.
///
/// Called when the user clicks "Set active" on an entry. Only writes
/// the store; does NOT touch KeePassXC at all.
pub fn set_active(workdir: &Workdir, main: &mut MainScreen, target: uuid::Uuid) {
    use keestart_core::secret::master_secret_to_password;

    let Some(state) = &mut main.unlocked else {
        return;
    };

    if state.store.active_entry() == Some(target) {
        return; // Already active — no-op.
    }

    state.store.set_active_entry(Some(target));
    if let Err(e) = workdir.write_store(
        &state.store,
        &master_secret_to_password(&state.master_secret),
    ) {
        main.notifications
            .push(notify(NotificationKind::Error(e.to_string())));
        return;
    }

    // Look up title for the notification.
    if let Some(entry) = state.store.entries().find(|e| e.id == target) {
        main.notifications
            .push(notify(NotificationKind::Success(format!(
                "Active entry set to '{}'",
                entry.title
            ))));
    }
}

/// Execute the switch: update the active entry, close KeePassXC if running,
/// then spawn the new entry.
///
/// Called when the user clicks "Open" on an entry. Triggers one of two paths:
///
/// **KeePassXC NOT running** → directly spawns the new entry.
/// **KeePassXC IS running** → enters `SwitchPhase::Closing` first, then
///   `tick_switch()` will spawn the target once the old process exits.
pub fn begin_switch(workdir: &Workdir, main: &mut MainScreen, target: uuid::Uuid) {
    use keestart_core::secret::master_secret_to_password;

    // ── Validate: store must be loaded ───────────────────────────────
    let Some(state) = &mut main.unlocked else {
        main.notifications.push(notify(NotificationKind::Error(
            "No store loaded".to_string(),
        )));
        return;
    };

    // ── Look up the target entry ─────────────────────────────────────
    let entry = state.store.entries().find(|e| e.id == target);
    let Some(entry) = entry else {
        main.notifications.push(notify(NotificationKind::Error(
            "Entry no longer exists".to_string(),
        )));
        return;
    };

    // ── Retrieve the entry's password (redacted in logs) ────────────
    let password = match state.store.entry_password(target) {
        Ok(pw) => pw,
        Err(e) => {
            main.notifications
                .push(notify(NotificationKind::Error(e.to_string())));
            return;
        }
    };

    // ── Persist the active entry change if needed ────────────────────
    let current_active = state.store.active_entry();
    if current_active != Some(target) {
        state.store.set_active_entry(Some(target));
        if let Err(e) = workdir.write_store(
            &state.store,
            &master_secret_to_password(&state.master_secret),
        ) {
            main.notifications
                .push(notify(NotificationKind::Error(e.to_string())));
            return;
        }
    }

    // ── Resolve KeePassXC path ───────────────────────────────────────
    let kx_path = match &main.keepassxc_path {
        Some(p) => p.clone(),
        None => {
            main.notifications.push(notify(NotificationKind::Error(
                "KeePassXC path not detected yet".to_string(),
            )));
            return;
        }
    };

    // ── Branch: running → graceful close first; not running → spawn ──
    if let Some(pid) = keepassxc::is_running(&kx_path) {
        // KeePassXC IS running — close it gracefully, then spawn.
        main.notifications.push(notify(NotificationKind::Closing));
        let lock_child = std::process::Command::new(&kx_path)
            .arg("--lock")
            .stdin(std::process::Stdio::null())
            .spawn()
            .ok();
        keepassxc::request_close(pid);

        // Store the target so `tick_switch()` spawns it after the close.
        main.switch_target = Some(SwitchTarget {
            title: entry.title.clone(),
            main_db_path: entry.main_db_path.clone(),
            keyfile_path: entry.keyfile_path.clone(),
            password,
        });
        main.switch_phase = SwitchPhase::Closing {
            lock_child,
            pid,
            deadline: std::time::Instant::now() + Duration::from_secs(8),
        };
    } else {
        // KeePassXC is NOT running — spawn immediately.
        match keepassxc::spawn(
            &kx_path,
            &entry.main_db_path,
            entry.keyfile_path.as_deref(),
            &password,
        ) {
            Ok(_) => {
                main.notifications
                    .push(notify(NotificationKind::Success(format!(
                        "Opening KeePassXC with '{}'",
                        entry.title
                    ))));
                // Critical transition: a new KeePassXC instance was started.
                // Refresh the cached running state immediately so the
                // "currently open" marker is correct without waiting for the
                // 5 s passive poll.
                main.refresh_status(workdir);
            }
            Err(e) => {
                main.notifications
                    .push(notify(NotificationKind::Error(format!(
                        "Failed to relaunch KeePassXC: {e}"
                    ))));
            }
        }
    }
}
