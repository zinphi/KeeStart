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

/// The state machine for the Switch/Close flow.
pub enum SwitchPhase {
    Idle,
    Closing {
        lock_child: Option<std::process::Child>,
        pid: keepassxc::Pid,
        deadline: std::time::Instant,
    },
}

/// The target entry for a pending switch (what to spawn after closing).
pub struct SwitchTarget {
    pub title: String,
    pub main_db_path: PathBuf,
    pub keyfile_path: Option<PathBuf>,
    pub password: SecretString,
}

/// Helper to create a notification.
fn notify(kind: NotificationKind) -> Notification {
    Notification {
        kind,
        created_at: std::time::Instant::now(),
    }
}

/// Poll the KeePassXC close state machine each frame.
pub fn tick_switch(workdir: &Workdir, main: &mut MainScreen) {
    let SwitchPhase::Closing {
        lock_child,
        pid,
        deadline,
    } = &mut main.switch_phase
    else {
        return;
    };

    if let Some(child) = lock_child {
        match child.try_wait() {
            Ok(Some(_)) => *lock_child = None,
            Ok(None) => {}
            Err(_) => *lock_child = None,
        }
    }

    if !keepassxc::is_running_by_pid(*pid) {
        let target = main.switch_target.take();
        main.switch_phase = SwitchPhase::Idle;
        if let Some(target) = target {
            spawn_target(workdir, main, &target);
        }
        return;
    }

    if std::time::Instant::now() >= *deadline {
        main.switch_phase = SwitchPhase::Idle;
        main.switch_target = None;
        main.notifications.push(notify(NotificationKind::Error(
            "KeePassXC did not close in time — close it manually and retry".to_string(),
        )));
    }
}

/// Spawn the target KeePassXC process for a switch/activate action.
fn spawn_target(_workdir: &Workdir, main: &mut MainScreen, target: &SwitchTarget) {
    let Some(kx_path) = &main.keepassxc_path else {
        main.notifications.push(notify(NotificationKind::Error(
            "KeePassXC path not detected yet".to_string(),
        )));
        return;
    };
    match keepassxc::spawn(
        kx_path,
        &target.main_db_path,
        target.keyfile_path.as_deref(),
        &target.password,
    ) {
        Ok(_) => {
            main.notifications
                .push(notify(NotificationKind::Success(format!(
                    "Switched to '{}'",
                    target.title
                ))));
        }
        Err(e) => {
            main.notifications
                .push(notify(NotificationKind::Error(format!(
                    "Failed to relaunch KeePassXC: {e}"
                ))));
        }
    }
}

/// Close KeePassXC without reopening anything (used by the Close button).
pub fn close_keepassxc(_workdir: &Workdir, main: &mut MainScreen) {
    let Some(kx_path) = &main.keepassxc_path else {
        return;
    };
    if let Some(pid) = keepassxc::is_running(kx_path) {
        // Push a single "Closing" notification (not per-frame).
        main.notifications.push(notify(NotificationKind::Closing));
        let lock_child = std::process::Command::new(kx_path)
            .arg("--lock")
            .stdin(std::process::Stdio::null())
            .spawn()
            .ok();
        keepassxc::request_close(pid);
        main.switch_phase = SwitchPhase::Closing {
            lock_child,
            pid,
            deadline: std::time::Instant::now() + Duration::from_secs(8),
        };
    }
}

/// Execute the switch: update the active entry, close KeePassXC if running,
/// then spawn the new entry.
pub fn begin_switch(workdir: &Workdir, main: &mut MainScreen, target: uuid::Uuid) {
    use keestart_core::secret::master_secret_to_password;

    let Some(state) = &mut main.unlocked else {
        main.notifications.push(notify(NotificationKind::Error(
            "No store loaded".to_string(),
        )));
        return;
    };

    let entry = state.store.entries().find(|e| e.id == target);
    let Some(entry) = entry else {
        main.notifications.push(notify(NotificationKind::Error(
            "Entry no longer exists".to_string(),
        )));
        return;
    };
    let password = match state.store.entry_password(target) {
        Ok(pw) => pw,
        Err(e) => {
            main.notifications
                .push(notify(NotificationKind::Error(e.to_string())));
            return;
        }
    };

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

    let kx_path = match &main.keepassxc_path {
        Some(p) => p.clone(),
        None => {
            main.notifications.push(notify(NotificationKind::Error(
                "KeePassXC path not detected yet".to_string(),
            )));
            return;
        }
    };

    if let Some(pid) = keepassxc::is_running(&kx_path) {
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
    } else {
        match keepassxc::spawn(
            &kx_path,
            &entry.main_db_path,
            entry.keyfile_path.as_deref(),
            &password,
        ) {
            Ok(_) => {
                main.notifications
                    .push(notify(NotificationKind::Success(format!(
                        "Switched to '{}'",
                        entry.title
                    ))));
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
