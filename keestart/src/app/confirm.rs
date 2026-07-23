//! Confirmation dialogs: remove, switch, reset.

use eframe::egui;

use keestart_core::protector::Protector;
use keestart_core::secret::master_secret_to_password;
use keestart_core::workdir::Workdir;

use crate::app::common::*;
use crate::app::switch;
use crate::app::unlocked::MainScreen;

/// Helper to create a notification.
fn notify(kind: NotificationKind) -> Notification {
    Notification {
        kind,
        created_at: std::time::Instant::now(),
    }
}

/// Render the inline "Confirm remove" warning (orange).
pub fn render_confirm_remove(ui: &mut egui::Ui, workdir: &Workdir, main: &mut MainScreen) {
    let Some(target) = main.confirm_remove_target else {
        return;
    };
    let title = main
        .unlocked
        .as_ref()
        .and_then(|state| state.store.entries().find(|e| e.id == target))
        .map(|e| e.title)
        .unwrap_or_default();

    ui.colored_label(
        COLOR_WARNING,
        format!("Remove '{title}'? This cannot be undone."),
    );
    ui.horizontal(|ui| {
        let confirm = ui
            .button("Confirm remove")
            .on_hover_text("Permanently delete this entry from the store.");
        if confirm.clicked() {
            main.confirm_remove_target = None;
            let result = (|| -> Result<(), String> {
                let state = main
                    .unlocked
                    .as_mut()
                    .ok_or_else(|| "no store loaded".to_string())?;
                state
                    .store
                    .remove_entry(target)
                    .map_err(|e| e.to_string())?;
                workdir
                    .write_store(
                        &state.store,
                        &master_secret_to_password(&state.master_secret),
                    )
                    .map_err(|e| e.to_string())
            })();
            match result {
                Ok(()) => {
                    main.notifications
                        .push(notify(NotificationKind::Success(format!(
                            "Removed '{title}'"
                        ))));
                }
                Err(e) => {
                    main.notifications.push(notify(NotificationKind::Error(e)));
                }
            }
        }
        let cancel = ui.button("Cancel").on_hover_text("Keep this entry.");
        if cancel.clicked() {
            main.confirm_remove_target = None;
        }
    });
}

/// Render the inline "Confirm switch" warning (orange).
pub fn render_confirm_switch(ui: &mut egui::Ui, workdir: &Workdir, main: &mut MainScreen) {
    let Some(target) = main.pending_switch else {
        return;
    };
    let Some(state) = &main.unlocked else {
        main.pending_switch = None;
        return;
    };
    let title = state
        .store
        .entries()
        .find(|e| e.id == target)
        .map(|e| e.title)
        .unwrap_or_default();

    ui.colored_label(
        COLOR_WARNING,
        format!("Switching to '{title}' will close the running KeePassXC. Save changes first."),
    );
    ui.horizontal(|ui| {
        let cont = ui
            .button("Continue")
            .on_hover_text("Close KeePassXC and open the selected entry.");
        if cont.clicked() {
            main.pending_switch = None;
            switch::begin_switch(workdir, main, target);
        }
        let cancel = ui
            .button("Cancel")
            .on_hover_text("Abort. KeePassXC stays open.");
        if cancel.clicked() {
            main.pending_switch = None;
        }
    });
}

/// Render the "Reset all" section and confirmation dialog.
pub fn render_confirm_reset(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    main: &mut MainScreen,
) {
    ui.separator();
    let reset = ui
        .button("\u{26A0}\u{FE0F} Reset all")
        .on_hover_text("Delete ALL locally stored secrets. Your .kdbx files are NOT touched.");
    if reset.clicked() {
        main.confirm_reset = true;
    }
    if !main.confirm_reset {
        return;
    }

    ui.colored_label(
        COLOR_WARNING,
        "This deletes ALL secrets KeeStart stores locally on this device:",
    );
    ui.label("\u{2022} the private store with all registered main-database credentials");
    ui.label("\u{2022} the hardware-protected master secret and its Protector key");
    ui.label("\u{2022} the autostart registration");
    ui.colored_label(
        COLOR_INFO,
        "Your KeePassXC database files on disk are NOT touched.",
    );
    ui.horizontal(|ui| {
        let confirm = ui
            .button("Reset all")
            .on_hover_text("Irreversibly delete all KeeStart data.");
        if confirm.clicked() {
            main.confirm_reset = false;
            match perform_reset_all(protector, workdir) {
                Ok(()) => {
                    *main = MainScreen::first_run();
                }
                Err(e) => {
                    main.notifications.push(notify(NotificationKind::Error(e)));
                }
            }
        }
        let cancel = ui.button("Cancel");
        if cancel.clicked() {
            main.confirm_reset = false;
        }
    });
}
