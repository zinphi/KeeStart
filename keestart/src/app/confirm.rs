//! Confirmation dialogs: remove, switch, reset.

use eframe::egui;

use keestart_core::protector::Protector;
use keestart_core::secret::master_secret_to_password;
use keestart_core::workdir::Workdir;

use crate::app::common::*;
use crate::app::switch;
use crate::app::unlocked::MainScreen;

/// Render the inline "Confirm remove" warning (orange) when the user
/// clicks "Remove" on an entry in the entry list.
///
/// Shows the entry title and two buttons: "Confirm remove" and "Cancel".
/// On confirm, removes the entry from the in-memory store and persists
/// the updated store to disk.
pub fn render_confirm_remove(ui: &mut egui::Ui, workdir: &Workdir, main: &mut MainScreen) {
    // Only render when a removal target is set.
    let Some(target) = main.confirm_remove_target else {
        return;
    };

    // Look up the entry title for the warning message.
    let title = main
        .unlocked
        .as_ref()
        .and_then(|state| state.store.entries().find(|e| e.id == target))
        .map(|e| e.title)
        .unwrap_or_default();

    // Orange warning label with the entry name.
    ui.colored_label(
        COLOR_WARNING,
        format!("Remove '{title}'? This cannot be undone."),
    );
    ui.horizontal(|ui| {
        let confirm = ui
            .button("Confirm remove")
            .on_hover_text("Permanently delete this entry from the store.");
        if confirm.clicked() {
            // Clear the confirmation target first — we're handling it now.
            main.confirm_remove_target = None;

            // Use a closure to scope the mutable borrow of main.unlocked.
            let result = (|| -> Result<(), String> {
                let state = main
                    .unlocked
                    .as_mut()
                    .ok_or_else(|| "no store loaded".to_string())?;
                // Remove the entry from the in-memory store.
                state
                    .store
                    .remove_entry(target)
                    .map_err(|e| e.to_string())?;
                // Immediately persist the updated store to disk.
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

                    // If no entries remain, autostart is meaningless —
                    // deregister it to avoid a silent failure at login.
                    let state = main.unlocked.as_mut().unwrap();
                    if state.store.entries().count() == 0 {
                        if let Err(e) = keestart_core::autostart::deregister() {
                            main.notifications
                                .push(notify(NotificationKind::Error(format!(
                                    "Could not deregister autostart: {e}"
                                ))));
                        } else {
                            main.cached_autostart = false;
                            main.notifications.push(notify(NotificationKind::Success(
                                "Autostart disabled (no more databases)".to_string(),
                            )));
                        }
                    } else if state.store.active_entry().is_none() {
                        // The removed entry was the active one, and there are
                        // other entries left — auto-activate the first one.
                        // The invariant is: an active entry always exists as
                        // long as there is at least one entry.
                        let first_id = state.store.entries().next().map(|e| e.id);
                        if let Some(id) = first_id {
                            state.store.set_active_entry(Some(id));
                            let title = state
                                .store
                                .entries()
                                .find(|e| e.id == id)
                                .map(|e| e.title.clone())
                                .unwrap_or_default();
                            if let Err(e) = workdir.write_store(
                                &state.store,
                                &master_secret_to_password(&state.master_secret),
                            ) {
                                main.notifications
                                    .push(notify(NotificationKind::Error(format!(
                                        "Failed to persist new active entry: {e}"
                                    ))));
                            } else {
                                main.notifications.push(notify(NotificationKind::Success(
                                    format!("Active entry set to '{title}'"),
                                )));
                            }
                        }
                    }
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

/// Render the inline "Confirm switch" warning (orange) when KeePassXC is
/// already running and the user selects a different database to open.
///
/// Warns the user to save changes before closing the running instance.
/// On "Continue", clears the pending switch and starts the switch flow.
pub fn render_confirm_switch(ui: &mut egui::Ui, workdir: &Workdir, main: &mut MainScreen) {
    let Some(target) = main.pending_switch else {
        return;
    };
    let Some(state) = &main.unlocked else {
        // Store not open — can't switch, clear the pending request.
        main.pending_switch = None;
        return;
    };

    // Resolve the entry title for display.
    let title = state
        .store
        .entries()
        .find(|e| e.id == target)
        .map(|e| e.title)
        .unwrap_or_default();

    // Orange warning: closing KeePassXC means losing unsaved work.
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
            // The switch flow: lock → close old process → spawn new one.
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

/// Render the "Reset all" button and inline confirmation dialog.
///
/// Shows at the bottom of the main management screen. When clicked,
/// expands to a detailed warning about what will be deleted and requires
/// a second confirmation ("Reset all" again) to actually execute.
///
/// The reset deletes:
/// - The private store (all registered database credentials)
/// - The hardware-protected master secret and Protector key
/// - The autostart registration
///
/// User's KeePassXC `.kdbx` files on disk are NEVER touched.
///
/// Returns `true` when the reset was confirmed and completed successfully.
/// The caller must then leave the Main screen immediately (the store and
/// protector key no longer exist).
pub fn render_confirm_reset(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    main: &mut MainScreen,
) -> bool {
    let mut reset_done = false;
    ui.separator();

    // Step 1: Show the "Reset all" button and "Manage TPM Slots" (always visible).
    ui.horizontal(|ui| {
        let reset = ui
            .button("\u{26A0}\u{FE0F} Reset all")
            .on_hover_text("Delete ALL locally stored secrets. Your .kdbx files are NOT touched.");
        if reset.clicked() {
            main.confirm_reset = true;
        }

        if protector.slot_management_capable()
            && ui
                .button("Manage TPM Slots")
                .on_hover_text("View and manage TPM persistent handle slots.")
                .clicked()
        {
            main.open_slot_manager = true;
        }
    });

    // Step 2: If not confirmed yet, stop here.
    if !main.confirm_reset {
        return reset_done;
    }

    // Step 3: Show the detailed warning with a second confirmation.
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
            // perform_reset_all handles deregistering autostart, deleting the
            // protector key, and removing store/sealed files.
            match perform_reset_all(protector, workdir) {
                Ok(()) => {
                    // Flag the completed reset — the caller (Main screen
                    // orchestrator) abandons this MainScreen and transitions
                    // to Initialize immediately.
                    reset_done = true;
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

    reset_done
}
