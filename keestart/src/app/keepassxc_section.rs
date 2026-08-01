//! KeePassXC section: path row + Open / Close / Reload buttons.

use eframe::egui;

use keestart_core::keepassxc;
use keestart_core::secret::master_secret_to_password;
use keestart_core::workdir::Workdir;

use crate::app::common::*;
use crate::app::unlocked::MainScreen;

/// Render the KeePassXC path row, autostart checkbox, and Open/Close/Reload
/// action buttons.
///
/// Layout:
/// 1. **KeePassXC path row**: "Found"/"Missing" label + Re-detect + Browse + Autostart
/// 2. **Action buttons row**: Open / Close / Reload (context-sensitive)
pub fn render_keepassxc_section(ui: &mut egui::Ui, workdir: &Workdir, main: &mut MainScreen) {
    // ── Row 1: path detection + autostart ────────────────────────────
    ui.horizontal(|ui| {
        ui.label("KeePassXC:");

        // Show green "Found" or red "Missing" depending on whether we have a path.
        match &main.keepassxc_path {
            Some(path) => {
                let resp = ui.colored_label(COLOR_SUCCESS, "Found");
                resp.on_hover_text(display_path(path));
            }
            None => {
                ui.colored_label(COLOR_ERROR, "Missing");
            }
        }

        // Re-detect: scan system PATH and known install locations.
        let detect = ui
            .button("Re-detect")
            .on_hover_text("Search for KeePassXC on PATH and known install locations.");
        if detect.clicked() {
            main.keepassxc_path = keepassxc::resolve_path(None).ok();
            persist_keepassxc_path(workdir, main);
        }

        // Browse: manual file picker with validation.
        let browse = ui
            .button("Browse...")
            .on_hover_text("Manually locate the KeePassXC executable.");
        if browse.clicked() {
            if let Some(picked) = {
                let dlg = rfd::FileDialog::new().set_title("Locate the KeePassXC executable");
                let dlg = set_dialog_directory(
                    dlg,
                    &main
                        .keepassxc_path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                );
                dlg.pick_file()
            } {
                match keepassxc::resolve_path(Some(&picked)) {
                    Ok(validated) => {
                        main.keepassxc_path = Some(validated);
                        persist_keepassxc_path(workdir, main);
                    }
                    Err(e) => {
                        main.notifications.push(Notification {
                            kind: NotificationKind::Error(format!("Invalid KeePassXC path: {e}")),
                            created_at: std::time::Instant::now(),
                        });
                    }
                }
            }
        }

        // Autostart checkbox — rendered inline at the end.
        crate::app::autostart_section::render_autostart_checkbox(ui, main);
    });

    ui.separator();

    // ── Row 2: KeePassXC actions ─────────────────────────────────────
    let currently_open = main.cached_keepassxc_running;
    let active_id = main
        .unlocked
        .as_ref()
        .and_then(|state| state.store.active_entry());
    let has_active = active_id.is_some();
    let has_path = main.keepassxc_path.is_some();
    let closing = !matches!(main.switch_phase, crate::app::switch::SwitchPhase::Idle);

    ui.horizontal(|ui| {
        ui.label("KeePassXC actions:");

        // ── Open button (only when KeePassXC is NOT running) ────────
        if !currently_open {
            let open_btn = ui
                .add_enabled(
                    has_active && has_path && !closing,
                    egui::Button::new("Open"),
                )
                .on_hover_text("Open the active database in KeePassXC.");
            if open_btn.clicked() {
                if let Some(id) = active_id {
                    crate::app::switch::begin_switch(workdir, main, id);
                }
            }
        }

        // ── Close button (only when KeePassXC IS running) ───────────
        if currently_open && !closing {
            let close_btn = ui
                .button("Close")
                .on_hover_text("Close the running KeePassXC instance without reopening.");
            if close_btn.clicked() {
                crate::app::switch::close_keepassxc(workdir, main);
            }
        }

        // ── Restart button (only when KeePassXC IS running) ─────────
        if currently_open && !closing {
            let restart_btn = ui
                .add_enabled(has_active, egui::Button::new("Restart"))
                .on_hover_text(
                    "Close KeePassXC and reopen the active database. \
                     Useful after the database was unlocked with a different method.",
                );
            if restart_btn.clicked() {
                crate::app::switch::reload_active(workdir, main);
            }
        }
    });
}

/// Persist the resolved KeePassXC path into the store's settings record.
///
/// Called after Re-detect or Browse successfully resolves a path. Writes
/// the new path into the store's custom data and persists the store to disk.
fn persist_keepassxc_path(workdir: &Workdir, main: &mut MainScreen) {
    // Guard: no path to persist — notify and bail.
    let Some(path) = main.keepassxc_path.clone() else {
        main.notifications.push(Notification {
            kind: NotificationKind::Error("KeePassXC not found".to_string()),
            created_at: std::time::Instant::now(),
        });
        return;
    };

    // Guard: store not unlocked — can't write, silently return.
    let Some(state) = &mut main.unlocked else {
        return;
    };

    // Update the in-memory store with the new path.
    state.store.set_keepassxc_path(&path);

    // Re-encrypt and write the store to disk with the updated settings.
    match workdir.write_store(
        &state.store,
        &master_secret_to_password(&state.master_secret),
    ) {
        Ok(()) => {
            main.notifications.push(Notification {
                kind: NotificationKind::Success("KeePassXC path updated".to_string()),
                created_at: std::time::Instant::now(),
            });
        }
        Err(e) => {
            main.notifications.push(Notification {
                kind: NotificationKind::Error(e.to_string()),
                created_at: std::time::Instant::now(),
            });
        }
    }
}
