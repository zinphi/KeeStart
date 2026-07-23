//! KeePassXC path row: display path, Re-detect, Browse buttons.

use eframe::egui;

use keestart_core::keepassxc;
use keestart_core::secret::master_secret_to_password;
use keestart_core::workdir::Workdir;

use crate::app::common::*;
use crate::app::unlocked::MainScreen;

/// Render the KeePassXC path row: Found/Missing status, Re-detect, Browse buttons.
///
/// When found, the path is shown as a tooltip on hover over the green "Found" label.
pub fn render_keepassxc_row(ui: &mut egui::Ui, workdir: &Workdir, main: &mut MainScreen) {
    ui.horizontal(|ui| {
        ui.label("KeePassXC:");
        match &main.keepassxc_path {
            Some(path) => {
                let resp = ui.colored_label(COLOR_SUCCESS, "Found");
                resp.on_hover_text(display_path(path));
            }
            None => {
                ui.colored_label(COLOR_ERROR, "Missing");
            }
        }
        let detect = ui
            .button("Re-detect")
            .on_hover_text("Search for KeePassXC on PATH and known install locations.");
        if detect.clicked() {
            main.keepassxc_path = keepassxc::resolve_path(None).ok();
            persist_keepassxc_path(workdir, main);
        }
        let browse = ui
            .button("Browse...")
            .on_hover_text("Manually locate the KeePassXC executable.");
        if browse.clicked() {
            if let Some(picked) = rfd::FileDialog::new()
                .set_title("Locate the KeePassXC executable")
                .pick_file()
            {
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
    });
}

/// Persist the resolved KeePassXC path into the store's settings record.
fn persist_keepassxc_path(workdir: &Workdir, main: &mut MainScreen) {
    let Some(path) = main.keepassxc_path.clone() else {
        main.notifications.push(Notification {
            kind: NotificationKind::Error("KeePassXC not found".to_string()),
            created_at: std::time::Instant::now(),
        });
        return;
    };
    let Some(state) = &mut main.unlocked else {
        return;
    };
    state.store.set_keepassxc_path(&path);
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
