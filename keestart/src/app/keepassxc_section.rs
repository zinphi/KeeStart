//! KeePassXC path row: display path, Re-detect, Browse buttons.

use eframe::egui;

use keestart_core::keepassxc;
use keestart_core::secret::master_secret_to_password;
use keestart_core::workdir::Workdir;

use crate::app::common::*;
use crate::app::unlocked::MainScreen;

/// Render the KeePassXC path row with auto-detection and autostart checkbox.
///
/// Shows "KeePassXC:" followed by a status label:
/// - Green **"Found"** (with path as tooltip on hover) — path is known
/// - Red **"Missing"** — no path configured yet
///
/// Two buttons to set the path:
/// - **Re-detect** — scans PATH and known install locations
/// - **Browse...** — open a file picker, then validate the selected binary
///
/// The autostart checkbox is rendered inline at the end of this row.
pub fn render_keepassxc_row(ui: &mut egui::Ui, workdir: &Workdir, main: &mut MainScreen) {
    ui.horizontal(|ui| {
        ui.label("KeePassXC:");

        // Show green "Found" or red "Missing" depending on whether we have a path.
        match &main.keepassxc_path {
            Some(path) => {
                let resp = ui.colored_label(COLOR_SUCCESS, "Found");
                // Show the full path on hover so the user can verify it.
                resp.on_hover_text(display_path(path));
            }
            None => {
                ui.colored_label(COLOR_ERROR, "Missing");
            }
        }

        // ── Re-detect: scan system PATH and known install locations ──
        let detect = ui
            .button("Re-detect")
            .on_hover_text("Search for KeePassXC on PATH and known install locations.");
        if detect.clicked() {
            // `resolve_path(None)` scans PATH + platform-specific directories.
            main.keepassxc_path = keepassxc::resolve_path(None).ok();
            persist_keepassxc_path(workdir, main);
        }

        // ── Browse: manual file picker with validation ───────────────
        let browse = ui
            .button("Browse...")
            .on_hover_text("Manually locate the KeePassXC executable.");
        if browse.clicked() {
            if let Some(picked) = rfd::FileDialog::new()
                .set_title("Locate the KeePassXC executable")
                .pick_file()
            {
                // `resolve_path(Some(&picked))` validates the picked binary
                // (checks it exists and is named "keepassxc" or similar).
                match keepassxc::resolve_path(Some(&picked)) {
                    Ok(validated) => {
                        main.keepassxc_path = Some(validated);
                        persist_keepassxc_path(workdir, main);
                    }
                    Err(e) => {
                        // Show a red notification if the picked file isn't valid.
                        main.notifications.push(Notification {
                            kind: NotificationKind::Error(format!("Invalid KeePassXC path: {e}")),
                            created_at: std::time::Instant::now(),
                        });
                    }
                }
            }
        }

        // ── Autostart checkbox — rendered inline at the end ──────────
        crate::app::autostart_section::render_autostart_checkbox(ui, main);
    });
}

/// Persist the resolved KeePassXC path into the store's settings record.
///
/// The path is stored in the KDBX custom data so it survives across locks
/// and restarts. Called whenever the user runs Re-detect or Browse.
fn persist_keepassxc_path(workdir: &Workdir, main: &mut MainScreen) {
    // Guard: if we don't have a path, there's nothing to persist.
    let Some(path) = main.keepassxc_path.clone() else {
        main.notifications.push(Notification {
            kind: NotificationKind::Error("KeePassXC not found".to_string()),
            created_at: std::time::Instant::now(),
        });
        return;
    };

    // Guard: if the store isn't unlocked, we can't write to it.
    let Some(state) = &mut main.unlocked else {
        return;
    };

    // Update the in-memory store's KeePassXC path setting.
    state.store.set_keepassxc_path(&path);

    // Write the updated store to disk (re-encrypting with the master secret).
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
