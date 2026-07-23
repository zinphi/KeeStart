//! Entry list with action buttons (Add, Modify, Remove, Close, Set active).

use std::path::PathBuf;

use eframe::egui;
use uuid::Uuid;

use keestart_core::kdbx::EntrySummary;
use keestart_core::keepassxc;
use keestart_core::workdir::Workdir;

use crate::app::common::*;
use crate::app::unlocked::MainScreen;

/// Helper to create a notification.
fn notify(kind: NotificationKind) -> Notification {
    Notification {
        kind,
        created_at: std::time::Instant::now(),
    }
}

/// Render the entry list with action buttons.
pub fn render_entries(ui: &mut egui::Ui, workdir: &Workdir, main: &mut MainScreen) {
    ui.label(egui::RichText::new("Main databases").strong());

    let Some(state) = &main.unlocked else {
        ui.label("No main databases yet \u{2014} add one below to get started.");
        return;
    };
    let active_id = state.store.active_entry();
    let entries: Vec<EntrySummary> = state.store.entries().collect();
    let keepassxc_path = main.keepassxc_path.clone();
    let currently_open = keepassxc_running(main);

    if !entries.iter().any(|e| main.selected == Some(e.id)) {
        main.selected = active_id.or_else(|| entries.first().map(|e| e.id));
    }

    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_min_width(400.0);
        if entries.is_empty() {
            ui.label("No main databases yet \u{2014} add one with the button below.");
        }
        for entry in &entries {
            let is_active = Some(entry.id) == active_id;
            let mut title = entry.title.clone();
            if is_active {
                title.push_str(" (active)");
            }
            if is_active && currently_open {
                title.push_str(" \u{2014} currently open");
            }
            ui.selectable_value(&mut main.selected, Some(entry.id), title);
        }
    });

    ui.horizontal(|ui| {
        let adding = main.add_form.is_some();
        let modifying = main.modify_form.is_some();
        let selected_entry = main
            .selected
            .and_then(|id| entries.iter().find(|e| e.id == id));
        let has_selection = selected_entry.is_some();

        let add_btn = ui
            .button(if adding { "Cancel add" } else { "Add..." })
            .on_hover_text("Register a new main database entry.");
        if add_btn.clicked() {
            main.add_form = if adding {
                None
            } else {
                Some(super::forms::AddForm::new())
            };
            if main.add_form.is_some() {
                main.modify_form = None;
            }
        }

        let mod_btn = ui
            .add_enabled(
                has_selection || modifying,
                egui::Button::new(if modifying {
                    "Cancel modify"
                } else {
                    "Modify..."
                }),
            )
            .on_hover_text("Edit the selected entry's title, path, or credentials.");
        if mod_btn.clicked() {
            if modifying {
                main.modify_form = None;
            } else if let Some(entry) = selected_entry {
                main.modify_form = Some(super::forms::ModifyForm::from_entry(entry));
                main.add_form = None;
            }
        }

        let rem_btn = ui
            .add_enabled(has_selection, egui::Button::new("Remove"))
            .on_hover_text("Remove the selected entry from the store.");
        if rem_btn.clicked() {
            main.reset_idle();
            if let Some(id) = main.selected {
                main.confirm_remove_target = Some(id);
            }
        }

        if currently_open {
            let close_btn = ui
                .button("Close")
                .on_hover_text("Closes the running KeePassXC instance without reopening anything.");
            if close_btn.clicked() {
                crate::app::switch::close_keepassxc(workdir, main);
            }
        }

        let activate_label = match selected_entry {
            Some(entry) if Some(entry.id) == active_id && currently_open => "Reload KeePassXC",
            Some(entry) if Some(entry.id) == active_id => "Open",
            _ => "Set active",
        };
        let act_btn = ui
            .add_enabled(has_selection, egui::Button::new(activate_label))
            .on_hover_text(match selected_entry {
                Some(entry) if Some(entry.id) == active_id && currently_open => {
                    "Closes KeePassXC and reopens the same entry. Store not rewritten."
                }
                Some(entry) if Some(entry.id) == active_id => "Opens the already-active entry.",
                _ => "Makes this entry the active one and opens it.",
            });
        if act_btn.clicked() {
            if let Some(id) = main.selected {
                request_switch(workdir, &keepassxc_path, main, id);
            }
        }
    });
}

fn request_switch(
    workdir: &Workdir,
    keepassxc_path: &Option<PathBuf>,
    main: &mut MainScreen,
    target: Uuid,
) {
    let Some(kx_path) = keepassxc_path else {
        main.notifications.push(notify(NotificationKind::Error(
            "KeePassXC path not detected yet".to_string(),
        )));
        return;
    };
    if keepassxc::is_running(kx_path).is_some() {
        main.pending_switch = Some(target);
        return;
    }
    crate::app::switch::begin_switch(workdir, main, target);
}

fn keepassxc_running(main: &MainScreen) -> bool {
    main.keepassxc_path
        .as_deref()
        .and_then(keepassxc::is_running)
        .is_some()
}
