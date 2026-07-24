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

/// Render the entry list with action buttons (Add, Modify, Remove, Close,
/// Set active / Reload KeePassXC).
///
/// The list shows all registered database entries. Each entry displays its
/// title with context-dependent suffix: "(active)" if it's the currently
/// active entry, "— currently open" if KeePassXC is running with it.
///
/// Action buttons:
/// - **Add...** / **Cancel add** — toggle the add form
/// - **Modify...** / **Cancel modify** — toggle the modify form for selected entry
/// - **Remove** — set confirmation target (confirm.rs handles the dialog)
/// - **Close** — (shown when KeePassXC is open) close without reopening
/// - **Set active** / **Open** / **Reload KeePassXC** — activate and open the entry
pub fn render_entries(ui: &mut egui::Ui, workdir: &Workdir, main: &mut MainScreen) {
    ui.label(egui::RichText::new("Main databases").strong());

    // If the store isn't unlocked yet, there's nothing to show.
    let Some(state) = &main.unlocked else {
        ui.label("No main databases yet \u{2014} add one below to get started.");
        return;
    };

    // Gather the active entry, all entries, and the KeePassXC running state.
    let active_id = state.store.active_entry();
    let entries: Vec<EntrySummary> = state.store.entries().collect();
    let keepassxc_path = main.keepassxc_path.clone();
    let currently_open = keepassxc_running(main);

    // If the currently-selected entry no longer exists (e.g. was removed),
    // fall back to the active entry or the first entry in the list.
    if !entries.iter().any(|e| main.selected == Some(e.id)) {
        main.selected = active_id.or_else(|| entries.first().map(|e| e.id));
    }

    // ── Entry list (selectable items in a frame) ─────────────────────
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_min_width(400.0);
        if entries.is_empty() {
            ui.label("No main databases yet \u{2014} add one with the button below.");
        }
        for entry in &entries {
            let is_active = Some(entry.id) == active_id;

            // Build the display title with status suffixes.
            let mut title = entry.title.clone();
            if is_active {
                title.push_str(" (active)");
            }
            if is_active && currently_open {
                title.push_str(" \u{2014} currently open");
            }

            // Each entry is a selectable value — clicking selects it.
            ui.selectable_value(&mut main.selected, Some(entry.id), title);
        }
    });

    // ── Action buttons row ───────────────────────────────────────────
    ui.horizontal(|ui| {
        let adding = main.add_form.is_some();
        let modifying = main.modify_form.is_some();
        // Resolve which entry is currently selected (for Modify/Remove/Activate).
        let selected_entry = main
            .selected
            .and_then(|id| entries.iter().find(|e| e.id == id));
        let has_selection = selected_entry.is_some();

        // ── Add button toggles the AddForm ──────────────────────────
        let add_btn = ui
            .button(if adding { "Cancel add" } else { "Add..." })
            .on_hover_text("Register a new main database entry.");
        if add_btn.clicked() {
            main.add_form = if adding {
                None
            } else {
                Some(super::forms::AddForm::default())
            };
            // Only one form open at a time: close ModifyForm if opening AddForm.
            if main.add_form.is_some() {
                main.modify_form = None;
            }
        }

        // ── Modify button toggles the ModifyForm ────────────────────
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

        // ── Remove button sets the confirmation target ──────────────
        let rem_btn = ui
            .add_enabled(has_selection, egui::Button::new("Remove"))
            .on_hover_text("Remove the selected entry from the store.");
        if rem_btn.clicked() {
            main.reset_idle(); // Reset the auto-lock timer.
            if let Some(id) = main.selected {
                // The actual removal happens in confirm.rs after a second click.
                main.confirm_remove_target = Some(id);
            }
        }

        // ── Close button (only shown when KeePassXC is running) ─────
        if currently_open {
            let close_btn = ui
                .button("Close")
                .on_hover_text("Closes the running KeePassXC instance without reopening anything.");
            if close_btn.clicked() {
                crate::app::switch::close_keepassxc(workdir, main);
            }
        }

        // ── Activate / Open / Reload button ─────────────────────────
        // The label changes based on the entry's state:
        // - Not active: "Set active"
        // - Active but not open: "Open"
        // - Active and open: "Reload KeePassXC"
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

/// Request switching to a different database entry.
///
/// If KeePassXC is not running, starts the switch immediately via
/// `begin_switch`. If KeePassXC IS running, sets `pending_switch` to
/// queue a confirmation dialog (because closing KeePassXC will discard
/// unsaved changes).
fn request_switch(
    workdir: &Workdir,
    keepassxc_path: &Option<PathBuf>,
    main: &mut MainScreen,
    target: Uuid,
) {
    let Some(kx_path) = keepassxc_path else {
        // Can't do anything without knowing where KeePassXC is.
        main.notifications.push(notify(NotificationKind::Error(
            "KeePassXC path not detected yet".to_string(),
        )));
        return;
    };

    // If KeePassXC is already running, ask the user to confirm the switch
    // (they might have unsaved changes in the open database).
    if keepassxc::is_running(kx_path).is_some() {
        main.pending_switch = Some(target);
        return;
    }

    // No running instance — go directly to the switch flow.
    crate::app::switch::begin_switch(workdir, main, target);
}

/// Check whether a KeePassXC process is currently running.
///
/// Uses the saved KeePassXC path (if known) and consults the per-OS
/// process-listing logic in `keepassxc::is_running`.
fn keepassxc_running(main: &MainScreen) -> bool {
    main.keepassxc_path
        .as_deref()
        .and_then(keepassxc::is_running)
        .is_some()
}
