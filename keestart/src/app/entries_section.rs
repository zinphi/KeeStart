//! Entry list with action buttons (Add, Remove, Set active).

use eframe::egui;

use keestart_core::kdbx::EntrySummary;
use keestart_core::workdir::Workdir;

use crate::app::unlocked::MainScreen;

/// Render the entry list with action buttons (Add, Remove, Set active).
///
/// The list shows all registered database entries. Each entry displays its
/// title with context-dependent suffix: "(active)" if it's the currently
/// active entry, "— currently open" if KeePassXC is running with it.
///
/// Action buttons:
/// - **Add...** / **Cancel add** — toggle the add form
/// - **Modify...** / **Cancel modify** — toggle the modify form for selected entry
/// - **Remove** — set confirmation target (confirm.rs handles the dialog)
/// - **Set active** — persist the selected entry as the active one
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
    let currently_open = main.cached_keepassxc_running;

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
        // Resolve which entry is currently selected (for Modify/Remove/Set active).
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

        // ── Set active button — disabled when already active ───────
        let is_already_active = selected_entry.is_some_and(|e| Some(e.id) == active_id);
        let set_active_btn = ui
            .add_enabled(
                has_selection && !is_already_active,
                egui::Button::new("Set active"),
            )
            .on_hover_text(if is_already_active {
                "This entry is already the active one."
            } else {
                "Make the selected entry the active one for auto-open at login."
            });
        if set_active_btn.clicked() {
            if let Some(id) = main.selected {
                crate::app::switch::set_active(workdir, main, id);
            }
        }
    });
}
