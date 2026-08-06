//! Add and Modify entry forms.

use std::path::{Path, PathBuf};

use eframe::egui;
use uuid::Uuid;
use zeroize::Zeroize;

use keestart_core::autostart;
use keestart_core::kdbx::{self, EntrySummary, Store};
use keestart_core::protector::Protector;
use keestart_core::pwgen;
use keestart_core::secret::{master_secret_to_password, SecretString};
use keestart_core::workdir::Workdir;

use crate::app::common::*;
use crate::app::unlocked::UnlockedState;

/// Helper to create a notification.
fn notify(kind: NotificationKind) -> Notification {
    Notification {
        kind,
        created_at: std::time::Instant::now(),
    }
}

/// Form state for adding a new main-database entry.
///
/// All fields are strings because they're bound to egui `TextEdit` widgets.
/// The `password` field is zeroized on drop to prevent lingering in memory.
#[derive(Default)]
pub struct AddForm {
    /// Friendly name for this database entry (displayed in the entry list).
    pub title: String,
    /// Absolute path to the `.kdbx` file.
    pub main_db_path: String,
    /// Optional absolute path to a keyfile.
    pub keyfile_path: String,
    /// The database password (never logged, zeroized on drop).
    pub password: String,
    /// Whether the password field is currently visible (eye icon pressed).
    pub show_password: bool,
    /// Inline validation error to show below the form fields.
    pub error: Option<String>,
}

/// Zeroize the password when the form is dropped (e.g. when the user cancels
/// or the form is replaced). Prevents the password from lingering in memory.
impl Drop for AddForm {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

/// Form state for modifying an existing main-database entry.
///
/// Similar to `AddForm` but includes the entry's UUID so we know which
/// entry to update. The `password` field starts empty — if left empty on
/// submit, the existing password is kept.
pub struct ModifyForm {
    /// The UUID of the entry being modified (immutable).
    pub id: Uuid,
    /// Friendly name for this database entry.
    pub title: String,
    /// Absolute path to the `.kdbx` file.
    pub main_db_path: String,
    /// Optional absolute path to a keyfile.
    pub keyfile_path: String,
    /// New password (empty = keep existing). Zeroized on drop.
    pub password: String,
    /// Whether the password field is currently visible.
    pub show_password: bool,
    /// Inline validation error to show below the form fields.
    pub error: Option<String>,
}

impl ModifyForm {
    /// Create a modify form pre-populated from an existing entry.
    ///
    /// The password field starts empty — if the user doesn't type anything,
    /// the existing password is retained. Paths are displayed without the
    /// `\\?\` Windows extended-length prefix.
    pub fn from_entry(entry: &EntrySummary) -> Self {
        Self {
            id: entry.id,
            title: entry.title.clone(),
            main_db_path: display_path(&entry.main_db_path),
            keyfile_path: entry
                .keyfile_path
                .as_deref()
                .map(display_path)
                .unwrap_or_default(),
            // Password is NOT populated from the store — user must re-type
            // or leave empty to keep the current password.
            password: String::new(),
            show_password: false,
            error: None,
        }
    }
}

/// Zeroize the password when the modify form is dropped.
impl Drop for ModifyForm {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

/// Render the "Add a main database" form.
///
/// Shows fields for title, main-DB path (with Browse), optional keyfile
/// (with Browse), and password (with eye reveal). On "Add", verifies the
/// credentials against the real .kdbx file before storing them.
#[allow(clippy::too_many_arguments)]
pub fn render_add_form(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    add_form: &mut Option<AddForm>,
    unlocked: &mut Option<UnlockedState>,
    keepassxc_path: &Option<PathBuf>,
    notifications: &mut Vec<Notification>,
    selected: &mut Option<Uuid>,
    cached_autostart: &mut bool,
    enter_pressed: bool,
) {
    let Some(form) = add_form.as_mut() else {
        return;
    };
    let mut close = false;

    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_min_width(400.0);
        ui.label(egui::RichText::new("Add a main database").strong());

        // ── Title field ─────────────────────────────────────────────
        ui.horizontal(|ui| {
            ui.label("Title:");
            let _tb = ui
                .text_edit_singleline(&mut form.title)
                .on_hover_text("A friendly name for this database entry.");
        });

        // ── Main database path with Browse button ──────────────────
        ui.horizontal(|ui| {
            ui.label("Main database path:");
            let _tb = ui
                .text_edit_singleline(&mut form.main_db_path)
                .on_hover_text("Absolute path to the .kdbx file.");
            if ui
                .button("Browse...")
                .on_hover_text("Pick a .kdbx file.")
                .clicked()
            {
                let dlg = rfd::FileDialog::new().add_filter("KeePass database", &["kdbx"]);
                let dlg = set_dialog_directory(dlg, &form.main_db_path);
                if let Some(picked) = dlg.pick_file() {
                    form.main_db_path = picked.display().to_string();
                }
            }
        });

        // ── Optional keyfile path with Browse button ────────────────
        ui.horizontal(|ui| {
            ui.label("Keyfile (optional):");
            let _tb = ui
                .text_edit_singleline(&mut form.keyfile_path)
                .on_hover_text("Absolute path to a keyfile, if the database uses one.");
            if ui.button("Browse...").clicked() {
                let dlg = rfd::FileDialog::new();
                let dlg = set_dialog_directory(dlg, &form.keyfile_path);
                if let Some(picked) = dlg.pick_file() {
                    form.keyfile_path = picked.display().to_string();
                }
            }
        });

        // ── Password field with eye-reveal toggle ───────────────────
        let mut password_enter = false;
        ui.horizontal(|ui| {
            ui.label("Password:");
            let pw = ui
                .add(egui::TextEdit::singleline(&mut form.password).password(!form.show_password))
                .on_hover_text("The database password (leave empty for keyfile-only databases).");
            // Pressing Enter in the password field submits the form. egui's
            // TextEdit may still have focus or may have just surrendered it
            // on Enter, so accept either state (same pattern as the Lock
            // screen's PIN field). Re-request focus so the user can keep
            // typing if validation fails.
            if (pw.has_focus() || pw.lost_focus()) && enter_pressed {
                pw.request_focus();
                password_enter = true;
            }
            // Eye emoji button: hold to reveal the password text.
            let eye = ui
                .add(egui::Button::new("\u{1F441}"))
                .on_hover_text("Hold to reveal the typed password.");
            form.show_password = eye.is_pointer_button_down_on();
        });

        // ── Inline validation error ──────────────────────────────────
        if let Some(err) = &form.error {
            ui.colored_label(COLOR_ERROR, err.as_str());
        }

        // ── Submit / Cancel buttons ──────────────────────────────────
        ui.horizontal(|ui| {
            // Disable "Add" until KeePassXC has been detected.
            let can_submit = keepassxc_path.is_some();
            if !can_submit {
                ui.colored_label(COLOR_ERROR, "detect keepassxc first");
            }
            let add_btn = ui
                .add_enabled(can_submit, egui::Button::new("Add"))
                .on_hover_text("Verify credentials and add this entry to the store.");
            if add_btn.clicked() || (can_submit && password_enter) {
                if let Some(kx_path) = keepassxc_path.clone() {
                    match submit_add_form(
                        protector,
                        workdir,
                        &kx_path,
                        unlocked,
                        form,
                        notifications,
                        cached_autostart,
                    ) {
                        Ok(new_id) => {
                            notifications.push(notify(NotificationKind::Success(
                                "Main database added".to_string(),
                            )));
                            *selected = Some(new_id);
                            close = true;
                        }
                        Err(e) => form.error = Some(e),
                    }
                }
            }
            if ui.button("Cancel").clicked() {
                close = true;
            }
        });
    });

    // Close the form after successful submission or cancel.
    if close {
        *add_form = None;
    }
}

/// Handle the actual submit logic for the Add form.
///
/// Trims fields, verifies the database credentials via
/// `verify_main_db_credentials`, creates the protector key and sealed blob
/// if this is the first entry, then adds the entry to the store and persists.
fn submit_add_form(
    protector: &dyn Protector,
    workdir: &Workdir,
    keepassxc_path: &Path,
    unlocked: &mut Option<UnlockedState>,
    form: &AddForm,
    notifications: &mut Vec<Notification>,
    cached_autostart: &mut bool,
) -> Result<Uuid, String> {
    // ── Validate + trim fields ──────────────────────────────────────
    let title = form.title.trim();
    if title.is_empty() {
        return Err("title is required".to_string());
    }
    let main_db_path_str = form.main_db_path.trim();
    if main_db_path_str.is_empty() {
        return Err("main database path is required".to_string());
    }
    let main_db_path = PathBuf::from(main_db_path_str);
    if !main_db_path.is_absolute() {
        return Err("main database path must be absolute".to_string());
    }
    let keyfile_trimmed = form.keyfile_path.trim();
    let keyfile_path = (!keyfile_trimmed.is_empty()).then(|| PathBuf::from(keyfile_trimmed));
    let password = SecretString::from(form.password.clone());

    // ── Verify the database credentials actually work ───────────────
    // This opens the .kdbx file with the provided password/keyfile to
    // confirm the credentials are correct BEFORE storing them.
    kdbx::verify_main_db_credentials(&main_db_path, keyfile_path.as_deref(), &password)
        .map_err(|e| format!("could not open the main database with these credentials: {e}"))?;

    // Track whether this is the first entry being added (for autostart
    // auto-enable below). "First" means the store holds no entries yet —
    // the store itself may already exist (created by setup or unlock), so
    // this must be computed from the store contents, not from `unlocked`.
    let first_entry = unlocked
        .as_ref()
        .is_none_or(|s| s.store.entries().next().is_none());

    // ── If no store exists yet, create the protector + store ────────
    // Only reached on the legacy path where the store was never created
    // (e.g. a store-less first run). When the store already exists (the
    // normal setup/unlock flow), it must NOT be re-created here.
    if unlocked.is_none() {
        workdir.ensure_created().map_err(|e| e.to_string())?;
        // Generate a fresh 256-bit master secret from the OS CSPRNG.
        let master_secret = pwgen::generate_master_secret().map_err(|e| e.to_string())?;
        // Wrap (encrypt) it with the hardware-backed protector.
        let sealed = protector
            .wrap(keestart_core::protector::KEY_ID, &master_secret)
            .map_err(|e| e.to_string())?;
        // Persist the sealed blob to disk.
        workdir
            .write_sealed_blob(&sealed.to_bytes())
            .map_err(|e| e.to_string())?;
        *unlocked = Some(UnlockedState {
            store: Store::new(),
            master_secret,
        });
    }

    // ── Add the entry to the in-memory store ──────────────────────
    let state = unlocked.as_mut().expect("just ensured Some above");
    state.store.set_keepassxc_path(keepassxc_path);
    let new_id = state
        .store
        .add_entry(title, &main_db_path, keyfile_path.as_deref(), &password)
        .map_err(|e| e.to_string())?;

    // ── Persist the store to disk ──────────────────────────────────
    workdir
        .write_store(
            &state.store,
            &master_secret_to_password(&state.master_secret),
        )
        .map_err(|e| e.to_string())?;

    // ── Auto-enable autostart on first entry ──────────────────────
    // Only register when this IS the first entry (the store held no
    // entries before this add). Subsequent additions are idempotent —
    // autostart is already registered.
    if first_entry {
        if let Some(exe) = keestart_open_exe_path() {
            if let Err(e) = autostart::register(&exe) {
                // Non-fatal: the entry is already persisted. The user
                // can manually enable autostart via the checkbox.
                notifications.push(notify(NotificationKind::Error(format!(
                    "Entry added, but autostart could not be enabled: {e}"
                ))));
            } else {
                *cached_autostart = true;
                // Same notification as manually ticking the Auto-open
                // checkbox, so the user knows login auto-open is active.
                notifications.push(notify(NotificationKind::Success(
                    "Autostart enabled".to_string(),
                )));
                // Same tip as the manual checkbox path: advise the user to
                // disable KeePassXC's own autostart so the two don't collide
                // at login (both would try to open the same database).
                notifications.push(notify(NotificationKind::Info(
                    "Tip: disable KeePassXC's own 'Start KeePassXC at login'\n\
                     to avoid a collision with KeeStart's auto-open"
                        .to_string(),
                )));
            }
        }
    }
    Ok(new_id)
}

/// Render the "Modify entry" form (pre-populated from an existing entry).
///
/// Same field layout as the Add form but with the title/path pre-filled
/// from the selected entry. The password field starts empty — if left
/// empty on "Save", the existing password is retained.
pub fn render_modify_form(
    ui: &mut egui::Ui,
    workdir: &Workdir,
    modify_form: &mut Option<ModifyForm>,
    unlocked: &mut Option<UnlockedState>,
    notifications: &mut Vec<Notification>,
    selected: &mut Option<Uuid>,
) {
    let Some(form) = modify_form.as_mut() else {
        return;
    };
    let mut close = false;

    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_min_width(400.0);
        ui.label(egui::RichText::new("Modify entry").strong());

        // ── Title (pre-filled from existing entry) ──────────────────
        ui.horizontal(|ui| {
            ui.label("Title:");
            ui.text_edit_singleline(&mut form.title);
        });

        // ── Main database path with Browse ──────────────────────────
        ui.horizontal(|ui| {
            ui.label("Main database path:");
            ui.text_edit_singleline(&mut form.main_db_path);
            if ui.button("Browse...").clicked() {
                let dlg = rfd::FileDialog::new().add_filter("KeePass database", &["kdbx"]);
                let dlg = set_dialog_directory(dlg, &form.main_db_path);
                if let Some(picked) = dlg.pick_file() {
                    form.main_db_path = picked.display().to_string();
                }
            }
        });

        // ── Keyfile path with Browse ─────────────────────────────────
        ui.horizontal(|ui| {
            ui.label("Keyfile (optional):");
            ui.text_edit_singleline(&mut form.keyfile_path);
            if ui.button("Browse...").clicked() {
                let dlg = rfd::FileDialog::new();
                let dlg = set_dialog_directory(dlg, &form.keyfile_path);
                if let Some(picked) = dlg.pick_file() {
                    form.keyfile_path = picked.display().to_string();
                }
            }
        });

        // ── New password (empty = keep existing) ────────────────────
        ui.horizontal(|ui| {
            ui.label("New password:");
            ui.add(egui::TextEdit::singleline(&mut form.password).password(!form.show_password));
            let eye = ui
                .add(egui::Button::new("\u{1F441}"))
                .on_hover_text("Hold to reveal the typed password.");
            form.show_password = eye.is_pointer_button_down_on();
            ui.small("leave empty to keep current");
        });

        // ── Inline validation error ──────────────────────────────────
        if let Some(err) = &form.error {
            ui.colored_label(COLOR_ERROR, err.as_str());
        }

        // ── Save / Cancel buttons ────────────────────────────────────
        ui.horizontal(|ui| {
            let save = ui.button("Save").on_hover_text("Verify and save changes.");
            if save.clicked() {
                // Verify the (potentially updated) credentials before saving.
                match submit_modify_form(workdir, unlocked, form) {
                    Ok(title) => {
                        notifications.push(notify(NotificationKind::Success(format!(
                            "Entry '{title}' updated"
                        ))));
                        *selected = Some(form.id);
                        close = true;
                    }
                    Err(e) => form.error = Some(e),
                }
            }
            if ui.button("Cancel").clicked() {
                close = true;
            }
        });
    });

    if close {
        *modify_form = None;
    }
}

/// Handle the actual submit logic for the Modify form.
///
/// Similar to `submit_add_form` but operates on an existing entry. If the
/// password field was left empty, the existing password is retrieved from
/// the store and reused. Otherwise the new password replaces it.
fn submit_modify_form(
    workdir: &Workdir,
    unlocked: &mut Option<UnlockedState>,
    form: &ModifyForm,
) -> Result<String, String> {
    // ── Validate + trim fields ──────────────────────────────────────
    let title = form.title.trim();
    if title.is_empty() {
        return Err("title is required".to_string());
    }
    let main_db_path_str = form.main_db_path.trim();
    if main_db_path_str.is_empty() {
        return Err("main database path is required".to_string());
    }
    let main_db_path = PathBuf::from(main_db_path_str);
    if !main_db_path.is_absolute() {
        return Err("main database path must be absolute".to_string());
    }
    let keyfile_trimmed = form.keyfile_path.trim();
    let keyfile_path = (!keyfile_trimmed.is_empty()).then(|| PathBuf::from(keyfile_trimmed));

    // ── Get the store (must be unlocked) ───────────────────────────
    let state = unlocked
        .as_mut()
        .ok_or_else(|| "no store loaded".to_string())?;

    // ── Resolve password: reuse existing or use new ────────────────
    // If the user left the password field empty, keep the current one.
    let password = if form.password.is_empty() {
        state
            .store
            .entry_password(form.id)
            .map_err(|e| e.to_string())?
    } else {
        SecretString::from(form.password.clone())
    };

    // ── Verify the (potentially new) credentials ───────────────────
    kdbx::verify_main_db_credentials(&main_db_path, keyfile_path.as_deref(), &password)
        .map_err(|e| format!("could not open the main database with these credentials: {e}"))?;

    // ── Update the entry in the in-memory store ────────────────────
    state
        .store
        .update_entry(
            form.id,
            title,
            &main_db_path,
            keyfile_path.as_deref(),
            &password,
        )
        .map_err(|e| e.to_string())?;

    // ── Persist the updated store to disk ──────────────────────────
    workdir
        .write_store(
            &state.store,
            &master_secret_to_password(&state.master_secret),
        )
        .map_err(|e| e.to_string())?;

    Ok(title.to_string())
}
