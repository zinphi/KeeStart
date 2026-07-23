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

pub struct AddForm {
    pub title: String,
    pub main_db_path: String,
    pub keyfile_path: String,
    pub password: String,
    pub show_password: bool,
    pub error: Option<String>,
}

impl AddForm {
    pub fn new() -> Self {
        Self {
            title: String::new(),
            main_db_path: String::new(),
            keyfile_path: String::new(),
            password: String::new(),
            show_password: false,
            error: None,
        }
    }
}

impl Drop for AddForm {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

pub struct ModifyForm {
    pub id: Uuid,
    pub title: String,
    pub main_db_path: String,
    pub keyfile_path: String,
    pub password: String,
    pub show_password: bool,
    pub error: Option<String>,
}

impl ModifyForm {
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
            password: String::new(),
            show_password: false,
            error: None,
        }
    }
}

impl Drop for ModifyForm {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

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
) {
    let Some(form) = add_form.as_mut() else {
        return;
    };
    let mut close = false;
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_min_width(400.0);
        ui.label(egui::RichText::new("Add a main database").strong());
        ui.horizontal(|ui| {
            ui.label("Title:");
            let _tb = ui
                .text_edit_singleline(&mut form.title)
                .on_hover_text("A friendly name for this database entry.");
        });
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
                if let Some(picked) = rfd::FileDialog::new()
                    .add_filter("KeePass database", &["kdbx"])
                    .pick_file()
                {
                    form.main_db_path = picked.display().to_string();
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label("Keyfile (optional):");
            let _tb = ui
                .text_edit_singleline(&mut form.keyfile_path)
                .on_hover_text("Absolute path to a keyfile, if the database uses one.");
            if ui.button("Browse...").clicked() {
                if let Some(picked) = rfd::FileDialog::new().pick_file() {
                    form.keyfile_path = picked.display().to_string();
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label("Password:");
            let _pw = ui
                .add(egui::TextEdit::singleline(&mut form.password).password(!form.show_password))
                .on_hover_text("The database password (leave empty for keyfile-only databases).");
            let eye = ui
                .add(egui::Button::new("\u{1F441}"))
                .on_hover_text("Hold to reveal the typed password.");
            form.show_password = eye.is_pointer_button_down_on();
        });
        if let Some(err) = &form.error {
            ui.colored_label(COLOR_ERROR, err.as_str());
        }
        ui.horizontal(|ui| {
            let can_submit = keepassxc_path.is_some();
            if !can_submit {
                ui.colored_label(COLOR_ERROR, "detect keepassxc first");
            }
            let add_btn = ui
                .add_enabled(can_submit, egui::Button::new("Add"))
                .on_hover_text("Verify credentials and add this entry to the store.");
            if add_btn.clicked() {
                if let Some(kx_path) = keepassxc_path.clone() {
                    match submit_add_form(protector, workdir, &kx_path, unlocked, form) {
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
    if close {
        *add_form = None;
    }
}

fn submit_add_form(
    protector: &dyn Protector,
    workdir: &Workdir,
    keepassxc_path: &Path,
    unlocked: &mut Option<UnlockedState>,
    form: &AddForm,
) -> Result<Uuid, String> {
    let title = form.title.trim();
    if title.is_empty() {
        return Err("title is required".to_string());
    }
    let main_db_path_str = form.main_db_path.trim();
    if main_db_path_str.is_empty() {
        return Err("main database path is required".to_string());
    }
    let main_db_path = PathBuf::from(main_db_path_str);
    let keyfile_trimmed = form.keyfile_path.trim();
    let keyfile_path = (!keyfile_trimmed.is_empty()).then(|| PathBuf::from(keyfile_trimmed));
    let password = SecretString::from(form.password.clone());

    kdbx::verify_main_db_credentials(&main_db_path, keyfile_path.as_deref(), &password)
        .map_err(|e| format!("could not open the main database with these credentials: {e}"))?;

    if unlocked.is_none() {
        workdir.ensure_created().map_err(|e| e.to_string())?;
        let master_secret = pwgen::generate_master_secret().map_err(|e| e.to_string())?;
        let sealed = protector
            .wrap(keestart_core::protector::KEY_ID, &master_secret)
            .map_err(|e| e.to_string())?;
        workdir
            .write_sealed_blob(&sealed.to_bytes())
            .map_err(|e| e.to_string())?;
        *unlocked = Some(UnlockedState {
            store: Store::new(),
            master_secret,
        });
    }
    let state = unlocked.as_mut().expect("just ensured Some above");
    state.store.set_keepassxc_path(keepassxc_path);
    let new_id = state
        .store
        .add_entry(title, &main_db_path, keyfile_path.as_deref(), &password)
        .map_err(|e| e.to_string())?;
    workdir
        .write_store(
            &state.store,
            &master_secret_to_password(&state.master_secret),
        )
        .map_err(|e| e.to_string())?;
    if let Some(exe) = keestart_open_exe_path() {
        let _ = autostart::register(&exe);
    }
    Ok(new_id)
}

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
        ui.horizontal(|ui| {
            ui.label("Title:");
            ui.text_edit_singleline(&mut form.title);
        });
        ui.horizontal(|ui| {
            ui.label("Main database path:");
            ui.text_edit_singleline(&mut form.main_db_path);
            if ui.button("Browse...").clicked() {
                if let Some(picked) = rfd::FileDialog::new()
                    .add_filter("KeePass database", &["kdbx"])
                    .pick_file()
                {
                    form.main_db_path = picked.display().to_string();
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label("Keyfile (optional):");
            ui.text_edit_singleline(&mut form.keyfile_path);
            if ui.button("Browse...").clicked() {
                if let Some(picked) = rfd::FileDialog::new().pick_file() {
                    form.keyfile_path = picked.display().to_string();
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label("New password:");
            ui.add(egui::TextEdit::singleline(&mut form.password).password(!form.show_password));
            let eye = ui
                .add(egui::Button::new("\u{1F441}"))
                .on_hover_text("Hold to reveal the typed password.");
            form.show_password = eye.is_pointer_button_down_on();
            ui.small("leave empty to keep current");
        });
        if let Some(err) = &form.error {
            ui.colored_label(COLOR_ERROR, err.as_str());
        }
        ui.horizontal(|ui| {
            let save = ui.button("Save").on_hover_text("Verify and save changes.");
            if save.clicked() {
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

fn submit_modify_form(
    workdir: &Workdir,
    unlocked: &mut Option<UnlockedState>,
    form: &ModifyForm,
) -> Result<String, String> {
    let title = form.title.trim();
    if title.is_empty() {
        return Err("title is required".to_string());
    }
    let main_db_path_str = form.main_db_path.trim();
    if main_db_path_str.is_empty() {
        return Err("main database path is required".to_string());
    }
    let main_db_path = PathBuf::from(main_db_path_str);
    let keyfile_trimmed = form.keyfile_path.trim();
    let keyfile_path = (!keyfile_trimmed.is_empty()).then(|| PathBuf::from(keyfile_trimmed));

    let state = unlocked
        .as_mut()
        .ok_or_else(|| "no store loaded".to_string())?;
    let password = if form.password.is_empty() {
        state
            .store
            .entry_password(form.id)
            .map_err(|e| e.to_string())?
    } else {
        SecretString::from(form.password.clone())
    };

    kdbx::verify_main_db_credentials(&main_db_path, keyfile_path.as_deref(), &password)
        .map_err(|e| format!("could not open the main database with these credentials: {e}"))?;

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
    workdir
        .write_store(
            &state.store,
            &master_secret_to_password(&state.master_secret),
        )
        .map_err(|e| e.to_string())?;
    Ok(title.to_string())
}
