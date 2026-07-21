//! The GUI's state machine and screens.
//!
//! `keestart` is the only binary that ever writes the working directory
//! (see plan.md's Architecture section). Screens: first-launch capability
//! refusal, unlock-existing-store, and the main management screen (a
//! selectable list of main-DB entries with Add / Remove / Activate buttons
//! next to it, plus Reset all, Autostart toggle, and the Threat-model
//! notice) per plan.md's "GUI features" section.

use std::path::{Path, PathBuf};
use std::time::Duration;

use eframe::egui;
use uuid::Uuid;
use zeroize::Zeroize;

use keestart_core::autostart;
use keestart_core::kdbx::{self, EntrySummary, Store};
use keestart_core::keepassxc;
use keestart_core::protector::{Protector, SealedBlob, KEY_ID};
use keestart_core::pwgen;
use keestart_core::secret::{master_secret_to_password, MasterSecret, SecretString};
use keestart_core::workdir::Workdir;

use crate::protector::make_protector;

/// Strip Windows' `\\?\` extended-length-path prefix for display purposes
/// only. `keepassxc::resolve_path` canonicalizes paths (which adds this
/// prefix on Windows), but showing it to the user is just confusing noise;
/// the underlying path is unaffected and still works correctly everywhere
/// else it's used (spawning, `set_keepassxc_path`, etc).
fn display_path(path: &Path) -> String {
    let full = path.display().to_string();
    full.strip_prefix(r"\\?\")
        .map(str::to_string)
        .unwrap_or(full)
}

const THREAT_MODEL_TEXT: &str =
    "Mandatory hardware-backed authentication (Windows Hello, Touch ID/Secure Enclave, \
or a Linux TPM2 with a PIN) protects the private store's secret at unlock time and \
binds it to this device: there is no offline brute force, and online guessing is \
throttled by the hardware itself.\n\n\
This does NOT protect against another process running as the same OS user \
requesting the same authentication prompt \u{2014} that is a known, accepted \
residual risk, not something this tool can solve in software.\n\n\
Once a main database is unlocked, it lives in KeePassXC's own memory for that \
session, governed by KeePassXC's own auto-lock settings; KeeStart cannot protect \
it after that point.";

pub struct App {
    workdir: Option<Workdir>,
    protector: Box<dyn Protector>,
    screen: Screen,
}

enum Screen {
    Fatal(String),
    Refused(String),
    Locked { error: Option<String> },
    Main(Box<MainScreen>),
}

impl App {
    #[must_use]
    pub fn new() -> Self {
        let protector = make_protector();
        let workdir = match Workdir::resolve() {
            Ok(workdir) => workdir,
            Err(e) => {
                return Self {
                    workdir: None,
                    protector,
                    screen: Screen::Fatal(format!("could not resolve the working directory: {e}")),
                };
            }
        };
        let screen = match protector.capability() {
            Err(e) => Screen::Refused(format!(
                "{e}. KeeStart requires Windows Hello (TPM-backed), macOS Touch ID/Secure \
                 Enclave, or a Linux TPM2 with a PIN. Please enroll one of these and restart \
                 KeeStart."
            )),
            Ok(()) => {
                if workdir.store_path().is_file() {
                    Screen::Locked { error: None }
                } else {
                    Screen::Main(Box::new(MainScreen::first_run()))
                }
            }
        };
        Self {
            workdir: Some(workdir),
            protector,
            screen,
        }
    }
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                let App {
                    workdir,
                    protector,
                    screen,
                } = self;
                let transition = match screen {
                    Screen::Fatal(message) => {
                        render_fatal(ui, message);
                        None
                    }
                    Screen::Refused(message) => {
                        render_refused(ui, message);
                        None
                    }
                    Screen::Locked { error } => {
                        let workdir = workdir.as_ref().expect("workdir resolved when Locked");
                        render_locked(ui, protector.as_ref(), workdir, error)
                    }
                    Screen::Main(main) => {
                        let workdir = workdir.as_ref().expect("workdir resolved when Main");
                        render_main(ui, protector.as_ref(), workdir, main);
                        None
                    }
                };
                if let Some(next) = transition {
                    *screen = next;
                }
            });
        });
    }
}

fn render_fatal(ui: &mut egui::Ui, message: &str) {
    ui.heading("KeeStart");
    ui.colored_label(egui::Color32::RED, format!("Fatal error: {message}"));
}

fn render_refused(ui: &mut egui::Ui, message: &str) {
    ui.heading("KeeStart");
    ui.colored_label(
        egui::Color32::RED,
        "No usable hardware-backed authentication was found.",
    );
    ui.label(message);
}

fn render_locked(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    error: &mut Option<String>,
) -> Option<Screen> {
    ui.heading("KeeStart");
    ui.label("A private store already exists. Unlock it to continue.");
    if let Some(err) = error {
        ui.colored_label(egui::Color32::RED, err.as_str());
    }
    if ui.button("Unlock").clicked() {
        match unlock(protector, workdir) {
            Ok(main) => return Some(Screen::Main(main)),
            Err(e) => *error = Some(e),
        }
    }
    None
}

fn unlock(protector: &dyn Protector, workdir: &Workdir) -> Result<Box<MainScreen>, String> {
    let bytes = workdir.read_sealed_blob().map_err(|e| e.to_string())?;
    let sealed = SealedBlob::from_bytes(&bytes).map_err(|e| e.to_string())?;
    let master_secret = protector
        .unwrap(KEY_ID, &sealed)
        .map_err(|e| e.to_string())?;
    let password = master_secret_to_password(&master_secret);
    let mut file = std::fs::File::open(workdir.store_path()).map_err(|e| e.to_string())?;
    let store = Store::open(&mut file, &password).map_err(|e| e.to_string())?;
    Ok(Box::new(MainScreen::unlocked(UnlockedState {
        store,
        master_secret,
    })))
}

struct UnlockedState {
    store: Store,
    master_secret: MasterSecret,
}

struct AddForm {
    title: String,
    main_db_path: String,
    keyfile_path: String,
    password: String,
    show_password: bool,
    error: Option<String>,
}

impl AddForm {
    fn new() -> Self {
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

struct ModifyForm {
    id: Uuid,
    title: String,
    main_db_path: String,
    keyfile_path: String,
    password: String,
    show_password: bool,
    error: Option<String>,
}

impl ModifyForm {
    fn from_entry(entry: &EntrySummary) -> Self {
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

/// Tracks an in-progress close of a running KeePassXC instance.
/// Polled each UI frame by `tick_switch`. No threads needed.
enum SwitchPhase {
    Idle,
    Closing {
        lock_child: Option<std::process::Child>,
        pid: keepassxc::Pid,
        deadline: std::time::Instant,
    },
}

struct SwitchTarget {
    title: String,
    main_db_path: PathBuf,
    keyfile_path: Option<PathBuf>,
    password: SecretString,
}

struct MainScreen {
    unlocked: Option<UnlockedState>,
    keepassxc_path: Option<PathBuf>,
    add_form: Option<AddForm>,
    modify_form: Option<ModifyForm>,
    status: Option<String>,
    error: Option<String>,
    selected: Option<Uuid>,
    confirm_remove: Option<Uuid>,
    confirm_reset: bool,
    pending_switch: Option<Uuid>,
    switch_phase: SwitchPhase,
    switch_target: Option<SwitchTarget>,
}

impl MainScreen {
    fn first_run() -> Self {
        Self {
            unlocked: None,
            keepassxc_path: keepassxc::resolve_path(None).ok(),
            add_form: Some(AddForm::new()),
            modify_form: None,
            status: None,
            error: None,
            selected: None,
            confirm_remove: None,
            confirm_reset: false,
            pending_switch: None,
            switch_phase: SwitchPhase::Idle,
            switch_target: None,
        }
    }

    fn unlocked(unlocked: UnlockedState) -> Self {
        let keepassxc_path = unlocked
            .store
            .keepassxc_path()
            .or_else(|| keepassxc::resolve_path(None).ok());
        let selected = unlocked.store.active_entry();
        Self {
            unlocked: Some(unlocked),
            keepassxc_path,
            add_form: None,
            modify_form: None,
            status: None,
            error: None,
            selected,
            confirm_remove: None,
            confirm_reset: false,
            pending_switch: None,
            switch_phase: SwitchPhase::Idle,
            switch_target: None,
        }
    }
}

fn render_main(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    main: &mut MainScreen,
) {
    // Drive the switch state machine each frame.
    tick_switch(workdir, main);

    ui.heading("KeeStart");
    ui.collapsing("Threat model", |ui| ui.label(THREAT_MODEL_TEXT));
    ui.separator();

    render_keepassxc_row(ui, workdir, main);
    render_autostart_row(ui, main);
    ui.separator();

    if matches!(main.switch_phase, SwitchPhase::Closing { .. }) {
        ui.colored_label(egui::Color32::from_rgb(200, 130, 0), "Closing KeePassXC...");
    }

    if let Some(msg) = main.status.clone() {
        ui.colored_label(egui::Color32::from_rgb(0, 128, 0), msg);
    }
    if let Some(msg) = main.error.clone() {
        ui.colored_label(egui::Color32::RED, msg);
    }
    ui.separator();

    render_entries(ui, workdir, main);

    if main.add_form.is_some() {
        let MainScreen {
            add_form,
            unlocked,
            keepassxc_path,
            status,
            selected,
            ..
        } = &mut *main;
        render_add_form(
            ui,
            protector,
            workdir,
            add_form,
            unlocked,
            keepassxc_path,
            status,
            selected,
        );
    }
    if main.modify_form.is_some() {
        let MainScreen {
            modify_form,
            unlocked,
            status,
            selected,
            ..
        } = &mut *main;
        render_modify_form(ui, workdir, modify_form, unlocked, status, selected);
    }

    render_confirm_remove(ui, workdir, main);
    render_confirm_switch(ui, workdir, main);
    render_reset_all(ui, protector, workdir, main);
}

/// Advance the switch state machine. Called at the top of every `render_main`.
fn tick_switch(workdir: &Workdir, main: &mut MainScreen) {
    let SwitchPhase::Closing {
        lock_child,
        pid,
        deadline,
    } = &mut main.switch_phase
    else {
        return;
    };

    // Poll the --lock child (fire-and-forget, best-effort only).
    if let Some(child) = lock_child {
        match child.try_wait() {
            Ok(Some(_)) => {
                *lock_child = None;
            }
            Ok(None) => {}
            Err(_) => {
                *lock_child = None;
            }
        }
    }

    // Check if the process is gone.
    if !keepassxc::is_running_by_pid(*pid) {
        let target = main.switch_target.take();
        main.switch_phase = SwitchPhase::Idle;
        if let Some(target) = target {
            spawn_target(workdir, main, &target);
        }
        return;
    }

    // Timeout.
    if std::time::Instant::now() >= *deadline {
        main.switch_phase = SwitchPhase::Idle;
        main.switch_target = None;
        main.error =
            Some("KeePassXC did not close in time — close it manually and retry".to_string());
        main.status = None;
    }
}

/// Spawn the new KeePassXC instance after a switch.
fn spawn_target(_workdir: &Workdir, main: &mut MainScreen, target: &SwitchTarget) {
    let Some(kx_path) = &main.keepassxc_path else {
        main.error = Some("keepassxc path not detected yet".to_string());
        main.status = None;
        return;
    };
    match keepassxc::spawn(
        kx_path,
        &target.main_db_path,
        target.keyfile_path.as_deref(),
        &target.password,
    ) {
        Ok(_) => {
            main.status = Some(format!("switched to '{}'", target.title));
            main.error = None;
        }
        Err(e) => {
            main.error = Some(format!("failed to relaunch keepassxc: {e}"));
            main.status = None;
        }
    }
}

fn render_keepassxc_row(ui: &mut egui::Ui, workdir: &Workdir, main: &mut MainScreen) {
    ui.horizontal(|ui| {
        ui.label("KeePassXC:");
        match &main.keepassxc_path {
            Some(path) => {
                ui.monospace(display_path(path));
            }
            None => {
                ui.colored_label(egui::Color32::RED, "not found");
            }
        }
        if ui.button("Re-detect").clicked() {
            main.keepassxc_path = keepassxc::resolve_path(None).ok();
            persist_keepassxc_path(workdir, main);
        }
        if ui.button("Browse...").clicked() {
            if let Some(picked) = rfd::FileDialog::new()
                .set_title("Locate the keepassxc executable")
                .pick_file()
            {
                match keepassxc::resolve_path(Some(&picked)) {
                    Ok(validated) => {
                        main.keepassxc_path = Some(validated);
                        persist_keepassxc_path(workdir, main);
                    }
                    Err(e) => {
                        main.error = Some(format!("invalid keepassxc path: {e}"));
                        main.status = None;
                    }
                }
            }
        }
    });
}

fn persist_keepassxc_path(workdir: &Workdir, main: &mut MainScreen) {
    let Some(path) = main.keepassxc_path.clone() else {
        main.error = Some("keepassxc not found".to_string());
        main.status = None;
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
            main.status = Some("keepassxc path updated".to_string());
            main.error = None;
        }
        Err(e) => {
            main.error = Some(e.to_string());
            main.status = None;
        }
    }
}

fn render_autostart_row(ui: &mut egui::Ui, main: &mut MainScreen) {
    ui.horizontal(|ui| {
        ui.label("Autostart:");
        match keestart_open_exe_path() {
            Some(exe) => {
                let mut registered = autostart::is_registered().unwrap_or(false);
                let previous = registered;
                ui.checkbox(&mut registered, "Launch KeeStart at login");
                if registered != previous {
                    let result = if registered { autostart::register(&exe) } else { autostart::deregister() };
                    match result {
                        Ok(()) => { main.status = Some("autostart updated".to_string()); main.error = None; }
                        Err(e) => { main.error = Some(format!("could not update autostart: {e}")); main.status = None; }
                    }
                }
            }
            None => {
                ui.colored_label(egui::Color32::RED,
                    "keestart-open binary not found next to keestart \u{2014} cannot manage autostart");
            }
        }
    });
}

fn render_entries(ui: &mut egui::Ui, workdir: &Workdir, main: &mut MainScreen) {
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
        ui.set_min_width(ui.available_width());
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
            let text = format!("{title}\n{}", display_path(&entry.main_db_path));
            ui.selectable_value(&mut main.selected, Some(entry.id), text);
        }
    });

    ui.horizontal(|ui| {
        let adding = main.add_form.is_some();
        let modifying = main.modify_form.is_some();
        let selected_entry = main
            .selected
            .and_then(|id| entries.iter().find(|e| e.id == id));
        let has_selection = selected_entry.is_some();

        if ui
            .button(if adding { "Cancel add" } else { "Add..." })
            .clicked()
        {
            main.add_form = if adding { None } else { Some(AddForm::new()) };
            if main.add_form.is_some() {
                main.modify_form = None;
            }
        }

        if ui
            .add_enabled(
                has_selection || modifying,
                egui::Button::new(if modifying {
                    "Cancel modify"
                } else {
                    "Modify..."
                }),
            )
            .clicked()
        {
            if modifying {
                main.modify_form = None;
            } else if let Some(entry) = selected_entry {
                main.modify_form = Some(ModifyForm::from_entry(entry));
                main.add_form = None;
            }
        }

        if ui
            .add_enabled(has_selection, egui::Button::new("Remove"))
            .clicked()
        {
            main.confirm_remove = main.selected;
        }

        let activate_label = match selected_entry {
            Some(entry) if Some(entry.id) == active_id && currently_open => "Reload keepassxc",
            Some(entry) if Some(entry.id) == active_id => "Open",
            _ => "Set active",
        };
        if ui
            .add_enabled(has_selection, egui::Button::new(activate_label))
            .on_hover_text(if matches!(selected_entry, Some(entry) if Some(entry.id) == active_id && currently_open) {
                "Closes the running KeePassXC and reopens the same entry. Skips writing the store since the active entry hasn\u{2019}t changed."
            } else if matches!(selected_entry, Some(entry) if Some(entry.id) == active_id) {
                "Opens the active entry in KeePassXC."
            } else {
                "Sets this entry as the active one and opens it."
            })
            .clicked()
        {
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
        main.error = Some("keepassxc path not detected yet".to_string());
        main.status = None;
        return;
    };
    if keepassxc::is_running(kx_path).is_some() {
        main.pending_switch = Some(target);
        return;
    }
    begin_switch(workdir, main, target);
}

/// Start the switch flow: update the store, then either spawn directly
/// (fast path) or begin closing the running instance (slow path).
fn begin_switch(workdir: &Workdir, main: &mut MainScreen, target: Uuid) {
    let Some(state) = &mut main.unlocked else {
        main.error = Some("no store loaded".to_string());
        main.status = None;
        return;
    };

    // Extract entry data before store write (borrow issues otherwise).
    let entry = state
        .store
        .entries()
        .find(|e| e.id == target)
        .map(|e| e.clone());
    let Some(entry) = entry else {
        main.error = Some("entry no longer exists".to_string());
        main.status = None;
        return;
    };
    let password = match state.store.entry_password(target) {
        Ok(pw) => pw,
        Err(e) => {
            main.error = Some(e.to_string());
            main.status = None;
            return;
        }
    };

    // Only persist the store if the active entry actually changes.
    // "Reload" (same entry) skips the write — it's a no-op for the store.
    let current_active = state.store.active_entry();
    if current_active != Some(target) {
        state.store.set_active_entry(Some(target));
        if let Err(e) = workdir.write_store(
            &state.store,
            &master_secret_to_password(&state.master_secret),
        ) {
            main.error = Some(e.to_string());
            main.status = None;
            return;
        }
    }

    let kx_path = match &main.keepassxc_path {
        Some(p) => p.clone(),
        None => {
            main.error = Some("keepassxc path not detected yet".to_string());
            main.status = None;
            return;
        }
    };

    if let Some(pid) = keepassxc::is_running(&kx_path) {
        // Fire --lock (fire-and-forget) and close signal, then poll each frame.
        let lock_child = std::process::Command::new(&kx_path)
            .arg("--lock")
            .stdin(std::process::Stdio::null())
            .spawn()
            .ok();
        keepassxc::request_close(pid);

        main.switch_target = Some(SwitchTarget {
            title: entry.title.clone(),
            main_db_path: entry.main_db_path.clone(),
            keyfile_path: entry.keyfile_path.clone(),
            password,
        });
        main.switch_phase = SwitchPhase::Closing {
            lock_child,
            pid,
            deadline: std::time::Instant::now() + Duration::from_secs(8),
        };
    } else {
        // Fast path: no running instance, just spawn.
        match keepassxc::spawn(
            &kx_path,
            &entry.main_db_path,
            entry.keyfile_path.as_deref(),
            &password,
        ) {
            Ok(_) => {
                main.status = Some(format!("switched to '{}'", entry.title));
                main.error = None;
            }
            Err(e) => {
                main.error = Some(format!("failed to relaunch keepassxc: {e}"));
                main.status = None;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_add_form(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    add_form: &mut Option<AddForm>,
    unlocked: &mut Option<UnlockedState>,
    keepassxc_path: &Option<PathBuf>,
    status: &mut Option<String>,
    selected: &mut Option<Uuid>,
) {
    let Some(form) = add_form.as_mut() else {
        return;
    };
    let mut close = false;
    ui.group(|ui| {
        ui.label("Add a main database");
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
            ui.label("Password:");
            ui.add(egui::TextEdit::singleline(&mut form.password).password(!form.show_password));
            let eye = ui
                .add(egui::Button::new("\u{1F441}"))
                .on_hover_text("Hold to reveal the typed password");
            form.show_password = eye.is_pointer_button_down_on();
            ui.small("leave empty if the database uses only a keyfile");
        });
        if let Some(err) = &form.error {
            ui.colored_label(egui::Color32::RED, err.as_str());
        }
        ui.horizontal(|ui| {
            let can_submit = keepassxc_path.is_some();
            if !can_submit {
                ui.colored_label(egui::Color32::RED, "detect keepassxc first");
            }
            if ui
                .add_enabled(can_submit, egui::Button::new("Add"))
                .clicked()
            {
                if let Some(kx_path) = keepassxc_path.clone() {
                    match submit_add_form(protector, workdir, &kx_path, unlocked, form) {
                        Ok(new_id) => {
                            *status = Some("main database added".to_string());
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
        protector.provision(KEY_ID).map_err(|e| e.to_string())?;
        let sealed = protector
            .wrap(KEY_ID, &master_secret)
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

fn render_modify_form(
    ui: &mut egui::Ui,
    workdir: &Workdir,
    modify_form: &mut Option<ModifyForm>,
    unlocked: &mut Option<UnlockedState>,
    status: &mut Option<String>,
    selected: &mut Option<Uuid>,
) {
    let Some(form) = modify_form.as_mut() else {
        return;
    };
    let mut close = false;
    ui.group(|ui| {
        ui.label("Modify the selected main database entry");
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
                .on_hover_text("Hold to reveal the typed password");
            form.show_password = eye.is_pointer_button_down_on();
            ui.small("leave empty to keep the current password");
        });
        if let Some(err) = &form.error {
            ui.colored_label(egui::Color32::RED, err.as_str());
        }
        ui.horizontal(|ui| {
            if ui.button("Save").clicked() {
                match submit_modify_form(workdir, unlocked, form) {
                    Ok(title) => {
                        *status = Some(format!("entry '{title}' updated"));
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

fn render_confirm_remove(ui: &mut egui::Ui, workdir: &Workdir, main: &mut MainScreen) {
    let Some(target) = main.confirm_remove else {
        return;
    };
    let title = main
        .unlocked
        .as_ref()
        .and_then(|state| state.store.entries().find(|e| e.id == target))
        .map(|e| e.title)
        .unwrap_or_default();

    ui.separator();
    ui.colored_label(
        egui::Color32::from_rgb(200, 130, 0),
        format!("Remove '{title}'? This cannot be undone."),
    );
    ui.horizontal(|ui| {
        if ui.button("Confirm remove").clicked() {
            main.confirm_remove = None;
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
                    main.status = Some(format!("removed '{title}'"));
                    main.error = None;
                }
                Err(e) => {
                    main.error = Some(e);
                    main.status = None;
                }
            }
        }
        if ui.button("Cancel").clicked() {
            main.confirm_remove = None;
        }
    });
}

fn render_confirm_switch(ui: &mut egui::Ui, workdir: &Workdir, main: &mut MainScreen) {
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

    ui.separator();
    ui.colored_label(egui::Color32::from_rgb(200, 130, 0), format!(
        "Switching to '{title}' will close the running KeePassXC session. Save any unsaved changes there first."
    ));
    ui.horizontal(|ui| {
        if ui.button("Continue").clicked() {
            main.pending_switch = None;
            begin_switch(workdir, main, target);
        }
        if ui.button("Cancel").clicked() {
            main.pending_switch = None;
        }
    });
}

fn render_reset_all(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    main: &mut MainScreen,
) {
    ui.separator();
    if ui.button("Reset all").clicked() {
        main.confirm_reset = true;
    }
    if !main.confirm_reset {
        return;
    }

    let mut open = true;
    egui::Window::new("Reset all")
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ui.ctx(), |ui| {
            ui.label(
                "This deletes ALL secrets KeeStart stores locally on this device:\n\
                 \u{2022} the private store with all registered main-database credentials\n\
                 \u{2022} the hardware-protected master secret and its Protector key\n\
                 \u{2022} the autostart registration\n\
                 This cannot be undone.",
            );
            ui.add_space(6.0);
            ui.label(
                "Your main database files on disk are NOT touched \u{2014} they remain fully \
                intact and can still be opened manually in KeePassXC at any time.",
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("Reset all").clicked() {
                    main.confirm_reset = false;
                    match perform_reset_all(protector, workdir) {
                        Ok(()) => {
                            *main = MainScreen::first_run();
                            main.status = Some("reset complete".to_string());
                        }
                        Err(e) => {
                            main.error = Some(e);
                            main.status = None;
                        }
                    }
                }
                if ui.button("Cancel").clicked() {
                    main.confirm_reset = false;
                }
            });
        });
    if !open {
        main.confirm_reset = false;
    }
}

fn perform_reset_all(protector: &dyn Protector, workdir: &Workdir) -> Result<(), String> {
    let _ = autostart::deregister();
    let _ = protector.delete(KEY_ID);
    remove_file_if_exists(&workdir.store_path())?;
    remove_file_if_exists(&workdir.sealed_blob_path())?;
    Ok(())
}

fn keepassxc_running(main: &MainScreen) -> bool {
    main.keepassxc_path
        .as_deref()
        .and_then(keepassxc::is_running)
        .is_some()
}

fn remove_file_if_exists(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

fn keestart_open_exe_path() -> Option<PathBuf> {
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    #[cfg(target_os = "windows")]
    let name = "keestart-open.exe";
    #[cfg(not(target_os = "windows"))]
    let name = "keestart-open";
    let candidate = dir.join(name);
    candidate.is_file().then_some(candidate)
}
