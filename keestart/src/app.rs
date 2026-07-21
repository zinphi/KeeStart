//! The GUI's state machine and screens.
//!
//! `keestart` is the only binary that ever writes the working directory
//! (see plan.md's Architecture section). Screens: first-launch capability
//! refusal, unlock-existing-store, and the main management screen (Add /
//! List / Remove / Set active / Reset all / Autostart toggle / Threat-model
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

/// The top-level `eframe::App`.
pub struct App {
    workdir: Option<Workdir>,
    protector: Box<dyn Protector>,
    screen: Screen,
}

enum Screen {
    /// Unrecoverable startup error (e.g. the working directory is unresolvable).
    Fatal(String),
    /// No usable hardware-backed authentication mechanism was found; refuse
    /// before showing any Add-DB UI (see plan.md's "First launch" feature).
    Refused(String),
    /// A private store already exists on disk but hasn't been unlocked yet
    /// this session.
    Locked { error: Option<String> },
    /// Unlocked (or first-run, nothing on disk yet) management screen.
    Main(Box<MainScreen>),
}

impl App {
    /// Resolve the working directory, probe Protector capability, and land
    /// on the appropriate initial screen.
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

/// The private store plus the master secret needed to re-save it, held for
/// the duration of the GUI session once unlocked (or freshly created).
struct UnlockedState {
    store: Store,
    master_secret: MasterSecret,
}

struct AddForm {
    title: String,
    main_db_path: String,
    keyfile_path: String,
    password: String,
    error: Option<String>,
}

impl AddForm {
    fn new() -> Self {
        Self {
            title: String::new(),
            main_db_path: String::new(),
            keyfile_path: String::new(),
            password: String::new(),
            error: None,
        }
    }
}

impl Drop for AddForm {
    fn drop(&mut self) {
        // egui's TextEdit only works with a plain `String` buffer, so the
        // password briefly exists in one; zeroize it explicitly on drop
        // rather than relying on the allocator to happen to overwrite it.
        self.password.zeroize();
    }
}

struct MainScreen {
    unlocked: Option<UnlockedState>,
    keepassxc_path: Option<PathBuf>,
    add_form: Option<AddForm>,
    status: Option<String>,
    error: Option<String>,
    confirm_remove: Option<Uuid>,
    confirm_reset: bool,
    pending_switch: Option<Uuid>,
}

impl MainScreen {
    fn first_run() -> Self {
        Self {
            unlocked: None,
            keepassxc_path: keepassxc::resolve_path(None).ok(),
            add_form: Some(AddForm::new()),
            status: None,
            error: None,
            confirm_remove: None,
            confirm_reset: false,
            pending_switch: None,
        }
    }

    fn unlocked(unlocked: UnlockedState) -> Self {
        let keepassxc_path = unlocked
            .store
            .keepassxc_path()
            .or_else(|| keepassxc::resolve_path(None).ok());
        Self {
            unlocked: Some(unlocked),
            keepassxc_path,
            add_form: None,
            status: None,
            error: None,
            confirm_remove: None,
            confirm_reset: false,
            pending_switch: None,
        }
    }
}

fn render_main(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    main: &mut MainScreen,
) {
    ui.heading("KeeStart");
    ui.collapsing("Threat model", |ui| {
        ui.label(THREAT_MODEL_TEXT);
    });
    ui.separator();

    render_keepassxc_row(ui, workdir, main);
    render_autostart_row(ui, main);
    ui.separator();

    if let Some(msg) = main.status.clone() {
        ui.colored_label(egui::Color32::from_rgb(0, 128, 0), msg);
    }
    if let Some(msg) = main.error.clone() {
        ui.colored_label(egui::Color32::RED, msg);
    }
    ui.separator();

    render_entries(ui, workdir, main);

    if main.add_form.is_some() {
        // Need `add_form` and `unlocked` mutably at the same time (Add can
        // create the store on first run); borrow the fields disjointly for
        // just this one call rather than passing `main` as a whole.
        let MainScreen {
            add_form,
            unlocked,
            keepassxc_path,
            status,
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
        );
    } else if main.unlocked.is_some() && ui.button("Add main database").clicked() {
        main.add_form = Some(AddForm::new());
    }

    render_confirm_remove(ui, workdir, main);
    render_confirm_switch(ui, workdir, main);
    render_reset_all(ui, protector, workdir, main);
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

/// Persist a newly detected/browsed `keepassxc` path into the store, if a
/// store already exists. On first run (no store yet), the path is only
/// cached in memory and gets written in as part of the first Add.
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
                    let result = if registered {
                        autostart::register(&exe)
                    } else {
                        autostart::deregister()
                    };
                    match result {
                        Ok(()) => {
                            main.status = Some("autostart updated".to_string());
                            main.error = None;
                        }
                        Err(e) => {
                            main.error = Some(format!("could not update autostart: {e}"));
                            main.status = None;
                        }
                    }
                }
            }
            None => {
                ui.colored_label(
                    egui::Color32::RED,
                    "keestart-open binary not found next to keestart \u{2014} cannot manage autostart",
                );
            }
        }
    });
}

fn render_entries(ui: &mut egui::Ui, workdir: &Workdir, main: &mut MainScreen) {
    let Some(state) = &main.unlocked else {
        ui.label("No main databases yet \u{2014} add one below to get started.");
        return;
    };
    let active_id = state.store.active_entry();
    let entries: Vec<EntrySummary> = state.store.entries().collect();
    let keepassxc_path = main.keepassxc_path.clone();
    let currently_open = keepassxc_path
        .as_deref()
        .and_then(keepassxc::is_running)
        .is_some();

    if entries.is_empty() {
        ui.label("No main databases yet \u{2014} add one below to get started.");
        return;
    }

    egui::Grid::new("main_db_entries")
        .num_columns(4)
        .spacing([12.0, 6.0])
        .striped(true)
        .show(ui, |ui| {
            for entry in &entries {
                let is_active = Some(entry.id) == active_id;
                let mut label = entry.title.clone();
                if is_active {
                    label.push_str(" (active)");
                }
                if is_active && currently_open {
                    label.push_str(" \u{2014} currently open");
                }
                ui.label(label);
                ui.monospace(display_path(&entry.main_db_path));
                if is_active {
                    if ui.button("Reload keepassxc").clicked() {
                        request_switch(workdir, &keepassxc_path, main, entry.id);
                    }
                } else if ui.button("Set active").clicked() {
                    request_switch(workdir, &keepassxc_path, main, entry.id);
                }
                if ui.button("Remove").clicked() {
                    main.confirm_remove = Some(entry.id);
                }
                ui.end_row();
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
    match perform_switch(workdir, kx_path, &mut main.unlocked, target) {
        Ok(title) => {
            main.status = Some(format!("switched to '{title}'"));
            main.error = None;
        }
        Err(e) => {
            main.error = Some(e);
            main.status = None;
        }
    }
}

/// Run the Switch Active DB flow (plan.md): lock + gracefully close a
/// running `keepassxc` (bounded timeout, NEVER a forceful kill), update
/// `active_entry`, then cold-start the newly active entry.
fn perform_switch(
    workdir: &Workdir,
    keepassxc_path: &Path,
    unlocked: &mut Option<UnlockedState>,
    target: Uuid,
) -> Result<String, String> {
    let state = unlocked
        .as_mut()
        .ok_or_else(|| "no store loaded".to_string())?;
    if let Some(pid) = keepassxc::is_running(keepassxc_path) {
        keepassxc::lock(keepassxc_path).map_err(|e| format!("--lock failed: {e}"))?;
        if !keepassxc::graceful_terminate(pid, Duration::from_secs(5)) {
            return Err(
                "keepassxc did not close within 5 seconds \u{2014} close it manually and retry"
                    .to_string(),
            );
        }
    }
    state.store.set_active_entry(Some(target));
    workdir
        .write_store(
            &state.store,
            &master_secret_to_password(&state.master_secret),
        )
        .map_err(|e| e.to_string())?;

    let entry = state
        .store
        .entries()
        .find(|e| e.id == target)
        .ok_or_else(|| "entry no longer exists".to_string())?;
    let password = state
        .store
        .entry_password(target)
        .map_err(|e| e.to_string())?;
    keepassxc::spawn(
        keepassxc_path,
        &entry.main_db_path,
        entry.keyfile_path.as_deref(),
        &password,
    )
    .map_err(|e| format!("failed to relaunch keepassxc: {e}"))?;
    Ok(entry.title)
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
            ui.add(egui::TextEdit::singleline(&mut form.password).password(true));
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
                        Ok(()) => {
                            *status = Some("main database added".to_string());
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

/// Submit the Add-main-DB form (plan.md's Add flow): verify the supplied
/// credentials actually open the database, then (on the very first entry)
/// create the working dir + master secret + private store from scratch,
/// finally recording the entry and ensuring autostart is registered.
fn submit_add_form(
    protector: &dyn Protector,
    workdir: &Workdir,
    keepassxc_path: &Path,
    unlocked: &mut Option<UnlockedState>,
    form: &AddForm,
) -> Result<(), String> {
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
    state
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
        // Best-effort: the autostart row's live status reflects reality
        // regardless, so a failure here isn't a hard error for Add.
        let _ = autostart::register(&exe);
    }
    Ok(())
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
    let keepassxc_path = main.keepassxc_path.clone();

    ui.separator();
    ui.colored_label(
        egui::Color32::from_rgb(200, 130, 0),
        format!(
            "Switching to '{title}' will close the running KeePassXC session. Save any unsaved \
             changes there first."
        ),
    );
    ui.horizontal(|ui| {
        if ui.button("Continue").clicked() {
            main.pending_switch = None;
            if let Some(kx_path) = &keepassxc_path {
                match perform_switch(workdir, kx_path, &mut main.unlocked, target) {
                    Ok(title) => {
                        main.status = Some(format!("switched to '{title}'"));
                        main.error = None;
                    }
                    Err(e) => {
                        main.error = Some(e);
                        main.status = None;
                    }
                }
            }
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
    if !main.confirm_reset {
        if ui.button("Reset all").clicked() {
            main.confirm_reset = true;
        }
        return;
    }
    ui.colored_label(
        egui::Color32::RED,
        "This removes ALL main-database entries, the private store, the Protector key, and the \
         autostart registration. This cannot be undone.",
    );
    ui.horizontal(|ui| {
        if ui.button("Confirm reset").clicked() {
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
}

/// Reset flow (plan.md): remove autostart + the Protector key + wipe the
/// working directory. `autostart`/Protector-key removal are best-effort
/// (e.g. "not registered"/"not provisioned" isn't a real failure here);
/// wiping the store/blob files must succeed for the reset to be reported
/// as complete.
fn perform_reset_all(protector: &dyn Protector, workdir: &Workdir) -> Result<(), String> {
    let _ = autostart::deregister();
    let _ = protector.delete(KEY_ID);
    remove_file_if_exists(&workdir.store_path())?;
    remove_file_if_exists(&workdir.sealed_blob_path())?;
    Ok(())
}

fn remove_file_if_exists(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// Locate `keestart-open`'s binary next to this one, for autostart
/// registration. Both binaries are always built/installed together.
fn keestart_open_exe_path() -> Option<PathBuf> {
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    #[cfg(target_os = "windows")]
    let name = "keestart-open.exe";
    #[cfg(not(target_os = "windows"))]
    let name = "keestart-open";
    let candidate = dir.join(name);
    candidate.is_file().then_some(candidate)
}
