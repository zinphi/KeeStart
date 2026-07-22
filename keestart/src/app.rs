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

fn display_path(path: &Path) -> String {
    let full = path.display().to_string();
    full.strip_prefix(r"\\?\")
        .map(str::to_string)
        .unwrap_or(full)
}

const PROTECTOR_WINDOWS_HELLO: &str = "\u{1F510} Windows Hello";
const PROTECTOR_TOUCH_ID: &str = "\u{1F464} Touch ID / Passcode";
const PROTECTOR_TPM_PIN: &str = "\u{1F511} TPM 2.0 + PIN";

const TOOLTIP_WINDOWS_HELLO: &str =
    "Hardware-backed authentication via Windows Hello (TPM-protected PIN/biometric).\n\
     The secret is bound to this device \u{2014} no offline brute force possible.\n\
     Anti-hammering: after repeated wrong attempts, the TPM locks out temporarily.\n\
     Does NOT protect against another process running as the same OS user.";

const TOOLTIP_TOUCH_ID: &str =
    "Hardware-backed authentication via macOS Touch ID or device passcode.\n\
     Backed by the Secure Enclave \u{2014} no offline brute force possible.\n\
     Anti-hammering: the Secure Enclave enforces escalating delays.\n\
     Does NOT protect against another process running as the same OS user.";

const TOOLTIP_TPM_PIN: &str =
    "Hardware-backed authentication via TPM 2.0 with a user-chosen PIN.\n\
     The secret is sealed to this device \u{2014} no offline brute force possible.\n\
     Anti-hammering: after maxTries wrong attempts, the TPM locks out for recoveryTime.\n\
     Does NOT protect against another process running as the same OS user.";

/// Tooltip shown on the auth label when the store has not been initialized yet.
const TOOLTIP_UNINITIALIZED: &str =
    "Not yet initialized. Click \u{201C}Initialize store\u{201D} below to set it up.";

/// Tooltip shown on the auth label when the store is locked.
const TOOLTIP_LOCKED: &str = "Locked. Authenticate to unlock the private store.";

/// Prefix prepended to the backend tooltip when the store is unlocked.
const TOOLTIP_UNLOCKED_PREFIX: &str = "Unlocked.\n";

pub struct App {
    workdir: Option<Workdir>,
    protector: Box<dyn Protector>,
    screen: Screen,
}

enum Screen {
    Fatal(String),
    Refused(String),
    Locked { error: Option<String> },
    Initialize,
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
                    Screen::Initialize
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
                    Screen::Initialize => {
                        let workdir = workdir.as_ref().expect("workdir resolved when Initialize");
                        let next = render_initialize(ui, protector.as_ref(), workdir);
                        next
                    }
                    Screen::Main(main) => {
                        let workdir = workdir.as_ref().expect("workdir resolved when Main");
                        let locked = render_main(ui, protector.as_ref(), workdir, main);
                        if locked {
                            Some(Screen::Locked { error: None })
                        } else if !workdir.store_path().is_file() {
                            // Reset deleted the store — go back to Initialize.
                            Some(Screen::Initialize)
                        } else {
                            None
                        }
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

/// First-run initialization screen. Shows title, auth section (red to
/// indicate uninitialized state), and two consecutive buttons for each
/// initialization step. After successful initialization, transitions to
/// the full management screen with the store already loaded in memory.
fn render_initialize(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
) -> Option<Screen> {
    use keestart_core::protector::Backend;

    // Persist initialization progress across frames via a local static.
    // This is safe because the function is only called from the Initialize
    // screen, which is replaced once initialization completes.
    static PHASE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

    ui.heading("KeeStart");
    ui.label(
        egui::RichText::new(" \u{2014} Platform-secured KeePassXC startup manager")
            .color(egui::Color32::from_gray(160)),
    );

    ui.separator();

    // Auth section — show the active backend in red (not yet initialized).
    let backend = Backend::for_current_os();
    let (label, _tooltip) = match backend {
        Backend::WindowsHello => (PROTECTOR_WINDOWS_HELLO, TOOLTIP_WINDOWS_HELLO),
        Backend::MacSecureEnclave => (PROTECTOR_TOUCH_ID, TOOLTIP_TOUCH_ID),
        Backend::TpmPin => (PROTECTOR_TPM_PIN, TOOLTIP_TPM_PIN),
    };
    ui.horizontal(|ui| {
        ui.label("Auth:");
        let resp = ui.colored_label(egui::Color32::RED, label);
        resp.on_hover_text(TOOLTIP_UNINITIALIZED);
    });

    ui.separator();

    let phase = PHASE.load(std::sync::atomic::Ordering::Relaxed);
    // Capture any transition to return after the closures.
    let mut transition: Option<Screen> = None;

    // Step 1: Create TPM-backed key.
    let step1_done = phase >= 1;
    ui.horizontal(|ui| {
        if step1_done {
            ui.colored_label(egui::Color32::from_rgb(0, 180, 0), "\u{2713}");
        } else {
            ui.label("\u{2460}");
        }
        ui.label("Create a TPM-backed key for this device");
        if !step1_done {
            let btn = ui.button("Authenticate").on_hover_text(
                "Prompts Windows Hello to create a TPM-backed key bound to this device.",
            );
            if btn.clicked() {
                match protector.provision(KEY_ID) {
                    Ok(()) => {
                        PHASE.store(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    Err(e) => {
                        transition = Some(Screen::Fatal(format!(
                            "Windows Hello key creation failed: {e}"
                        )));
                    }
                }
            }
        }
    });
    if transition.is_some() {
        return transition;
    }

    // Step 2: Seal the master secret.
    let step2_done = phase >= 2;
    ui.horizontal(|ui| {
        if step2_done {
            ui.colored_label(egui::Color32::from_rgb(0, 180, 0), "\u{2713}");
        } else {
            ui.label("\u{2461}");
        }
        ui.label("Seal the master secret with that key");
        if phase == 1 && !step2_done {
            let btn = ui.button("Authenticate").on_hover_text(
                "Prompts Windows Hello to sign the challenge and seal the master secret.",
            );
            if btn.clicked() {
                match pwgen::generate_master_secret() {
                    Ok(master_secret) => match protector.wrap(KEY_ID, &master_secret) {
                        Ok(sealed) => {
                            let password = master_secret_to_password(&master_secret);
                            if let Err(e) = workdir
                                .ensure_created()
                                .and_then(|_| workdir.write_sealed_blob(&sealed.to_bytes()))
                                .and_then(|_| {
                                    let store = Store::new();
                                    workdir.write_store(&store, &password)
                                })
                            {
                                transition =
                                    Some(Screen::Fatal(format!("could not write store: {e}")));
                            } else {
                                PHASE.store(2, std::sync::atomic::Ordering::Relaxed);
                                let main = MainScreen::unlocked(UnlockedState {
                                    store: Store::new(),
                                    master_secret,
                                });
                                transition = Some(Screen::Main(Box::new(main)));
                            }
                        }
                        Err(e) => {
                            transition =
                                Some(Screen::Fatal(format!("Windows Hello sealing failed: {e}")));
                        }
                    },
                    Err(e) => {
                        transition = Some(Screen::Fatal(format!(
                            "could not generate master secret: {e}"
                        )));
                    }
                }
            }
        }
    });

    transition
}

/// Locked screen — auth section (orange with square indicator) above a
/// separator, then a line with description text + "Authenticate" button.
fn render_locked(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    error: &mut Option<String>,
) -> Option<Screen> {
    use keestart_core::protector::Backend;

    let mut unlocked_main: Option<Box<MainScreen>> = None;

    ui.heading("KeeStart");
    ui.label(
        egui::RichText::new(" \u{2014} Platform-secured KeePassXC startup manager")
            .color(egui::Color32::from_gray(160)),
    );

    ui.separator();

    // Auth section — orange label only (no square).
    let backend = Backend::for_current_os();
    let (label, _tooltip) = match backend {
        Backend::WindowsHello => (PROTECTOR_WINDOWS_HELLO, TOOLTIP_WINDOWS_HELLO),
        Backend::MacSecureEnclave => (PROTECTOR_TOUCH_ID, TOOLTIP_TOUCH_ID),
        Backend::TpmPin => (PROTECTOR_TPM_PIN, TOOLTIP_TPM_PIN),
    };
    ui.horizontal(|ui| {
        ui.label("Auth:");
        let resp = ui.colored_label(egui::Color32::from_rgb(200, 130, 0), label);
        resp.on_hover_text(TOOLTIP_LOCKED);
    });

    ui.separator();

    // Bullet + description + "Authenticate" button on the same line.
    ui.horizontal(|ui| {
        ui.label("\u{2022}");
        ui.label("A private store already exists. Authenticate to unlock it.");
        let btn = ui.button("Authenticate").on_hover_text(
            "Prompts for Windows Hello / Touch ID / TPM PIN to unlock the private store.",
        );
        if btn.clicked() {
            match unlock(protector, workdir) {
                Ok(main) => unlocked_main = Some(main),
                Err(e) => *error = Some(e),
            }
        }
    });

    if let Some(err) = error {
        ui.colored_label(egui::Color32::RED, err.as_str());
    }

    if let Some(main) = unlocked_main {
        return Some(Screen::Main(main));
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
    confirm_remove_target: Option<Uuid>,
    confirm_reset: bool,
    lock_requested: bool,
    pending_switch: Option<Uuid>,
    switch_phase: SwitchPhase,
    switch_target: Option<SwitchTarget>,
    // Inactivity timeout.
    last_activity: std::time::Instant,
    timeout_secs: u64,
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
            confirm_remove_target: None,
            confirm_reset: false,
            lock_requested: false,
            pending_switch: None,
            switch_phase: SwitchPhase::Idle,
            switch_target: None,
            last_activity: std::time::Instant::now(),
            timeout_secs: 60,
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
            confirm_remove_target: None,
            confirm_reset: false,
            lock_requested: false,
            pending_switch: None,
            switch_phase: SwitchPhase::Idle,
            switch_target: None,
            last_activity: std::time::Instant::now(),
            timeout_secs: 60,
        }
    }

    fn reset_idle(&mut self) {
        self.last_activity = std::time::Instant::now();
    }
}

/// Tooltip for the title section — explains what KeeStart does.
const TITLE_TOOLTIP: &str = "KeeStart manages credentials for your KeePassXC databases.\n\
     It stores them in a hardware-protected private store and can\n\
     automatically open the active database at login via keestart-open.\n\n\
     \u{2022} Add, modify, or remove main database entries\n\
     \u{2022} Set which entry opens automatically at login\n\
     \u{2022} Switch between entries without re-entering passwords\n\
     \u{2022} Reset all locally stored secrets (your .kdbx files stay intact)";

fn render_main(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    main: &mut MainScreen,
) -> bool {
    // Inactivity timeout: lock the store if idle for too long.
    if main.unlocked.is_some() {
        // Reset idle timer on any button click or keyboard event this frame.
        if ui.input(|i| {
            i.pointer.any_pressed()
                || i.events
                    .iter()
                    .any(|e| matches!(e, egui::Event::Key { .. }))
        }) {
            main.reset_idle();
        }

        if main.last_activity.elapsed() >= Duration::from_secs(main.timeout_secs) {
            main.lock_requested = true;
        }
    }

    // Request a repaint in ~1s while unlocked so the countdown updates
    // and auto-lock fires even without user input, without burning CPU.
    if main.unlocked.is_some() {
        ui.ctx().request_repaint_after(Duration::from_secs(1));
    }

    tick_switch(workdir, main);

    // Title section with one-line description and hover tooltip.
    ui.horizontal(|ui| {
        ui.heading("KeeStart").on_hover_text(TITLE_TOOLTIP);
        ui.label(
            egui::RichText::new(" \u{2014} Platform-secured KeePassXC startup manager")
                .color(egui::Color32::from_gray(160)),
        );
    });

    ui.separator();

    // Protector status row (replaces collapsible "Threat model" section).
    render_protector_row(ui, protector, main);

    ui.separator();

    render_keepassxc_row(ui, workdir, main);

    ui.separator();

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
    render_confirm_reset(ui, protector, workdir, main);

    // Handle lock request from render_protector_row or inactivity timeout.
    if main.lock_requested {
        main.lock_requested = false;
        // Zeroize the master secret before dropping the unlocked state.
        if let Some(state) = &mut main.unlocked {
            state.master_secret.zeroize();
        }
        main.unlocked = None;
        main.switch_phase = SwitchPhase::Idle;
        main.status = None;
        main.error = None;
        return true;
    }

    false
}

/// Show which protector backend is active, with hover tooltip for threat model.
/// Uses `Backend::for_current_os()` to determine which backend is compiled in.
/// Also shows inactivity timeout countdown and an adjustable timeout slider
/// in the same line as the auth label when unlocked.
fn render_protector_row(ui: &mut egui::Ui, _protector: &dyn Protector, main: &mut MainScreen) {
    use keestart_core::protector::Backend;

    let backend = Backend::for_current_os();
    let (label, tooltip) = match backend {
        Backend::WindowsHello => (PROTECTOR_WINDOWS_HELLO, TOOLTIP_WINDOWS_HELLO),
        Backend::MacSecureEnclave => (PROTECTOR_TOUCH_ID, TOOLTIP_TOUCH_ID),
        Backend::TpmPin => (PROTECTOR_TPM_PIN, TOOLTIP_TPM_PIN),
    };

    // Track whether the Lock button was clicked (can't return from inside the closure).
    let mut lock_clicked = false;

    ui.horizontal(|ui| {
        ui.label("Auth:");

        // Active backend (green) — only the platform-appropriate one is shown.
        // Prepend "Unlocked. " to the tooltip when the store is unlocked.
        let display_tooltip = if main.unlocked.is_some() {
            format!("{TOOLTIP_UNLOCKED_PREFIX}{tooltip}")
        } else {
            tooltip.to_string()
        };
        let resp = ui.colored_label(egui::Color32::from_rgb(0, 180, 0), label);
        resp.on_hover_text(display_tooltip);

        // Lock button right after auth label, before auto-lock items.
        if main.unlocked.is_some() {
            let lock_btn = ui
                .button("Lock")
                .on_hover_text("Lock the store immediately, requiring authentication to unlock.");
            if lock_btn.clicked() {
                lock_clicked = true;
            }

            if !lock_clicked {
                // Inactivity timeout controls — same line.
                let elapsed = main.last_activity.elapsed().as_secs();
                let remaining = main.timeout_secs.saturating_sub(elapsed);
                ui.label(format!("Auto-lock: {remaining}s"));
                ui.add(egui::Slider::new(&mut main.timeout_secs, 10..=300).text("s"))
                    .on_hover_text(
                        "How long (10\u{2013}300 seconds) of inactivity before the store is locked.",
                    );
            }
        }
    });

    if lock_clicked {
        main.lock_requested = true;
    }
}

fn tick_switch(workdir: &Workdir, main: &mut MainScreen) {
    let SwitchPhase::Closing {
        lock_child,
        pid,
        deadline,
    } = &mut main.switch_phase
    else {
        return;
    };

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

    if !keepassxc::is_running_by_pid(*pid) {
        let target = main.switch_target.take();
        main.switch_phase = SwitchPhase::Idle;
        if let Some(target) = target {
            spawn_target(workdir, main, &target);
        }
        return;
    }

    if std::time::Instant::now() >= *deadline {
        main.switch_phase = SwitchPhase::Idle;
        main.switch_target = None;
        main.error =
            Some("KeePassXC did not close in time — close it manually and retry".to_string());
        main.status = None;
    }
}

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

/// Close KeePassXC without reopening. Reuses the same close logic as the
/// switch flow: fire --lock + request_close, poll each frame.
fn close_keepassxc(_workdir: &Workdir, main: &mut MainScreen) {
    let Some(kx_path) = &main.keepassxc_path else {
        return;
    };
    if let Some(pid) = keepassxc::is_running(kx_path) {
        let lock_child = std::process::Command::new(kx_path)
            .arg("--lock")
            .stdin(std::process::Stdio::null())
            .spawn()
            .ok();
        keepassxc::request_close(pid);
        main.switch_phase = SwitchPhase::Closing {
            lock_child,
            pid,
            deadline: std::time::Instant::now() + Duration::from_secs(8),
        };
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
                let _cb = ui.checkbox(&mut registered, "Launch KeeStart at login")
                    .on_hover_text("Register keestart-open to run automatically at login.");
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

        let add_btn = ui
            .button(if adding { "Cancel add" } else { "Add..." })
            .on_hover_text("Register a new main database entry.");
        if add_btn.clicked() {
            main.add_form = if adding { None } else { Some(AddForm::new()) };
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
                main.modify_form = Some(ModifyForm::from_entry(entry));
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

        // "Close KeePassXC" button — only shown when an instance is running.
        // Reuses the same close logic as the switch flow.
        if currently_open {
            let close_btn = ui
                .button("Close")
                .on_hover_text("Closes the running KeePassXC instance without reopening anything.");
            if close_btn.clicked() {
                close_keepassxc(workdir, main);
            }
        }

        let activate_label = match selected_entry {
            Some(entry) if Some(entry.id) == active_id && currently_open => "Reload keepassxc",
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

fn begin_switch(workdir: &Workdir, main: &mut MainScreen, target: Uuid) {
    let Some(state) = &mut main.unlocked else {
        main.error = Some("no store loaded".to_string());
        main.status = None;
        return;
    };

    let entry = state.store.entries().find(|e| e.id == target);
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
            ui.colored_label(egui::Color32::RED, err.as_str());
        }
        ui.horizontal(|ui| {
            let can_submit = keepassxc_path.is_some();
            if !can_submit {
                ui.colored_label(egui::Color32::RED, "detect keepassxc first");
            }
            let add_btn = ui
                .add_enabled(can_submit, egui::Button::new("Add"))
                .on_hover_text("Verify credentials and add this entry to the store.");
            if add_btn.clicked() {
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
            ui.colored_label(egui::Color32::RED, err.as_str());
        }
        ui.horizontal(|ui| {
            let save = ui.button("Save").on_hover_text("Verify and save changes.");
            if save.clicked() {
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

/// Inline remove confirmation (no popup window).
fn render_confirm_remove(ui: &mut egui::Ui, workdir: &Workdir, main: &mut MainScreen) {
    let Some(target) = main.confirm_remove_target else {
        return;
    };
    let title = main
        .unlocked
        .as_ref()
        .and_then(|state| state.store.entries().find(|e| e.id == target))
        .map(|e| e.title)
        .unwrap_or_default();

    ui.colored_label(
        egui::Color32::from_rgb(200, 130, 0),
        format!("Remove '{title}'? This cannot be undone."),
    );
    ui.horizontal(|ui| {
        let confirm = ui
            .button("Confirm remove")
            .on_hover_text("Permanently delete this entry from the store.");
        if confirm.clicked() {
            main.confirm_remove_target = None;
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
        let cancel = ui.button("Cancel").on_hover_text("Keep this entry.");
        if cancel.clicked() {
            main.confirm_remove_target = None;
        }
    });
}

/// Inline switch confirmation (no popup window).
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

    ui.colored_label(
        egui::Color32::from_rgb(200, 130, 0),
        format!("Switching to '{title}' will close the running KeePassXC. Save changes first."),
    );
    ui.horizontal(|ui| {
        let cont = ui
            .button("Continue")
            .on_hover_text("Close KeePassXC and open the selected entry.");
        if cont.clicked() {
            main.pending_switch = None;
            begin_switch(workdir, main, target);
        }
        let cancel = ui
            .button("Cancel")
            .on_hover_text("Abort. KeePassXC stays open.");
        if cancel.clicked() {
            main.pending_switch = None;
        }
    });
}

/// Inline reset confirmation (no popup window).
fn render_confirm_reset(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    main: &mut MainScreen,
) {
    ui.separator();
    let reset = ui.button("\u{26A0}\u{FE0F} Reset all")
        .on_hover_text("Delete ALL locally stored secrets: the private store, the hardware-protected master key, and the autostart registration.\nYour .kdbx files are NOT touched.");
    if reset.clicked() {
        main.confirm_reset = true;
    }
    if !main.confirm_reset {
        return;
    }

    ui.colored_label(
        egui::Color32::from_rgb(200, 130, 0),
        "This deletes ALL secrets KeeStart stores locally on this device:",
    );
    ui.label("\u{2022} the private store with all registered main-database credentials");
    ui.label("\u{2022} the hardware-protected master secret and its Protector key");
    ui.label("\u{2022} the autostart registration");
    ui.colored_label(
        egui::Color32::DARK_GREEN,
        "Your KeePassXC database files on disk are NOT touched.",
    );
    ui.horizontal(|ui| {
        let confirm = ui
            .button("Reset all")
            .on_hover_text("Irreversibly delete all KeeStart data. Your .kdbx files stay intact.");
        if confirm.clicked() {
            main.confirm_reset = false;
            match perform_reset_all(protector, workdir) {
                Ok(()) => {
                    *main = MainScreen::first_run();
                }
                Err(e) => {
                    main.error = Some(e);
                    main.status = None;
                }
            }
        }
        let cancel = ui
            .button("Cancel")
            .on_hover_text("Abort. KeeStart data stays.");
        if cancel.clicked() {
            main.confirm_reset = false;
        }
    });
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
