//! The GUI's state machine and screens.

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

fn protector_step1_label() -> &'static str {
    match keestart_core::protector::Backend::for_current_os() {
        keestart_core::protector::Backend::WindowsHello => {
            "Create a Windows Hello key for this device"
        }
        keestart_core::protector::Backend::MacSecureEnclave => {
            "Create a Secure Enclave key for this device"
        }
        keestart_core::protector::Backend::TpmPin => "Create a TPM-backed key for this device",
    }
}

fn protector_step1_tooltip() -> &'static str {
    match keestart_core::protector::Backend::for_current_os() {
        keestart_core::protector::Backend::WindowsHello => {
            "Prompts Windows Hello to create a hardware-backed key bound to this device."
        }
        keestart_core::protector::Backend::MacSecureEnclave => {
            "Creates a Secure Enclave key on this device. No auth prompt — the key is created \
             silently and will trigger Touch ID / passcode only when it is used to decrypt."
        }
        keestart_core::protector::Backend::TpmPin => {
            "Prompts for a TPM PIN to create a hardware-backed key bound to this device."
        }
    }
}

fn protector_step2_tooltip() -> &'static str {
    match keestart_core::protector::Backend::for_current_os() {
        keestart_core::protector::Backend::WindowsHello => {
            "Prompts Windows Hello to unlock the key and seal the master secret."
        }
        keestart_core::protector::Backend::MacSecureEnclave => {
            "Encrypts the master secret with the Secure Enclave public key. No auth prompt — \
             public-key encryption does not require authentication."
        }
        keestart_core::protector::Backend::TpmPin => {
            "Prompts for the TPM PIN to unlock the key and seal the master secret."
        }
    }
}

fn protector_provision_error() -> &'static str {
    match keestart_core::protector::Backend::for_current_os() {
        keestart_core::protector::Backend::WindowsHello => "Windows Hello key creation failed",
        keestart_core::protector::Backend::MacSecureEnclave => "Secure Enclave key creation failed",
        keestart_core::protector::Backend::TpmPin => "TPM key creation failed",
    }
}

fn protector_sealing_error() -> &'static str {
    match keestart_core::protector::Backend::for_current_os() {
        keestart_core::protector::Backend::WindowsHello => "Windows Hello sealing failed",
        keestart_core::protector::Backend::MacSecureEnclave => "Secure Enclave sealing failed",
        keestart_core::protector::Backend::TpmPin => "TPM sealing failed",
    }
}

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

const TOOLTIP_UNINITIALIZED: &str =
    "Not yet initialized. Click \u{201C}Initialize store\u{201D} below to set it up.";

const TOOLTIP_LOCKED: &str = "Locked. Authenticate to unlock the private store.";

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
        protector.ensure_persistence_known();
        let persistent = protector.is_persistent();

        let screen = match protector.capability() {
            Err(e) => Screen::Refused(format!(
                "{e}. KeeStart requires Windows Hello (TPM-backed), macOS Touch ID/Secure \
                 Enclave, or a Linux TPM2 with a PIN. Please enroll one of these and restart \
                 KeeStart."
            )),
            Ok(()) => {
                if workdir.store_path().is_file() {
                    if !persistent {
                        let _ = remove_file_if_exists(&workdir.store_path());
                        let _ = remove_file_if_exists(&workdir.sealed_blob_path());
                        Screen::Initialize
                    } else {
                        Screen::Locked { error: None }
                    }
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
                        render_initialize(ui, protector.as_ref(), workdir)
                    }
                    Screen::Main(main) => {
                        let workdir = workdir.as_ref().expect("workdir resolved when Main");
                        let locked = render_main(ui, protector.as_ref(), workdir, main);
                        if locked {
                            Some(Screen::Locked { error: None })
                        } else if !workdir.store_path().is_file() {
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

fn render_initialize(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
) -> Option<Screen> {
    use keestart_core::protector::Backend;

    static PHASE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

    ui.heading("KeeStart");
    ui.label(
        egui::RichText::new(" \u{2014} Platform-secured KeePassXC startup manager")
            .color(egui::Color32::from_gray(160)),
    );

    ui.separator();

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

    let persistent = protector.is_persistent();
    if !persistent {
        render_codesign_diagnostics(ui);
        return None;
    }

    ui.colored_label(
        egui::Color32::DARK_GREEN,
        "\u{2705} Running from signed app \u{2014} persistent Secure Enclave key storage is available.",
    );

    ui.separator();

    let phase = PHASE.load(std::sync::atomic::Ordering::Relaxed);
    let mut transition: Option<Screen> = None;

    let step1_done = phase >= 1;
    ui.horizontal(|ui| {
        if step1_done {
            ui.colored_label(egui::Color32::from_rgb(0, 180, 0), "\u{2713}");
        } else {
            ui.label("\u{2460}");
        }
        ui.label(protector_step1_label());
        if !step1_done {
            let btn = ui
                .button("Create key")
                .on_hover_text(protector_step1_tooltip());
            if btn.clicked() {
                match protector.provision(KEY_ID) {
                    Ok(()) => {
                        PHASE.store(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    Err(e) => {
                        transition = Some(Screen::Fatal(format!(
                            "{}: {e}",
                            protector_provision_error()
                        )));
                    }
                }
            }
        }
    });
    if transition.is_some() {
        return transition;
    }

    let step2_done = phase >= 2;
    ui.horizontal(|ui| {
        if step2_done {
            ui.colored_label(egui::Color32::from_rgb(0, 180, 0), "\u{2713}");
        } else {
            ui.label("\u{2461}");
        }
        ui.label("Seal the master secret with that key");
        if phase == 1 && !step2_done {
            let btn = ui.button("Seal").on_hover_text(protector_step2_tooltip());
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
                                Some(Screen::Fatal(format!("{}: {e}", protector_sealing_error())));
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

fn render_locked(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    error: &mut Option<String>,
) -> Option<Screen> {
    use keestart_core::protector::Backend;

    let mut unlocked_main: Option<Box<MainScreen>> = None;
    let mut reset_to_initialize = false;

    ui.heading("KeeStart");
    ui.label(
        egui::RichText::new(" \u{2014} Platform-secured KeePassXC startup manager")
            .color(egui::Color32::from_gray(160)),
    );

    ui.separator();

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
        let is_key_mismatch = err.contains("decrypt")
            || err.contains("aes-gcm")
            || err.contains("-69")
            || err.contains("AuthFailed");
        ui.colored_label(egui::Color32::RED, err.as_str());
        if is_key_mismatch {
            ui.colored_label(
                egui::Color32::from_rgb(200, 130, 0),
                "The Secure Enclave key has changed. The stored credentials \
                 cannot be decrypted. You need to reset and start fresh.",
            );
            ui.horizontal(|ui| {
                let reset_btn = ui
                    .button("Reset")
                    .on_hover_text("Delete the old store and key, then set up from scratch.");
                if reset_btn.clicked() {
                    if let Err(e) = perform_reset_all(protector, workdir) {
                        *error = Some(e);
                    } else {
                        reset_to_initialize = true;
                    }
                }
            });
        }
    }

    if reset_to_initialize {
        return Some(Screen::Initialize);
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
    if main.unlocked.is_some() {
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

    if main.unlocked.is_some() {
        ui.ctx().request_repaint_after(Duration::from_secs(1));
    }

    tick_switch(workdir, main);

    ui.horizontal(|ui| {
        ui.heading("KeeStart").on_hover_text(TITLE_TOOLTIP);
        ui.label(
            egui::RichText::new(" \u{2014} Platform-secured KeePassXC startup manager")
                .color(egui::Color32::from_gray(160)),
        );
    });

    ui.separator();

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

    if main.lock_requested {
        main.lock_requested = false;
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

fn render_protector_row(ui: &mut egui::Ui, protector: &dyn Protector, main: &mut MainScreen) {
    use keestart_core::protector::Backend;

    let backend = Backend::for_current_os();
    let (label, tooltip) = match backend {
        Backend::WindowsHello => (PROTECTOR_WINDOWS_HELLO, TOOLTIP_WINDOWS_HELLO),
        Backend::MacSecureEnclave => (PROTECTOR_TOUCH_ID, TOOLTIP_TOUCH_ID),
        Backend::TpmPin => (PROTECTOR_TPM_PIN, TOOLTIP_TPM_PIN),
    };

    let is_unlocked = main.unlocked.is_some();
    let persistent = protector.is_persistent();

    let auth_color = if is_unlocked && !persistent {
        egui::Color32::from_rgb(200, 180, 0)
    } else {
        egui::Color32::from_rgb(0, 180, 0)
    };

    let display_tooltip = if is_unlocked {
        let prefix = if persistent {
            format!("{TOOLTIP_UNLOCKED_PREFIX}{tooltip}")
        } else {
            format!(
                "{TOOLTIP_UNLOCKED_PREFIX}{tooltip}\n\n\
                 \u{26A0}\u{FE0F} Session-only — Secure Enclave key is not persisted.\n\
                 Auto-open at login is not available. Install a provisioning\n\
                 profile with Keychain Sharing and restart."
            )
        };
        prefix
    } else {
        tooltip.to_string()
    };

    let mut lock_clicked = false;

    ui.horizontal(|ui| {
        ui.label("Auth:");
        let resp = ui.colored_label(auth_color, label);
        resp.on_hover_text(display_tooltip);

        if main.unlocked.is_some() {
            let lock_btn = ui
                .button("Lock")
                .on_hover_text("Lock the store immediately, requiring authentication to unlock.");
            if lock_btn.clicked() {
                lock_clicked = true;
            }

            if !lock_clicked {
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
            Ok(Some(_)) => *lock_child = None,
            Ok(None) => {}
            Err(_) => *lock_child = None,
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
                            main.error =
                                Some(format!("could not update autostart: {e}"));
                            main.status = None;
                        }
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

fn render_confirm_reset(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    main: &mut MainScreen,
) {
    ui.separator();
    let reset = ui
        .button("\u{26A0}\u{FE0F} Reset all")
        .on_hover_text("Delete ALL locally stored secrets. Your .kdbx files are NOT touched.");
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
            .on_hover_text("Irreversibly delete all KeeStart data.");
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
        let cancel = ui.button("Cancel");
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

// -----------------------------------------------------------------------
// Codesign diagnostics panel
// -----------------------------------------------------------------------

/// The three prerequisites for persistent SEP key storage on macOS.
fn render_codesign_diagnostics(ui: &mut egui::Ui) {
    let identity = find_apple_development_identity();
    let team_id = identity.as_ref().and_then(|id| extract_team_id(id));
    let has_entitlement = binary_has_keychain_entitlement();
    let profile = find_keestart_provisioning_profile_name();

    let all_ok = identity.is_some() && team_id.is_some() && has_entitlement && profile.is_some();

    if all_ok {
        ui.colored_label(
            egui::Color32::DARK_GREEN,
            "\u{2705} All prerequisites met — launch keestart.app to activate persistent key storage.",
        );
        return;
    }

    ui.colored_label(
        egui::Color32::from_rgb(200, 180, 0),
        "\u{26A0}\u{FE0F} Auto-open at login is unavailable",
    );

    ui.add_space(6.0);

    // 1. Signing identity
    status_row(ui, identity.is_some(), "Apple Development signing identity");
    if identity.is_some() {
        if let Some(ref tid) = team_id {
            ui.colored_label(egui::Color32::from_gray(140), format!("    Team ID: {tid}"));
        }
    } else {
        ui.colored_label(
            egui::Color32::from_gray(140),
            "    Connect your Apple ID in Xcode: Settings → Accounts",
        );
    }

    // 2. Keychain entitlement
    status_row(ui, has_entitlement, "keychain-access-groups entitlement");

    // 3. Provisioning profile
    status_row(
        ui,
        profile.is_some(),
        "Provisioning profile for org.keestart.keestart",
    );
    if profile.is_none() {
        ui.colored_label(
            egui::Color32::from_gray(140),
            "    Xcode: macOS app with bundle ID org.keestart.keestart\n\
                 + Keychain Sharing capability  →  Build (⌘R)",
        );
    }

    ui.add_space(6.0);

    let can_sign = identity.is_some() && team_id.is_some();
    if can_sign {
        let label = if has_entitlement {
            "\u{1F504} Re-Sign Binaries"
        } else {
            "\u{1F512} Sign Binaries"
        };
        let tooltip = if has_entitlement {
            "Re-apply the keychain-access-groups entitlement (required after every cargo build)."
        } else {
            "Embed the keychain-access-groups entitlement into both binaries."
        };
        let sign_btn = ui.button(label).on_hover_text(tooltip);
        if sign_btn.clicked() {
            match sign_binaries(identity.as_ref().unwrap(), team_id.as_ref().unwrap()) {
                Ok(()) => {
                    ui.colored_label(
                        egui::Color32::DARK_GREEN,
                        "\u{2705} Signed. Launch keestart.app to activate persistent key storage.",
                    );
                }
                Err(e) => {
                    ui.colored_label(egui::Color32::RED, format!("Signing failed: {e}"));
                }
            }
        }
        if !has_entitlement {
            ui.colored_label(
                egui::Color32::from_gray(140),
                "Note: cargo build replaces the signature. Sign again after each build.",
            );
        }
    } else if !can_sign && profile.is_none() && identity.is_some() {
        ui.label(egui::RichText::new("To create a provisioning profile:").strong());
        ui.label("1. Launch Xcode, create a new macOS App project");
        ui.label("2. Set Bundle Identifier to \"org.keestart.keestart\"");
        ui.label("3. In Signing & Capabilities, add \"Keychain Sharing\"");
        ui.label("4. Build once (\u{2318}R) to install the provisioning profile");
        ui.label("5. Restart KeeStart — the diagnostics update automatically");
    } else if identity.is_none() {
        ui.label("Connect your Apple ID in Xcode: Settings → Accounts, then restart KeeStart.");
    } else {
        ui.label("Complete the missing steps above, then restart KeeStart.");
    }
}

fn status_row(ui: &mut egui::Ui, ok: bool, label: &str) {
    ui.horizontal(|ui| {
        if ok {
            ui.colored_label(egui::Color32::DARK_GREEN, "\u{2705}");
        } else {
            ui.colored_label(egui::Color32::from_rgb(200, 130, 0), "\u{26A0}");
        }
        ui.label(label);
    });
}

// -----------------------------------------------------------------------
// Codesign helpers
// -----------------------------------------------------------------------

/// Extract the Team ID (OU field) from the certificate matching the given
/// identity via `security find-certificate`.  The string passed by the
/// caller looks like `"Apple Development: name (MISCDIG)"` — the parenthesized
/// part is just a suffix, not the real Team ID.  Query the actual X.509
/// Subject to get the OU value.
fn extract_team_id(identity: &str) -> Option<String> {
    use std::process::Command;

    let output = Command::new("security")
        .args(["find-certificate", "-c", identity, "-p"])
        .output()
        .ok()?;
    let pem = String::from_utf8_lossy(&output.stdout);
    if pem.is_empty() {
        return None;
    }

    let cert_output = Command::new("openssl")
        .args(["x509", "-subject", "-noout"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .ok()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.take()?.write_all(pem.as_bytes()).ok()?;
            child.wait_with_output().ok()
        })?;

    let subject = String::from_utf8_lossy(&cert_output.stdout);
    // "subject=UID=…, CN=Apple Development: name (…), OU=PBGCKVANB7, …"
    subject
        .split(',')
        .find_map(|part| {
            let trimmed = part.trim();
            trimmed
                .strip_prefix("OU=")
                .or_else(|| trimmed.strip_prefix("OU = "))
        })
        .map(|ou| ou.to_string())
}

fn find_apple_development_identity() -> Option<String> {
    use std::process::Command;
    let output = Command::new("security")
        .args(["find-identity", "-v", "-p", "codesigning"])
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.contains("\"Apple Development:") {
            if let Some(start) = trimmed.find('\"') {
                let rest = &trimmed[start + 1..];
                if let Some(end) = rest.find('\"') {
                    return Some(rest[..end].to_string());
                }
            }
        }
    }
    None
}

fn binary_has_keychain_entitlement() -> bool {
    use std::process::Command;
    // Walk up from the current executable to find the nearest .app
    // bundle.  When running from inside a .app, `current_exe()` is
    // `…/Contents/MacOS/<name>`; walk up ancestors looking for the
    // directory whose extension is `.app`.  Fall back to the bare
    // binary's sibling `keestart.app`.
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let app = exe
        .ancestors()
        .find(|a| a.extension().is_some_and(|e| e == "app") && a.is_dir())
        .map(PathBuf::from)
        .unwrap_or_else(|| exe.parent().unwrap_or(Path::new(".")).join("keestart.app"));
    if !app.is_dir() {
        return false;
    }
    let Ok(output) = Command::new("codesign")
        .args(["-d", "--entitlements", "-"])
        .arg(&app)
        .output()
    else {
        return false;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout.contains("keychain-access-groups")
}

fn find_keestart_provisioning_profile_name() -> Option<String> {
    use std::process::Command;

    let home_dir = std::env::var("HOME").unwrap_or_default();
    let home = std::path::Path::new(&home_dir);
    let dirs = [
        home.join("Library/MobileDevice/Provisioning Profiles"),
        home.join("Library/Developer/Xcode/UserData/Provisioning Profiles"),
    ];
    for dir in &dirs {
        if !dir.is_dir() {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if ext != "mobileprovision" && ext != "provisionprofile" {
                continue;
            }
            let Ok(output) = Command::new("security")
                .args(["cms", "-D", "-i"])
                .arg(&path)
                .output()
            else {
                continue;
            };
            let xml = String::from_utf8_lossy(&output.stdout);
            if xml.contains("org.keestart.keestart") {
                return entry.file_name().to_str().map(|s| s.to_string());
            }
        }
    }
    None
}

/// Wrap a standalone Mach-O binary in a minimal `.app` bundle with an
/// embedded provisioning profile so macOS AMFI will honour restricted
/// entitlements (like `keychain-access-groups`).  Returns the path to the
/// signed `.app` bundle.
///
/// See Apple TN3125 and "Signing a daemon with a restricted entitlement".
fn wrap_and_sign_binary(
    exe: &Path,
    app_name: &str,
    identity: &str,
    team_id: &str,
    profile_path: &Path,
) -> Result<PathBuf, String> {
    use std::io::Write;
    use std::process::Command;

    let exe_parent = exe.parent().unwrap_or_else(|| Path::new("."));
    let bundle_id = "org.keestart.keestart";
    let app_dir = exe_parent.join(format!("{app_name}.app"));
    let macos_dir = app_dir.join("Contents/MacOS");
    let _ = std::fs::remove_dir_all(&app_dir);
    std::fs::create_dir_all(&macos_dir)
        .map_err(|e| format!("could not create {app_name}.app/Contents/MacOS: {e}"))?;

    // Info.plist
    let plist = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
             <key>CFBundleExecutable</key>\n\
             <string>{app_name}</string>\n\
             <key>CFBundleIdentifier</key>\n\
             <string>{bundle_id}</string>\n\
             <key>CFBundleInfoDictionaryVersion</key>\n\
             <string>6.0</string>\n\
             <key>CFBundleName</key>\n\
             <string>KeeStart{open_suffix}</string>\n\
             <key>CFBundlePackageType</key>\n\
             <string>APPL</string>\n\
             <key>CFBundleShortVersionString</key>\n\
             <string>0.1</string>\n\
             <key>CFBundleVersion</key>\n\
             <string>1</string>\n\
         </dict>\n\
         </plist>\n",
        open_suffix = if app_name == "keestart-open" {
            " Open"
        } else {
            ""
        },
    );
    let plist_path = app_dir.join("Contents/Info.plist");
    std::fs::write(&plist_path, plist.as_bytes())
        .map_err(|e| format!("could not write Info.plist: {e}"))?;

    // Copy the binary into MacOS/.  A symlink would prevent `codesign
    // --deep` from signing the binary itself, leaving it without the
    // embedded entitlements.
    let dest_exe = macos_dir.join(app_name);
    std::fs::copy(exe, &dest_exe).map_err(|e| format!("could not copy binary into bundle: {e}"))?;

    // Embed provisioning profile.
    let embed_path = app_dir.join("Contents/embedded.provisionprofile");
    std::fs::copy(profile_path, &embed_path)
        .map_err(|e| format!("could not embed provisioning profile: {e}"))?;

    // Entitlements plist (temporary file beside the bundle).
    // The macOS provisioning profile uses the key `com.apple.application-identifier`,
    // which differs from the iOS `application-identifier`.
    let entitlements_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
             <key>com.apple.application-identifier</key>\n\
             <string>{team_id}.{bundle_id}</string>\n\
             <key>keychain-access-groups</key>\n\
             <array>\n\
                 <string>{team_id}.{bundle_id}</string>\n\
             </array>\n\
         </dict>\n\
         </plist>\n"
    );
    let ent_path = exe_parent.join("keestart-entitlements.plist");
    let mut file = std::fs::File::create(&ent_path)
        .map_err(|e| format!("could not create entitlements file: {e}"))?;
    file.write_all(entitlements_xml.as_bytes())
        .map_err(|e| format!("could not write entitlements file: {e}"))?;
    drop(file);

    // Sign the bundle with --deep to pick up the MacOS/ binary.
    let status = Command::new("codesign")
        .args(["--force", "--deep", "--entitlements"])
        .arg(&ent_path)
        .args(["--identifier", bundle_id])
        .args(["--sign", identity])
        .arg(&app_dir)
        .status()
        .map_err(|e| format!("could not run codesign: {e}"))?;

    let _ = std::fs::remove_file(&ent_path);

    if !status.success() {
        return Err(format!("codesign exited with {status}"));
    }
    Ok(app_dir)
}

/// Return the absolute path to the KeeStart provisioning profile.
fn find_profile_path() -> Option<PathBuf> {
    use std::process::Command;

    let home_dir = std::env::var("HOME").unwrap_or_default();
    let home = std::path::Path::new(&home_dir);
    let dirs = [
        home.join("Library/MobileDevice/Provisioning Profiles"),
        home.join("Library/Developer/Xcode/UserData/Provisioning Profiles"),
    ];
    for dir in &dirs {
        if !dir.is_dir() {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if ext != "mobileprovision" && ext != "provisionprofile" {
                continue;
            }
            let Ok(output) = Command::new("security")
                .args(["cms", "-D", "-i"])
                .arg(&path)
                .output()
            else {
                continue;
            };
            let xml = String::from_utf8_lossy(&output.stdout);
            if xml.contains("org.keestart.keestart") {
                return Some(path);
            }
        }
    }
    None
}

fn sign_binaries(identity: &str, team_id: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let open_exe = keestart_open_exe_path().ok_or_else(|| "keestart-open not found".to_string())?;
    let profile_path =
        find_profile_path().ok_or_else(|| "no provisioning profile found".to_string())?;

    let keestart_app = wrap_and_sign_binary(&exe, "keestart", identity, team_id, &profile_path)?;
    let _open_app =
        wrap_and_sign_binary(&open_exe, "keestart-open", identity, team_id, &profile_path)?;

    eprintln!("Signed: {}", keestart_app.display());

    // Auto-reroute to the freshly-signed .app bundle.
    reroute_to_app(&keestart_app);
    Ok(())
}

fn remove_file_if_exists(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// Return the path to `keestart-open`, accounting for macOS `.app`
/// bundle nesting (`Contents/MacOS/` → walk up two levels to the build
/// output directory) and bare-binary layout.
fn keestart_open_exe_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let mut dir = exe.parent()?.to_path_buf();

    // If we're inside a .app bundle, walk up to the build output dir.
    #[cfg(target_os = "macos")]
    {
        if dir.file_name().is_some_and(|n| n == "MacOS") {
            if let Some(p) = dir
                .parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.parent())
            {
                dir = p.to_path_buf();
            }
        }
    }

    #[cfg(target_os = "windows")]
    let name = "keestart-open.exe";
    #[cfg(not(target_os = "windows"))]
    let name = "keestart-open";
    let candidate = dir.join(name);
    candidate.is_file().then_some(candidate)
}

/// Replace the current process with the binary inside `keestart.app`.
#[cfg(target_os = "macos")]
fn reroute_to_app(app_dir: &Path) {
    use std::os::unix::process::CommandExt;
    let app_binary = app_dir.join("Contents/MacOS/keestart");
    if app_binary.is_file() {
        let err = std::process::Command::new(&app_binary)
            .args(std::env::args().skip(1))
            .exec();
        eprintln!("keestart: could not exec keestart.app: {err}");
        // exec() only returns on error — fall through gracefully.
    }
}

#[cfg(not(target_os = "macos"))]
fn reroute_to_app(_app_dir: &Path) {}
