//! The GUI's state machine and screens.
//!
//! Implements the egui/eframe application with five screens:
//! `Fatal`, `Refused`, `Locked`, `Initialize`, and `Main`.
//! The `Main` screen contains the management UI: entries list,
//! add/modify/remove forms, switch/close flow, inactivity timeout,
//! autostart toggle, KeePassXC path detection, and reset-all.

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

/// Strip the `\\?\` extended-length prefix from Windows paths for display.
///
/// On Windows, `Path::canonicalize` prepends `\\?\` to paths longer than
/// MAX_PATH, but this prefix is cosmetic and confusing to show in the GUI.
fn display_path(path: &Path) -> String {
    let full = path.display().to_string();
    full.strip_prefix(r"\\?\")
        .map(str::to_string)
        .unwrap_or(full)
}

// ---------------------------------------------------------------------------
// Per-backend display names (with emoji) for the Auth section.
// ---------------------------------------------------------------------------
const PROTECTOR_WINDOWS_HELLO: &str = "\u{1F510} Windows Hello";
const PROTECTOR_TOUCH_ID: &str = "\u{1F464} Touch ID / Passcode";
const PROTECTOR_TPM_PIN: &str = "\u{1F511} TPM 2.0 + PIN";

/// Step 1 label for the Initialize screen: "Create a ... key for this device".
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

/// Tooltip for step 1's "Create key" button, explaining what happens.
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

/// Tooltip for step 2's "Seal" button, explaining what happens.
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

/// Error message when provisioning the Protector key fails, per backend.
fn protector_provision_error() -> &'static str {
    match keestart_core::protector::Backend::for_current_os() {
        keestart_core::protector::Backend::WindowsHello => "Windows Hello key creation failed",
        keestart_core::protector::Backend::MacSecureEnclave => "Secure Enclave key creation failed",
        keestart_core::protector::Backend::TpmPin => "TPM key creation failed",
    }
}

/// Error message when sealing (wrapping) the master secret fails, per backend.
fn protector_sealing_error() -> &'static str {
    match keestart_core::protector::Backend::for_current_os() {
        keestart_core::protector::Backend::WindowsHello => "Windows Hello sealing failed",
        keestart_core::protector::Backend::MacSecureEnclave => "Secure Enclave sealing failed",
        keestart_core::protector::Backend::TpmPin => "TPM sealing failed",
    }
}

// ---------------------------------------------------------------------------
// Threat-model tooltips shown in the Auth section (hover over backend name).
// Each explains the hardware-backed auth mechanism and the residual risk.
// ---------------------------------------------------------------------------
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

/// Tooltip shown when the auth status is "not yet initialized".
const TOOLTIP_UNINITIALIZED: &str =
    "Not yet initialized. Click \u{201C}Initialize store\u{201D} below to set it up.";

/// Tooltip shown when the store is locked (needs unlock).
const TOOLTIP_LOCKED: &str = "Locked. Authenticate to unlock the private store.";

/// Prefix for the tooltip when the store is unlocked (backend-specific details follow).
const TOOLTIP_UNLOCKED_PREFIX: &str = "Unlocked.\n";

// ---------------------------------------------------------------------------
// Application state machine
// ---------------------------------------------------------------------------

/// Top-level application state, holding the workdir, protector, and current screen.
pub struct App {
    /// Tool-owned working directory; None only in the `Fatal` screen when
    /// the directory could not be resolved.
    workdir: Option<Workdir>,
    /// The hardware-backed Protector backend (Windows Hello / SEP / TPM).
    protector: Box<dyn Protector>,
    /// Current screen the GUI is showing.
    screen: Screen,
}

/// The five possible screens in the GUI state machine.
enum Screen {
    /// Unrecoverable error (workdir resolution failure, etc.). Shows a red error message.
    Fatal(String),
    /// No hardware-backed auth available (TPM/SEP absent). Shows instructions.
    Refused(String),
    /// Store exists but is locked — needs Protector.unwrap() to proceed.
    Locked { error: Option<String> },
    /// Guided first-run setup (two-step init: provision key, seal secret).
    Initialize,
    /// The full management screen (entries, autostart, settings).
    Main(Box<MainScreen>),
}

impl App {
    /// Create a new application instance.
    ///
    /// Resolves the working directory, probes Protector capability, and
    /// transitions to the appropriate initial screen:
    /// - `Fatal` if the working directory cannot be resolved.
    /// - `Refused` if no hardware-backed auth is available.
    /// - `Locked` if an existing store was found.
    /// - `Initialize` if no store exists yet.
    #[must_use]
    pub fn new() -> Self {
        // Construct the per-OS Protector backend first (no side effects).
        let protector = make_protector();
        // Resolve the working directory; fail early if unresolvable.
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
        // Probe early to determine if the key is persistent (e.g. macOS SEP
        // without codesigning entitlements is session-only).
        protector.ensure_persistence_known();

        // Determine initial screen based on capability and store existence.
        let screen = match protector.capability() {
            // No TPM/SEP available → refuse with instructions.
            Err(e) => Screen::Refused(format!(
                "{e}. KeeStart requires Windows Hello (TPM-backed), macOS Touch ID/Secure \
                 Enclave, or a Linux TPM2 with a PIN. Please enroll one of these and restart \
                 KeeStart."
            )),
            Ok(()) => {
                if workdir.store_path().is_file() {
                    // Existing store → locked, needs unlock.
                    Screen::Locked { error: None }
                } else {
                    // No store yet → first-run initialization.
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

/// eframe trait implementation: renders the GUI each frame.
///
/// Delegates to the appropriate render_* function based on current screen.
/// Returns a transition Option: if Some, the screen is changed for the next frame.
impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // Central panel with vertical scrolling for all screens.
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                // Destructure self to borrow fields individually.
                let App {
                    workdir,
                    protector,
                    screen,
                } = self;
                // Each render_* function returns a transition Option.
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
                            // Lock was requested (inactivity timeout or manual lock).
                            Some(Screen::Locked { error: None })
                        } else if !workdir.store_path().is_file() {
                            // Store was deleted (e.g. by external action) → back to init.
                            Some(Screen::Initialize)
                        } else {
                            None
                        }
                    }
                };
                // Apply transition if one was requested.
                if let Some(next) = transition {
                    *screen = next;
                }
            });
        });
    }
}

// ---------------------------------------------------------------------------
// Screen renderers
// ---------------------------------------------------------------------------

/// Render the Fatal screen: plain red error message, no interactivity.
fn render_fatal(ui: &mut egui::Ui, message: &str) {
    ui.heading("KeeStart");
    ui.colored_label(egui::Color32::RED, format!("Fatal error: {message}"));
}

/// Render the Refused screen: explains that no hardware-backed auth is available.
fn render_refused(ui: &mut egui::Ui, message: &str) {
    ui.heading("KeeStart");
    ui.colored_label(
        egui::Color32::RED,
        "No usable hardware-backed authentication was found.",
    );
    ui.label(message);
}

/// Render the Initialize screen: guided two-step first-run setup.
///
/// Step ①: "Create a ... key for this device" → calls `protector.provision()`.
/// Step ②: "Seal the master secret with that key" → calls `pwgen` + `protector.wrap()`.
///
/// Each step has its own "Authenticate" button. After step ① a green checkmark
/// appears and step ② becomes clickable. After step ② completes, transitions
/// to `Screen::Main`.
fn render_initialize(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
) -> Option<Screen> {
    use keestart_core::protector::Backend;

    // Atomic phase counter shared across frames: 0 = not started, 1 = key created, 2 = sealed.
    static PHASE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

    ui.heading("KeeStart");
    ui.label(
        egui::RichText::new(" \u{2014} Platform-secured KeePassXC startup manager")
            .color(egui::Color32::from_gray(160)),
    );

    ui.separator();

    // Auth section: show the active backend name in red (uninitialized).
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

    // Read current phase from atomic (shared between frames).
    let phase = PHASE.load(std::sync::atomic::Ordering::Relaxed);
    let mut transition: Option<Screen> = None;

    // Step ①: Create key.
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
    // Short-circuit on fatal error from step ①.
    if transition.is_some() {
        return transition;
    }

    // Step ②: Seal master secret.
    let step2_done = phase >= 2;
    ui.horizontal(|ui| {
        if step2_done {
            ui.colored_label(egui::Color32::from_rgb(0, 180, 0), "\u{2713}");
        } else {
            ui.label("\u{2461}");
        }
        ui.label("Seal the master secret with that key");
        // Only show the "Seal" button if step ① is done but step ② isn't.
        if phase == 1 && !step2_done {
            let btn = ui.button("Seal").on_hover_text(protector_step2_tooltip());
            if btn.clicked() {
                match pwgen::generate_master_secret() {
                    Ok(master_secret) => match protector.wrap(KEY_ID, &master_secret) {
                        Ok(sealed) => {
                            let password = master_secret_to_password(&master_secret);
                            // Create working directory, write sealed blob, write empty store.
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
                                // Transition to Main screen with an empty unlocked store.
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

/// Render the Locked screen: existing store needs unlock.
///
/// Shows the Auth section in orange (locked), an "Authenticate" button,
/// and handles unlock errors (including SEP key mismatch detection with
/// a "Reset" option).
fn render_locked(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    error: &mut Option<String>,
) -> Option<Screen> {
    use keestart_core::protector::Backend;

    // Track outcomes that require a screen transition.
    let mut unlocked_main: Option<Box<MainScreen>> = None;
    let mut reset_to_initialize = false;

    ui.heading("KeeStart");
    ui.label(
        egui::RichText::new(" \u{2014} Platform-secured KeePassXC startup manager")
            .color(egui::Color32::from_gray(160)),
    );

    ui.separator();

    // Auth section: show the active backend in orange (locked).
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

    // Authenticate button: prompts Windows Hello / Touch ID / TPM PIN.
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

    // Display any error from a previous unlock attempt.
    if let Some(err) = error {
        // Heuristic: detect if the error indicates a key mismatch (SEP key
        // changed between creation and unlock — the old sealed blob can't
        // be decrypted). This can happen after a Secure Enclave reset.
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
            // Offer a "Reset" button to clear the old store and key.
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

    // Apply transitions.
    if reset_to_initialize {
        return Some(Screen::Initialize);
    }
    if let Some(main) = unlocked_main {
        return Some(Screen::Main(main));
    }
    None
}

/// Unlock the store by unwrapping the sealed secret and opening `store.kdbx`.
///
/// Flow: read sealed blob → parse → Protector.unwrap() (auth prompt) →
/// convert master secret to KDBX password → open store → return MainScreen.
fn unlock(protector: &dyn Protector, workdir: &Workdir) -> Result<Box<MainScreen>, String> {
    let bytes = workdir.read_sealed_blob().map_err(|e| e.to_string())?;
    let sealed = SealedBlob::from_bytes(&bytes).map_err(|e| e.to_string())?;
    // This triggers the hardware auth prompt (Windows Hello / Touch ID / TPM PIN).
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

// ---------------------------------------------------------------------------
// Internal state structures
// ---------------------------------------------------------------------------

/// The unlocked store state: the in-memory Store and its master secret.
struct UnlockedState {
    store: Store,
    master_secret: MasterSecret,
}

/// Form state for adding a new main-DB entry.
///
/// Fields are separate strings (not SecretString) because they hold
/// temporary, user-typed values that are validated before submission.
struct AddForm {
    title: String,
    main_db_path: String,
    keyfile_path: String,
    password: String,
    /// When true, the password is shown in plain text (hold-to-reveal).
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

/// Zeroize the password field when the AddForm is dropped (not strictly
/// necessary for a plain `String`, but follows the principle of zeroizing
/// anything that ever held a secret).
impl Drop for AddForm {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

/// Form state for modifying an existing entry.
struct ModifyForm {
    id: Uuid,
    title: String,
    main_db_path: String,
    keyfile_path: String,
    /// New password; empty means "keep the existing one".
    password: String,
    /// When true, the password is shown in plain text (hold-to-reveal).
    show_password: bool,
    error: Option<String>,
}

impl ModifyForm {
    /// Pre-fill the form from an existing entry (password field starts empty).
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

/// Zeroize the password field when the ModifyForm is dropped.
impl Drop for ModifyForm {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

/// The state machine for the Switch/Close flow.
///
/// - `Idle`: no switch in progress.
/// - `Closing`: KeePassXC is being closed (--lock sent + WM_CLOSE/SIGTERM posted),
///   polling via the frameloop until the process exits or a deadline expires.
enum SwitchPhase {
    Idle,
    Closing {
        /// Child process handle for the `--lock` invocation, if it was spawned.
        lock_child: Option<std::process::Child>,
        /// PID of the running KeePassXC instance to wait for.
        pid: keepassxc::Pid,
        /// Deadline after which we give up and show an error.
        deadline: std::time::Instant,
    },
}

/// The target entry for a pending switch (what to spawn after closing).
struct SwitchTarget {
    title: String,
    main_db_path: PathBuf,
    keyfile_path: Option<PathBuf>,
    password: SecretString,
}

/// The main management screen's state.
struct MainScreen {
    /// Unlocked store state; None when locked or not yet initialized.
    unlocked: Option<UnlockedState>,
    /// The validated absolute path to KeePassXC, if resolved.
    keepassxc_path: Option<PathBuf>,
    /// Active "Add entry" form, if shown.
    add_form: Option<AddForm>,
    /// Active "Modify entry" form, if shown.
    modify_form: Option<ModifyForm>,
    /// Green status message to display.
    status: Option<String>,
    /// Red error message to display.
    error: Option<String>,
    /// Currently selected entry id in the list.
    selected: Option<Uuid>,
    /// Pending remove confirmation target (orange warning shown until confirmed).
    confirm_remove_target: Option<Uuid>,
    /// Pending "Reset all" confirmation (orange warning shown until confirmed).
    confirm_reset: bool,
    /// When true, lock the store on the next frame.
    lock_requested: bool,
    /// Pending switch confirmation (orange warning shown until user confirms).
    pending_switch: Option<Uuid>,
    /// Current phase of the switch/close state machine.
    switch_phase: SwitchPhase,
    /// Target for the pending switch (populated when switch begins).
    switch_target: Option<SwitchTarget>,
    /// Timestamp of the last user interaction (for inactivity timeout).
    last_activity: std::time::Instant,
    /// Inactivity timeout in seconds (configurable 10–300).
    timeout_secs: u64,
}

impl MainScreen {
    /// Create a MainScreen for the "first run" state (no store loaded yet).
    /// The Add form is shown immediately so the user can add their first entry.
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

    /// Create a MainScreen from an unlocked store state.
    fn unlocked(unlocked: UnlockedState) -> Self {
        // Prefer the persisted KeePassXC path from the store; fall back to
        // auto-detection if none stored yet.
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

    /// Reset the inactivity timer on user interaction.
    fn reset_idle(&mut self) {
        self.last_activity = std::time::Instant::now();
    }
}

/// Tooltip for the main screen title, explaining what KeeStart does.
const TITLE_TOOLTIP: &str = "KeeStart manages credentials for your KeePassXC databases.\n\
     It stores them in a hardware-protected private store and can\n\
     automatically open the active database at login via keestart --open.\n\n\
     \u{2022} Add, modify, or remove main database entries\n\
     \u{2022} Set which entry opens automatically at login\n\
     \u{2022} Switch between entries without re-entering passwords\n\
     \u{2022} Reset all locally stored secrets (your .kdbx files stay intact)";

// ---------------------------------------------------------------------------
// Main screen renderer
// ---------------------------------------------------------------------------

/// Render the main management screen.
///
/// Sections (separated by horizontal rules):
/// 1. Auth section (backend name, lock button, inactivity timeout slider)
/// 2. KeePassXC path row (display, Re-detect, Browse)
/// 3. Autostart row (checkbox, live-queried)
/// 4. Status/error messages
/// 5. Entry list with Add/Modify/Remove/Close/Reload buttons
/// 6. Add/Modify forms (inline, toggled by buttons)
/// 7. Confirmation dialogs (remove, switch, reset)
///
/// Returns `true` if the store was locked (transition to `Screen::Locked`).
fn render_main(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    main: &mut MainScreen,
) -> bool {
    // Handle inactivity timeout: reset on any pointer or keyboard event.
    if main.unlocked.is_some() {
        if ui.input(|i| {
            i.pointer.any_pressed()
                || i.events
                    .iter()
                    .any(|e| matches!(e, egui::Event::Key { .. }))
        }) {
            main.reset_idle();
        }
        // Check if timeout has elapsed.
        if main.last_activity.elapsed() >= Duration::from_secs(main.timeout_secs) {
            main.lock_requested = true;
        }
    }

    // Request repaint every second while unlocked (for the countdown display).
    if main.unlocked.is_some() {
        ui.ctx().request_repaint_after(Duration::from_secs(1));
    }

    // Run one iteration of the switch/close polling state machine.
    tick_switch(workdir, main);

    // Title row.
    ui.horizontal(|ui| {
        ui.heading("KeeStart").on_hover_text(TITLE_TOOLTIP);
        ui.label(
            egui::RichText::new(" \u{2014} Platform-secured KeePassXC startup manager")
                .color(egui::Color32::from_gray(160)),
        );
    });

    ui.separator();

    // Section 1: Auth (backend name, lock button, timeout).
    render_protector_row(ui, protector, main);

    ui.separator();

    // Section 2: KeePassXC path.
    render_keepassxc_row(ui, workdir, main);

    ui.separator();

    // Section 3: Autostart.
    render_autostart_row(ui, main);

    ui.separator();

    // Show "Closing KeePassXC..." indicator during switch/close.
    if matches!(main.switch_phase, SwitchPhase::Closing { .. }) {
        ui.colored_label(egui::Color32::from_rgb(200, 130, 0), "Closing KeePassXC...");
    }

    // Status and error messages.
    if let Some(msg) = main.status.clone() {
        ui.colored_label(egui::Color32::from_rgb(0, 128, 0), msg);
    }
    if let Some(msg) = main.error.clone() {
        ui.colored_label(egui::Color32::RED, msg);
    }

    ui.separator();

    // Section 5: Entry list with action buttons.
    render_entries(ui, workdir, main);

    // Section 6: Inline Add form (toggled by Add/Cancel button).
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
    // Section 6: Inline Modify form (toggled by Modify/Cancel button).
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

    // Section 7: Inline confirmation dialogs.
    render_confirm_remove(ui, workdir, main);
    render_confirm_switch(ui, workdir, main);
    render_confirm_reset(ui, protector, workdir, main);

    // Handle lock request (from timeout or manual Lock button).
    if main.lock_requested {
        main.lock_requested = false;
        // Zeroize the master secret in memory.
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

// ---------------------------------------------------------------------------
// Sub-screen renderers
// ---------------------------------------------------------------------------

/// Render the Auth section row: backend name (colored), Lock button, countdown.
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

    // Green if unlocked and persistent; yellow if unlocked but session-only.
    let auth_color = if is_unlocked && !persistent {
        egui::Color32::from_rgb(200, 180, 0)
    } else {
        egui::Color32::from_rgb(0, 180, 0)
    };

    // Build tooltip: if unlocked, add the threat-model notice.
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

        // Lock button and inactivity timeout slider (only when unlocked).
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
                // Slider: 10–300 seconds, step size 1.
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

/// Poll the KeePassXC close state machine each frame.
///
/// Checks if the `--lock` child has exited, whether the target process is
/// still running, and whether the deadline has expired. Transitions back
/// to `Idle` on success or timeout (fails closed — no forceful kill).
fn tick_switch(workdir: &Workdir, main: &mut MainScreen) {
    // Only runs if we're in the Closing phase.
    let SwitchPhase::Closing {
        lock_child,
        pid,
        deadline,
    } = &mut main.switch_phase
    else {
        return;
    };

    // Check if the `--lock` subprocess has exited (best-effort).
    if let Some(child) = lock_child {
        match child.try_wait() {
            Ok(Some(_)) => *lock_child = None,
            Ok(None) => {}                // Still running.
            Err(_) => *lock_child = None, // Error waiting — ignore.
        }
    }

    // Check if the target KeePassXC process has exited.
    if !keepassxc::is_running_by_pid(*pid) {
        // Process exited: spawn the target entry if one was queued.
        let target = main.switch_target.take();
        main.switch_phase = SwitchPhase::Idle;
        if let Some(target) = target {
            spawn_target(workdir, main, &target);
        }
        return;
    }

    // Deadline expired: fail closed (no forceful kill).
    if std::time::Instant::now() >= *deadline {
        main.switch_phase = SwitchPhase::Idle;
        main.switch_target = None;
        main.error =
            Some("KeePassXC did not close in time — close it manually and retry".to_string());
        main.status = None;
    }
}

/// Spawn the target KeePassXC process for a switch/activate action.
fn spawn_target(_workdir: &Workdir, main: &mut MainScreen, target: &SwitchTarget) {
    let Some(kx_path) = &main.keepassxc_path else {
        main.error = Some("keepassxc path not detected yet".to_string());
        main.status = None;
        return;
    };
    // Spawn keepassxc with --pw-stdin and optional --keyfile.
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

/// Close KeePassXC without reopening anything (used by the Close button).
fn close_keepassxc(_workdir: &Workdir, main: &mut MainScreen) {
    let Some(kx_path) = &main.keepassxc_path else {
        return;
    };
    // Only act if KeePassXC is currently running.
    if let Some(pid) = keepassxc::is_running(kx_path) {
        // Fire --lock as best-effort (harmless no-op if nothing is running).
        let lock_child = std::process::Command::new(kx_path)
            .arg("--lock")
            .stdin(std::process::Stdio::null())
            .spawn()
            .ok();
        // Request graceful close (WM_CLOSE on Windows, SIGTERM on Unix).
        keepassxc::request_close(pid);
        // Enter the Closing state machine (polled each frame).
        main.switch_phase = SwitchPhase::Closing {
            lock_child,
            pid,
            deadline: std::time::Instant::now() + Duration::from_secs(8),
        };
    }
    // If not running, nothing to close.
}

/// Render the KeePassXC path row: display path, Re-detect, Browse buttons.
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
        // Re-detect: search PATH and known install locations.
        let detect = ui
            .button("Re-detect")
            .on_hover_text("Search for KeePassXC on PATH and known install locations.");
        if detect.clicked() {
            main.keepassxc_path = keepassxc::resolve_path(None).ok();
            persist_keepassxc_path(workdir, main);
        }
        // Browse: let the user pick the executable manually.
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

/// Persist the resolved KeePassXC path into the store's settings record.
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

/// Render the autostart row: checkbox (live-queried from the OS).
fn render_autostart_row(ui: &mut egui::Ui, main: &mut MainScreen) {
    ui.horizontal(|ui| {
        ui.label("Autostart:");
        match std::env::current_exe().ok() {
            Some(exe) => {
                // Query live from the OS (never cached).
                let mut registered = autostart::is_registered().unwrap_or(false);
                let previous = registered;
                let _cb = ui
                    .checkbox(&mut registered, "Launch KeeStart at login")
                    .on_hover_text(
                        "Register keestart to run automatically at login (--open flag).",
                    );
                // Only update if the checkbox changed.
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
                    "keestart binary not found \u{2014} cannot manage autostart",
                );
            }
        }
    });
}

/// Render the entry list with action buttons (Add, Modify, Remove, Close, Set active).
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

    // If the selected entry was removed, reset selection.
    if !entries.iter().any(|e| main.selected == Some(e.id)) {
        main.selected = active_id.or_else(|| entries.first().map(|e| e.id));
    }

    // Render the entry list in a group frame.
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_min_width(400.0);
        if entries.is_empty() {
            ui.label("No main databases yet \u{2014} add one with the button below.");
        }
        for entry in &entries {
            let is_active = Some(entry.id) == active_id;
            let mut title = entry.title.clone();
            // Tag the active entry and show "currently open" if applicable.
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

    // Action buttons row.
    ui.horizontal(|ui| {
        let adding = main.add_form.is_some();
        let modifying = main.modify_form.is_some();
        let selected_entry = main
            .selected
            .and_then(|id| entries.iter().find(|e| e.id == id));
        let has_selection = selected_entry.is_some();

        // Add / Cancel add button.
        let add_btn = ui
            .button(if adding { "Cancel add" } else { "Add..." })
            .on_hover_text("Register a new main database entry.");
        if add_btn.clicked() {
            main.add_form = if adding { None } else { Some(AddForm::new()) };
            if main.add_form.is_some() {
                main.modify_form = None;
            }
        }

        // Modify / Cancel modify button (disabled if no selection).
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

        // Remove button (disabled if no selection).
        let rem_btn = ui
            .add_enabled(has_selection, egui::Button::new("Remove"))
            .on_hover_text("Remove the selected entry from the store.");
        if rem_btn.clicked() {
            main.reset_idle();
            if let Some(id) = main.selected {
                main.confirm_remove_target = Some(id);
            }
        }

        // Close button (only visible when KeePassXC is running).
        if currently_open {
            let close_btn = ui
                .button("Close")
                .on_hover_text("Closes the running KeePassXC instance without reopening anything.");
            if close_btn.clicked() {
                close_keepassxc(workdir, main);
            }
        }

        // Set active / Open / Reload button (label depends on state).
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

/// Initiate the switch flow for a target entry.
///
/// If KeePassXC is running, shows a confirmation warning first (inline orange).
/// If not running, goes directly to `begin_switch`.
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
    // If KeePassXC is running, show a confirmation warning first.
    if keepassxc::is_running(kx_path).is_some() {
        main.pending_switch = Some(target);
        return;
    }
    // Otherwise, go straight to the switch.
    begin_switch(workdir, main, target);
}

/// Execute the switch: update the active entry in the store, close KeePassXC
/// if running, then spawn the new entry.
fn begin_switch(workdir: &Workdir, main: &mut MainScreen, target: Uuid) {
    let Some(state) = &mut main.unlocked else {
        main.error = Some("no store loaded".to_string());
        main.status = None;
        return;
    };

    // Resolve the target entry.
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

    // Update the active_entry pointer if it changed.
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

    // If KeePassXC is running, close it first, then spawn the target.
    if let Some(pid) = keepassxc::is_running(&kx_path) {
        // Fire --lock as best-effort.
        let lock_child = std::process::Command::new(&kx_path)
            .arg("--lock")
            .stdin(std::process::Stdio::null())
            .spawn()
            .ok();
        // Request graceful close (WM_CLOSE on Windows, SIGTERM on Unix).
        keepassxc::request_close(pid);

        // Store the target for after the close completes.
        main.switch_target = Some(SwitchTarget {
            title: entry.title.clone(),
            main_db_path: entry.main_db_path.clone(),
            keyfile_path: entry.keyfile_path.clone(),
            password,
        });
        // Enter the Closing state machine (polled each frame).
        main.switch_phase = SwitchPhase::Closing {
            lock_child,
            pid,
            deadline: std::time::Instant::now() + Duration::from_secs(8),
        };
    } else {
        // Not running — spawn directly.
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

// ---------------------------------------------------------------------------
// Add form renderer and submit handler
// ---------------------------------------------------------------------------

/// Render the inline "Add a main database" form.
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
        // Title field.
        ui.horizontal(|ui| {
            ui.label("Title:");
            let _tb = ui
                .text_edit_singleline(&mut form.title)
                .on_hover_text("A friendly name for this database entry.");
        });
        // Main database path field with browse button.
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
        // Keyfile path field with browse button.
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
        // Password field with hold-to-reveal.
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
        // Display form-level error if any.
        if let Some(err) = &form.error {
            ui.colored_label(egui::Color32::RED, err.as_str());
        }
        // Submit / Cancel buttons.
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

/// Validate and submit the Add form.
///
/// Flow: validate fields → verify credentials open the main DB →
/// if first entry ever, create the store → add entry → write store →
/// register autostart. Returns the new entry's UUID on success.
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

    // Verify the provided credentials actually open the main DB (fail fast).
    kdbx::verify_main_db_credentials(&main_db_path, keyfile_path.as_deref(), &password)
        .map_err(|e| format!("could not open the main database with these credentials: {e}"))?;

    // If this is the first entry ever, create the store first.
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
    // Ensure autostart is registered after adding the first entry.
    if let Some(exe) = keestart_open_exe_path() {
        let _ = autostart::register(&exe);
    }
    Ok(new_id)
}

// ---------------------------------------------------------------------------
// Modify form renderer and submit handler
// ---------------------------------------------------------------------------

/// Render the inline "Modify entry" form.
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
        // Title field (pre-filled).
        ui.horizontal(|ui| {
            ui.label("Title:");
            ui.text_edit_singleline(&mut form.title);
        });
        // Main database path field (pre-filled) with browse.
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
        // Keyfile path field (pre-filled) with browse.
        ui.horizontal(|ui| {
            ui.label("Keyfile (optional):");
            ui.text_edit_singleline(&mut form.keyfile_path);
            if ui.button("Browse...").clicked() {
                if let Some(picked) = rfd::FileDialog::new().pick_file() {
                    form.keyfile_path = picked.display().to_string();
                }
            }
        });
        // New password field (starts empty — "leave empty to keep current").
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

/// Validate and submit the Modify form.
///
/// If the password field is empty, the existing stored password is kept.
/// Credentials are verified before saving. Returns the entry title on success.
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
    // If password field is empty, keep the existing stored password.
    let password = if form.password.is_empty() {
        state
            .store
            .entry_password(form.id)
            .map_err(|e| e.to_string())?
    } else {
        SecretString::from(form.password.clone())
    };

    // Verify the credentials actually open the main DB (fail fast).
    kdbx::verify_main_db_credentials(&main_db_path, keyfile_path.as_deref(), &password)
        .map_err(|e| format!("could not open the main database with these credentials: {e}"))?;

    // Update the entry in the store.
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
    // Persist to disk.
    workdir
        .write_store(
            &state.store,
            &master_secret_to_password(&state.master_secret),
        )
        .map_err(|e| e.to_string())?;
    Ok(title.to_string())
}

// ---------------------------------------------------------------------------
// Confirmation dialogs
// ---------------------------------------------------------------------------

/// Render the inline "Confirm remove" warning (orange).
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

/// Render the inline "Confirm switch" warning (orange).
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

/// Render the "Reset all" section and confirmation dialog.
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

    // Orange warning with details of what will be deleted.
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
                    // Reset back to the "first run" state.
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

/// Execute the "Reset all" action: deregister autostart, delete Protector key,
/// remove store.kdbx and the sealed blob. Logs errors but continues best-effort.
fn perform_reset_all(protector: &dyn Protector, workdir: &Workdir) -> Result<(), String> {
    let _ = autostart::deregister();
    let _ = protector.delete(KEY_ID);
    remove_file_if_exists(&workdir.store_path())?;
    remove_file_if_exists(&workdir.sealed_blob_path())?;
    Ok(())
}

/// Check whether the resolved KeePassXC process is currently running.
fn keepassxc_running(main: &MainScreen) -> bool {
    main.keepassxc_path
        .as_deref()
        .and_then(keepassxc::is_running)
        .is_some()
}

/// Remove a file, treating "not found" as success (idempotent delete).
fn remove_file_if_exists(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// Return the path to the `keestart` binary for autostart registration,
/// accounting for macOS `.app` bundle nesting.
fn keestart_open_exe_path() -> Option<PathBuf> {
    std::env::current_exe().ok()
}
