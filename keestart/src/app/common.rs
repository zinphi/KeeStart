//! Shared constants and UI helpers used by all screens.
//!
//! Provides semantic color constants, display utilities, backend-specific
//! labels and tooltips, and shared UI elements (title bar, auth row,
//! notification bar).

use std::path::Path;

use eframe::egui;

use keestart_core::workdir::Workdir;

// ---------------------------------------------------------------------------
// Semantic color constants — used throughout the UI for consistency.
// ---------------------------------------------------------------------------
pub const COLOR_ERROR: egui::Color32 = egui::Color32::RED;
pub const COLOR_WARNING: egui::Color32 = egui::Color32::from_rgb(200, 130, 0);
pub const COLOR_SUCCESS: egui::Color32 = egui::Color32::from_rgb(0, 180, 0);
pub const COLOR_INFO: egui::Color32 = egui::Color32::from_rgb(30, 120, 220);
pub const COLOR_SUBTITLE: egui::Color32 = egui::Color32::from_gray(160);

// Auth row colors: red = uninitialized, orange = locked, green = unlocked.
pub const COLOR_AUTH_UNINIT: egui::Color32 = COLOR_ERROR;
pub const COLOR_AUTH_LOCKED: egui::Color32 = COLOR_WARNING;
pub const COLOR_AUTH_UNLOCKED: egui::Color32 = COLOR_SUCCESS;

/// How long (in seconds) before a notification auto-dismisses.
const NOTIFICATION_DISMISS_SECS: u64 = 30;

// ---------------------------------------------------------------------------
// Path display helpers
// ---------------------------------------------------------------------------

/// Strip the `\\?\` extended-length prefix from Windows paths for display.
pub fn display_path(path: &Path) -> String {
    let full = path.display().to_string();
    full.strip_prefix(r"\\?\")
        .map(str::to_string)
        .unwrap_or(full)
}

/// Return the path to our own executable for autostart registration.
///
/// This is the binary that will be launched by the OS at login (with `--open`).
pub fn keestart_open_exe_path() -> Option<std::path::PathBuf> {
    std::env::current_exe().ok()
}

/// Remove a file, treating "not found" as success (idempotent delete).
///
/// Used during "Reset all" to clean up store files without erroring if they
/// don't exist (e.g. the store was already deleted by a previous attempt).
pub fn remove_file_if_exists(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Per-backend display names and labels
// ---------------------------------------------------------------------------

/// Unicode lock symbol used as the protector icon.
const PROTECTOR_LABEL: &str = "\u{1F510}";

/// Return the human-readable name of the current platform's protector backend
/// (e.g. "Windows Hello", "Touch ID / Passcode", "TPM 2.0 + PIN").
pub fn protector_name() -> &'static str {
    use keestart_core::protector::Backend;
    match Backend::for_current_os() {
        Backend::WindowsHello => "Windows Hello",
        Backend::MacSecureEnclave => "Touch ID / Passcode",
        Backend::TpmPin => "TPM 2.0 + PIN",
    }
}

/// Full protector label with lock icon, e.g. "🔐 Windows Hello".
pub fn protector_full_label() -> String {
    format!("{PROTECTOR_LABEL} {}", protector_name())
}

/// Label for the first setup step: "Create a ... key for this device".
pub fn protector_step1_label() -> &'static str {
    use keestart_core::protector::Backend;
    match Backend::for_current_os() {
        Backend::WindowsHello => "Create a Windows Hello key for this device",
        Backend::MacSecureEnclave => "Create a Secure Enclave key for this device",
        Backend::TpmPin => "Create a TPM-backed key for this device",
    }
}

/// Tooltip explaining what the "Create key" button does on this platform.
pub fn protector_step1_tooltip() -> &'static str {
    use keestart_core::protector::Backend;
    match Backend::for_current_os() {
        Backend::WindowsHello => {
            "Prompts Windows Hello to create a hardware-backed key bound to this device."
        }
        Backend::MacSecureEnclave => {
            "Creates a Secure Enclave key on this device. No auth prompt — the key is created \
             silently and will trigger Touch ID / passcode only when it is used to decrypt."
        }
        Backend::TpmPin => {
            "Prompts for a TPM PIN to create a hardware-backed key bound to this device."
        }
    }
}

/// Tooltip explaining what the "Seal" button does on this platform.
pub fn protector_step2_tooltip() -> &'static str {
    use keestart_core::protector::Backend;
    match Backend::for_current_os() {
        Backend::WindowsHello => {
            "Prompts Windows Hello to unlock the key and seal the master secret."
        }
        Backend::MacSecureEnclave => {
            "Encrypts the master secret with the Secure Enclave public key. No auth prompt — \
             public-key encryption does not require authentication."
        }
        Backend::TpmPin => "Prompts for the TPM PIN to unlock the key and seal the master secret.",
    }
}

/// Detailed security explanation for the current platform's protector.
///
/// Describes the hardware binding, brute-force resistance, anti-hammering,
/// and the limitation (does not protect against same-user processes).
pub fn protector_threat_tooltip() -> &'static str {
    use keestart_core::protector::Backend;
    match Backend::for_current_os() {
        keestart_core::protector::Backend::WindowsHello => {
            "Hardware-backed authentication via Windows Hello (TPM-protected PIN/biometric).\n\
             The secret is bound to this device \u{2014} no offline brute force possible.\n\
             Anti-hammering: after repeated wrong attempts, the TPM locks out temporarily.\n\
             Does NOT protect against another process running as the same OS user."
        }
        keestart_core::protector::Backend::MacSecureEnclave => {
            "Hardware-backed authentication via macOS Touch ID or device passcode.\n\
             Backed by the Secure Enclave \u{2014} no offline brute force possible.\n\
             Anti-hammering: the Secure Enclave enforces escalating delays.\n\
             Does NOT protect against another process running as the same OS user."
        }
        keestart_core::protector::Backend::TpmPin => {
            "Hardware-backed authentication via TPM 2.0 with a user-chosen PIN.\n\
             The secret is sealed to this device \u{2014} no offline brute force possible.\n\
             Anti-hammering: after maxTries wrong attempts, the TPM locks out for recoveryTime.\n\
             Does NOT protect against another process running as the same OS user."
        }
    }
}

/// Tooltip shown when the store is unlocked: "Unlocked." + threat model.
pub fn protector_tooltip_unlocked() -> String {
    format!("Unlocked.\n{}", protector_threat_tooltip())
}

// ---------------------------------------------------------------------------
// Notifications
// ---------------------------------------------------------------------------

/// A single notification entry with its creation timestamp for auto-dismiss.
#[derive(Clone)]
pub struct Notification {
    pub kind: NotificationKind,
    pub created_at: std::time::Instant,
}

/// Status notification kind.
#[derive(Clone)]
pub enum NotificationKind {
    /// KeePassXC is being closed.
    Closing,
    /// A green status message.
    Success(String),
    /// A red error message.
    Error(String),
}

/// Create a notification with the current timestamp.
pub fn notify(kind: NotificationKind) -> Notification {
    Notification {
        kind,
        created_at: std::time::Instant::now(),
    }
}

/// Render the notification bar at the bottom of a screen.
///
/// Each notification is shown on its own line with a dismiss button (×).
/// Notifications older than `NOTIFICATION_DISMISS_SECS` are auto-dismissed.
/// The caller's `notifications` vec is pruned in place (expired entries removed;
/// dismissed entries removed on their dismiss button being clicked).
pub fn render_notifications(ui: &mut egui::Ui, notifications: &mut Vec<Notification>) {
    let now = std::time::Instant::now();

    // Remove expired notifications.
    notifications
        .retain(|n| now.duration_since(n.created_at).as_secs() < NOTIFICATION_DISMISS_SECS);

    // Render each notification with its own dismiss button.
    let mut remove_indices: Vec<usize> = Vec::new();
    for (i, n) in notifications.iter().enumerate() {
        ui.horizontal(|ui| {
            match &n.kind {
                NotificationKind::Closing => {
                    ui.colored_label(COLOR_WARNING, "Closing KeePassXC...");
                }
                NotificationKind::Success(msg) => {
                    ui.colored_label(COLOR_SUCCESS, msg);
                }
                NotificationKind::Error(msg) => {
                    ui.colored_label(COLOR_ERROR, msg);
                }
            }
            // Dismiss button (×) — records this index for removal.
            if ui.button("\u{2716}").on_hover_text("Dismiss").clicked() {
                remove_indices.push(i);
            }
        });
    }

    // Remove dismissed notifications (in reverse order to preserve indices).
    for i in remove_indices.into_iter().rev() {
        notifications.remove(i);
    }
}

// ---------------------------------------------------------------------------
// Shared UI renderers
// ---------------------------------------------------------------------------

/// Render the title bar: "KeeStart — Platform-secured KeePassXC startup manager".
pub fn render_title_bar(ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
        ui.heading("KeeStart");
        ui.label(
            egui::RichText::new(" \u{2014} Platform-secured KeePassXC startup manager")
                .color(COLOR_SUBTITLE),
        );
    });
}

/// Render the auth row showing the active backend with a color-coded indicator.
///
/// Color scheme:
/// - Red: uninitialized (no store yet)
/// - Orange: locked (store exists, needs unlock)
/// - Green: unlocked (store is open)
pub fn render_auth_row(ui: &mut egui::Ui, color: egui::Color32, tooltip: &str) {
    ui.horizontal(|ui| {
        ui.label("Auth:");
        let resp = ui.colored_label(color, protector_full_label());
        resp.on_hover_text(tooltip);
    });
}

/// Render the notification bar (empty=nothing) below the content area.
///
/// Call this at the very end of each screen's render function. Adds a
/// separator line before the notification bar if there are any active
/// notifications.
pub fn render_screen_notifications(ui: &mut egui::Ui, notifications: &mut Vec<Notification>) {
    if !notifications.is_empty() {
        ui.separator();
        render_notifications(ui, notifications);
    }
}

/// Perform a full reset: deregister autostart, delete protector key, and
/// remove all persisted files (store.kdbx and sealed blob).
///
/// User's KeePassXC `.kdbx` files on disk are NEVER touched — only KeeStart's
/// own local data is deleted. Autostart deregistration and protector key
/// deletion are best-effort (errors are silently ignored to maximize cleanup).
pub fn perform_reset_all(
    protector: &dyn keestart_core::protector::Protector,
    workdir: &Workdir,
) -> Result<(), String> {
    // Best-effort: deregister autostart and delete protector key.
    // We don't fail the reset if these steps fail — the files are the
    // critical part and we want to remove them regardless.
    let _ = keestart_core::autostart::deregister();
    let _ = protector.delete(keestart_core::protector::KEY_ID);

    // These MUST succeed for a clean reset. If either file can't be removed,
    // the old state would persist and potentially corrupt a new setup.
    remove_file_if_exists(&workdir.store_path())?;
    remove_file_if_exists(&workdir.sealed_blob_path())?;
    Ok(())
}
