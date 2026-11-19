//! Shared constants and UI helpers used by all screens.
//!
//! Provides semantic color constants, display utilities, backend-specific
//! labels and tooltips, and shared UI elements (title bar, auth row,
//! notification bar).

use std::path::Path;

use eframe::egui;

use keestart_core::protector::Protector;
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
// File-picker helpers
// ---------------------------------------------------------------------------

/// Set the file dialog's starting directory and optionally pre-select a file
/// based on a potentially-existing path.
///
/// If `path_str` is non-empty and its parent directory exists, the dialog
/// opens there with the filename pre-filled (for file-pickers). Otherwise,
/// the OS default (last used location) is used.
///
/// On Linux (portal/GTK backends), `set_directory()` alone may be ignored
/// in favor of a cached last-used folder — combining it with `set_file_name()`
/// reliably anchors the dialog at the intended file's directory.
pub fn set_dialog_directory(dialog: rfd::FileDialog, path_str: &str) -> rfd::FileDialog {
    if path_str.is_empty() {
        return dialog;
    }
    let path = std::path::Path::new(path_str);
    if path.is_dir() {
        dialog.set_directory(path)
    } else {
        let parent = path.parent();
        let name = path.file_name();
        let dialog = if let Some(parent) = parent.filter(|p| p.is_dir()) {
            dialog.set_directory(parent)
        } else {
            dialog
        };
        if let Some(name) = name {
            dialog.set_file_name(name.to_string_lossy().as_ref())
        } else {
            dialog
        }
    }
}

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
/// This is the binary that will be launched by the OS at login (with `--autostart`).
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

/// Full protector label with lock icon, e.g. "🔐 TPM 2.0 + PIN".
pub fn protector_full_label(protector: &dyn Protector) -> String {
    format!("{PROTECTOR_LABEL} {}", protector.display_name())
}

// ---------------------------------------------------------------------------
// Threat tooltip — takes a protector reference so it can call the trait method
// ---------------------------------------------------------------------------

/// Detailed security explanation for the protector, optionally extended with
/// DA lockout status.
pub fn protector_threat_tooltip(
    protector: &dyn Protector,
    lockout: Option<keestart_core::protector::LockoutStatus>,
) -> String {
    let base = protector.threat_description();
    if let Some(ls) = lockout {
        let attempts = format!(
            "\nRemaining attempts: {}/{}",
            ls.remaining_attempts, ls.max_attempts
        );
        let recovery = if let Some(secs) = ls.recovery_time_secs {
            format!("\nLockout recovery time: {}s", secs)
        } else {
            String::new()
        };
        format!("{}{}{}", base, attempts, recovery)
    } else {
        base.to_string()
    }
}

/// Tooltip shown when the store is unlocked: "Unlocked." + threat model.
pub fn protector_tooltip_unlocked(
    protector: &dyn Protector,
    lockout: Option<keestart_core::protector::LockoutStatus>,
) -> String {
    format!(
        "Unlocked.\n{}",
        protector_threat_tooltip(protector, lockout)
    )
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
    /// A blue informational message.
    Info(String),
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
                NotificationKind::Info(msg) => {
                    ui.colored_label(COLOR_INFO, msg);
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
pub fn render_auth_row(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    color: egui::Color32,
    tooltip: &str,
) {
    ui.horizontal(|ui| {
        ui.label("Auth:");
        let resp = ui.colored_label(color, protector_full_label(protector));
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

    // Pass the sealed blob to the protector so backends that need it
    // (e.g. Linux TPM reads the base handle from the blob payload) can
    // locate their key. Other backends ignore it and use key_id alone.
    let blob = workdir
        .read_sealed_blob()
        .ok()
        .and_then(|b| keestart_core::protector::SealedBlob::from_bytes(&b).ok());
    let _ = protector.delete(keestart_core::protector::KEY_ID, blob.as_ref());

    // These MUST succeed for a clean reset. If either file can't be removed,
    // the old state would persist and potentially corrupt a new setup.
    remove_file_if_exists(&workdir.store_path())?;
    remove_file_if_exists(&workdir.sealed_blob_path())?;
    Ok(())
}

/// Push a DA lockout warning notification when fewer than 3 attempts remain.
///
/// Takes the already-fetched lockout status (event-driven — the caller
/// refreshes it only when it can change, e.g. on Locked-screen entry or
/// after a failed auth attempt). The `warned` flag prevents duplicate
/// warnings within the same session.
pub fn maybe_warn_lockout(
    lockout: Option<&keestart_core::protector::LockoutStatus>,
    notifications: &mut Vec<Notification>,
    warned: &mut bool,
) {
    if *warned {
        return;
    }
    if let Some(ls) = lockout {
        if ls.remaining_attempts <= 3 && ls.remaining_attempts > 0 {
            *warned = true;
            let recovery = ls
                .recovery_time_secs
                .map_or("a period of time".to_string(), |s| format!("{s}s"));
            notifications.push(notify(NotificationKind::Error(format!(
                "Only {} attempt{} remain before DA lockout!\nYou will be locked out for {recovery}.\nDouble-check your PIN.",
                ls.remaining_attempts,
                if ls.remaining_attempts == 1 { "" } else { "s" },
            ))));
        }
    }
}
