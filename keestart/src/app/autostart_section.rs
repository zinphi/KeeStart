//! Autostart checkbox: rendered inline on the KeePassXC row.

use eframe::egui;

use keestart_core::autostart;

use crate::app::common::*;
use crate::app::unlocked::MainScreen;

/// Render the autostart checkbox (inline, no wrapping row).
/// Rendered inside the KeePassXC row's `ui.horizontal`.
pub fn render_autostart_checkbox(ui: &mut egui::Ui, main: &mut MainScreen) {
    ui.label("Auto-open on login:");

    // We need the path to our own binary for autostart registration.
    // If we can't find it (unlikely), show an error label instead.
    match std::env::current_exe().ok() {
        Some(exe) => {
            // Read current autostart state LIVE from the OS — never cached.
            let mut registered = autostart::is_registered().unwrap_or(false);
            let previous = registered;

            // The checkbox toggles autostart. No text next to it — the label
            // "Auto-open on login:" already explains the purpose.
            ui.checkbox(&mut registered, "").on_hover_text(
                "When checked, keestart auto-opens the active KeePassXC database at login.",
            );

            // Only write to the OS autostart mechanism if the state actually changed.
            // This avoids unnecessary I/O on every frame.
            if registered != previous {
                let result = if registered {
                    autostart::register(&exe)
                } else {
                    autostart::deregister()
                };
                match result {
                    Ok(()) => {
                        // Build the appropriate success message.
                        let msg = if registered {
                            "Autostart enabled"
                        } else {
                            "Autostart disabled"
                        };
                        main.notifications.push(Notification {
                            kind: NotificationKind::Success(msg.to_string()),
                            created_at: std::time::Instant::now(),
                        });
                    }
                    Err(e) => {
                        // Surface registration failures as red notifications.
                        main.notifications.push(Notification {
                            kind: NotificationKind::Error(format!(
                                "could not update autostart: {e}"
                            )),
                            created_at: std::time::Instant::now(),
                        });
                    }
                }
            }
        }
        None => {
            // The binary path is unavailable — this is an unrecoverable state
            // for autostart management.
            ui.colored_label(
                COLOR_ERROR,
                "keestart binary not found \u{2014} cannot manage autostart",
            );
        }
    }
}
