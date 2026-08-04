//! Autostart checkbox: rendered inline on the KeePassXC row.

use eframe::egui;

use keestart_core::autostart;

use crate::app::common::*;
use crate::app::unlocked::MainScreen;

/// Render the autostart checkbox (inline, no wrapping row).
/// Rendered inside the KeePassXC row's `ui.horizontal`.
pub fn render_autostart_checkbox(ui: &mut egui::Ui, main: &mut MainScreen) {
    ui.label("Auto-open on login:");

    // Determine whether an active entry is configured. Autostart is
    // meaningless (and will fail silently at login) without one.
    let has_active = main
        .unlocked
        .as_ref()
        .and_then(|s| s.store.active_entry())
        .is_some();

    // We need the path to our own binary for autostart registration.
    match std::env::current_exe().ok() {
        Some(exe) => {
            // Autostart state is cached on MainScreen and updated only on
            // app-initiated register/deregister — never polled per frame
            // (the OS state can only change through this app's own actions;
            // reset-all is performed via a fresh MainScreen construction).
            let mut registered = main.cached_autostart;

            // Build the checkbox (disabled when no active entry exists).
            let checkbox = ui
                .add_enabled(has_active, egui::Checkbox::new(&mut registered, ""))
                .on_hover_text(
                    if has_active {
                        "When checked, keestart auto-opens the active KeePassXC database at login."
                    } else {
                        "No active database set \u{2014} use \"Set active\" in the databases section first."
                    },
                );

            // Only act if the checkbox was actually clicked (value changed).
            if checkbox.clicked() {
                let result = if registered {
                    autostart::register(&exe)
                } else {
                    autostart::deregister()
                };
                match result {
                    Ok(()) => {
                        // Keep the cache in sync with the actual OS state.
                        main.cached_autostart = registered;
                        let msg = if registered {
                            "Autostart enabled"
                        } else {
                            "Autostart disabled"
                        };
                        main.notifications.push(Notification {
                            kind: NotificationKind::Success(msg.to_string()),
                            created_at: std::time::Instant::now(),
                        });
                        // If autostart was just enabled, advise the user to disable
                        // KeePassXC's own autostart so the two don't collide at login
                        // (both would try to open the same database).
                        if registered {
                            main.notifications.push(Notification {
                                kind: NotificationKind::Info(
                                    "Tip: disable KeePassXC's own 'Start KeePassXC at login'\n\
                                     to avoid a collision with KeeStart's auto-open"
                                        .to_string(),
                                ),
                                created_at: std::time::Instant::now(),
                            });
                        }
                    }
                    Err(e) => {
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
            ui.colored_label(
                COLOR_ERROR,
                "keestart binary not found \u{2014} cannot manage autostart",
            );
        }
    }
}
