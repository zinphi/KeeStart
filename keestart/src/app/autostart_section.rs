//! Autostart row: checkbox (live-queried from the OS).

use eframe::egui;

use keestart_core::autostart;

use crate::app::common::*;
use crate::app::unlocked::MainScreen;

/// Render the autostart row: checkbox (live-queried from the OS).
pub fn render_autostart_row(ui: &mut egui::Ui, main: &mut MainScreen) {
    ui.horizontal(|ui| {
        ui.label("Autostart:");
        match std::env::current_exe().ok() {
            Some(exe) => {
                let mut registered = autostart::is_registered().unwrap_or(false);
                let previous = registered;
                let _cb = ui
                    .checkbox(&mut registered, "Launch KeeStart at login")
                    .on_hover_text(
                        "Register keestart to run automatically at login (--open flag).",
                    );
                if registered != previous {
                    let result = if registered {
                        autostart::register(&exe)
                    } else {
                        autostart::deregister()
                    };
                    match result {
                        Ok(()) => {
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
    });
}
