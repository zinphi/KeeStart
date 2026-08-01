//! Auth section: backend name (colored), Lock button, inactivity timeout slider.
//!
//! The timeout value is persisted in the store's settings record. A value of 0
//! means auto-lock is disabled (infinite timeout).

use eframe::egui;

use keestart_core::protector::Protector;
use keestart_core::secret::master_secret_to_password;
use keestart_core::workdir::Workdir;

use crate::app::common::*;
use crate::app::unlocked::MainScreen;

/// Render the Auth section row: backend name (green/orange), Lock button, timeout input.
///
/// The timeout is a numeric text field. Enter 0 to disable auto-lock (infinite).
/// Non-zero values are clamped to 30..=900 on blur.
pub fn render_protector_row(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    workdir: &Workdir,
    main: &mut MainScreen,
) {
    let is_unlocked = main.unlocked.is_some();
    let auth_color = if is_unlocked {
        COLOR_AUTH_UNLOCKED
    } else {
        COLOR_AUTH_LOCKED
    };

    // Lockout info is intentionally NOT shown on the Main screen — the store
    // is already unlocked and querying the TPM every frame is unnecessary.
    let tooltip = if is_unlocked {
        protector_tooltip_unlocked(protector, None)
    } else {
        "Locked. Authenticate to unlock the private store.".to_string()
    };

    let mut lock_clicked = false;

    ui.horizontal(|ui| {
        // ── Protector backend name (colored) ─────────────────────
        ui.label("Auth:");
        let resp = ui.colored_label(auth_color, protector_full_label(protector));
        resp.on_hover_text(tooltip);

        // ── Lock button + auto-lock timeout (only when unlocked) ──
        if main.unlocked.is_some() {
            // Lock button: immediately requests a lock at end of frame.
            let lock_btn = ui
                .button("Lock")
                .on_hover_text("Lock the store immediately, requiring authentication to unlock.");
            if lock_btn.clicked() {
                lock_clicked = true;
            }

            // Timeout slider + countdown (only show if not locking).
            if !lock_clicked {
                // Show remaining seconds countdown or "disabled" label.
                if main.timeout_secs == 0 {
                    ui.colored_label(COLOR_ERROR, "Auto-lock: disabled");
                } else {
                    let elapsed = main.last_activity.elapsed().as_secs();
                    let remaining = main.timeout_secs.saturating_sub(elapsed);
                    ui.label(format!("Auto-lock: {remaining}s /"));
                }

                // Editable timeout text field (0 = disabled, 30..=900).
                let mut timeout_str = main.timeout_secs.to_string();
                let resp = ui
                    .add(egui::TextEdit::singleline(&mut timeout_str).desired_width(30.0))
                    .on_hover_text("Auto-lock timeout in seconds (0 = disabled, 30\u{2013}900).");
                // Persist on change or focus loss (not every keystroke).
                if resp.changed() || resp.lost_focus() {
                    if let Ok(val) = timeout_str.trim().parse::<u64>() {
                        let clamped = if val == 0 { 0 } else { val.clamp(30, 900) };
                        if clamped != main.timeout_secs {
                            main.timeout_secs = clamped;
                            persist_timeout(workdir, main);
                        }
                    }
                }
                ui.label("s");
            }
        }
    });

    // ── Handle lock request ───────────────────────────
    if lock_clicked {
        main.lock_requested = true;
    }
}

/// Persist the current timeout value to the store's settings record.
///
/// Called whenever the user changes the auto-lock timeout. The value is
/// written to the store's custom data and persisted to disk immediately.
fn persist_timeout(workdir: &Workdir, main: &mut MainScreen) {
    // Guard: can't persist if the store isn't unlocked.
    let Some(state) = &mut main.unlocked else {
        return;
    };

    // Update the in-memory timeout setting.
    state.store.set_timeout_secs(main.timeout_secs);

    // Write the updated store to disk (re-encrypting with the master secret).
    if let Err(e) = workdir.write_store(
        &state.store,
        &master_secret_to_password(&state.master_secret),
    ) {
        // Surface persistence failures as a red notification.
        main.notifications.push(Notification {
            kind: NotificationKind::Error(format!("Could not save timeout: {e}")),
            created_at: std::time::Instant::now(),
        });
    }
}
