//! TPM Slot Manager screen — shows all persistent handle pairs,
//! their status, and allows deletion or selection of a slot for
//! initialization.

use eframe::egui;

use keestart_core::protector::{Protector, SlotInfo, SlotStatus};

use crate::app::common::*;

/// Action returned by the slot manager screen.
pub enum SlotManagerAction {
    /// Return to the calling screen.
    Back,
    /// A slot was deleted — caller should re-scan and check active slot.
    SlotDeleted(u32),
    /// The active slot was deleted — caller should do a full reset-all
    /// and transition to Initialize.
    ActiveSlotDestroyed,
}

/// Render the TPM slot manager from cached slot data (avoids calling
/// `scan_slots()` — 16 TPM operations — every frame). The caller is
/// responsible for keeping the cache fresh.
#[allow(clippy::too_many_arguments)]
pub fn render_slot_manager_cached(
    ui: &mut egui::Ui,
    protector: &dyn Protector,
    cached_slots: Option<&Vec<SlotInfo>>,
    selected_slot: &mut Option<u32>,
    show_select: bool,
    pending_delete_slot: &mut Option<u32>,
    notifications: &mut Vec<Notification>,
    active_slot_base: Option<u32>,
) -> Option<SlotManagerAction> {
    ui.heading("TPM Slot Manager");
    ui.separator();

    let slots = match cached_slots {
        Some(s) => s,
        None => {
            ui.colored_label(COLOR_ERROR, "Slot scan failed or cache not populated.");
            ui.separator();
            if ui.button("Back").clicked() {
                return Some(SlotManagerAction::Back);
            }
            return None;
        }
    };

    if slots.is_empty() {
        ui.label("No persistent handle slots available.");
        ui.separator();
        if ui.button("Back").clicked() {
            return Some(SlotManagerAction::Back);
        }
        return None;
    }

    let free_count = slots
        .iter()
        .filter(|s| s.status == SlotStatus::Empty)
        .count();
    ui.label(format!("{} free / {} total slots", free_count, slots.len()));

    let mut action: Option<SlotManagerAction> = None;

    ui.push_id("slot_table", |ui| {
        egui::ScrollArea::vertical().show(ui, |ui| {
            for slot in slots {
                let row_action = render_slot_row_line(
                    ui,
                    slot,
                    selected_slot,
                    show_select,
                    pending_delete_slot,
                    protector,
                    notifications,
                    active_slot_base,
                );
                if let Some(a) = row_action {
                    action = Some(a);
                }
            }
        });
    });

    ui.separator();
    if ui.button("Back").clicked() {
        return Some(SlotManagerAction::Back);
    }
    action
}

/// Render a single slot as a horizontal row, with an optional
/// confirmation line below it when pending.
#[allow(clippy::too_many_arguments)]
fn render_slot_row_line(
    ui: &mut egui::Ui,
    slot: &SlotInfo,
    selected_slot: &mut Option<u32>,
    show_select: bool,
    pending_delete_slot: &mut Option<u32>,
    protector: &dyn Protector,
    notifications: &mut Vec<Notification>,
    active_slot_base: Option<u32>,
) -> Option<SlotManagerAction> {
    let mut action: Option<SlotManagerAction> = None;

    ui.horizontal(|ui| {
        // Handle (monospace, fixed width)
        ui.label(egui::RichText::new(format!("{:#010x}", slot.base_handle)).monospace());

        // Status — "Me" if this is the active slot, "Orphaned" (red) if it's
        // a leftover from a previous setup (matching tags but not active).
        let is_active = active_slot_base == Some(slot.base_handle);
        let (status_text, status_color) = match &slot.status {
            SlotStatus::Empty => ("Empty", COLOR_SUBTITLE),
            SlotStatus::Mine if is_active => ("Me", COLOR_SUCCESS),
            SlotStatus::Mine => ("Orphaned", COLOR_ERROR),
            SlotStatus::OtherOS => ("Other OS", COLOR_WARNING),
            SlotStatus::OtherUser => ("Other user", COLOR_WARNING),
            SlotStatus::OccupiedOther => ("Occupied", COLOR_INFO),
        };
        ui.label(egui::RichText::new(status_text).color(status_color));

        // Creation time
        let time_str = slot
            .marker
            .as_ref()
            .and_then(|m| {
                if m.timestamp == 0 {
                    None
                } else {
                    Some(format_epoch(m.timestamp))
                }
            })
            .unwrap_or_else(|| "—".to_string());
        ui.label(&time_str);

        // OS tag — "thisOS" (green) when it matches the current system,
        // otherwise show the machine id in orange.
        let current_system = read_machine_id_tag();
        let current_user = (getuid() & 0xFFFF) as u16;
        let is_my_os = slot
            .marker
            .as_ref()
            .is_some_and(|m| m.system_tag == current_system);
        let os_str = slot
            .marker
            .as_ref()
            .map(|m| {
                if is_my_os {
                    "thisOS".to_string()
                } else {
                    format!("{:04x}", m.system_tag)
                }
            })
            .unwrap_or_else(|| "—".to_string());
        let os_color = if is_my_os {
            COLOR_SUCCESS
        } else if slot.marker.is_some() {
            COLOR_WARNING
        } else {
            COLOR_SUBTITLE
        };
        ui.colored_label(os_color, os_str);

        // User tag — "me" (green) when this is our OS and our user.
        // Same OS but different user: show username in orange.
        // Different OS: show the numeric uid in red.
        let user_str = slot
            .marker
            .as_ref()
            .map(|m| {
                if is_my_os && m.user_tag == current_user {
                    "me".to_string()
                } else if is_my_os {
                    uid_to_username(m.user_tag as u32)
                        .unwrap_or_else(|| format!("uid {}", m.user_tag))
                } else {
                    format!("{}", m.user_tag)
                }
            })
            .unwrap_or_else(|| "—".to_string());
        let user_color = if is_my_os
            && slot
                .marker
                .as_ref()
                .is_some_and(|m| m.user_tag == current_user)
        {
            COLOR_SUCCESS
        } else if is_my_os {
            COLOR_WARNING
        } else if slot.marker.is_some() {
            COLOR_ERROR
        } else {
            COLOR_SUBTITLE
        };
        ui.colored_label(user_color, user_str);

        // Actions
        let is_selected = selected_slot.is_some_and(|s| s == slot.base_handle);
        let is_kee_start = !matches!(&slot.status, SlotStatus::Empty | SlotStatus::OccupiedOther);

        match &slot.status {
            SlotStatus::Empty => {
                if show_select && !is_selected {
                    if ui.button("Select").clicked() {
                        *selected_slot = Some(slot.base_handle);
                    }
                } else if show_select {
                    ui.colored_label(COLOR_SUCCESS, "✓");
                }
            }
            _ => {
                if show_select && is_kee_start && !is_selected {
                    if ui
                        .button("Override")
                        .on_hover_text("Delete this slot and select it for this setup")
                        .clicked()
                    {
                        *pending_delete_slot = Some(slot.base_handle);
                    }
                } else if is_selected {
                    ui.colored_label(COLOR_SUCCESS, "✓");
                }
                if is_kee_start
                    && ui
                        .button("Delete")
                        .on_hover_text("Delete this TPM slot (evicts both persistent handles)")
                        .clicked()
                {
                    *pending_delete_slot = Some(slot.base_handle);
                }
            }
        }
    });

    // Inline confirmation below the row (if this slot is pending deletion)
    if pending_delete_slot == &Some(slot.base_handle) {
        let is_active = active_slot_base == Some(slot.base_handle);
        let status_str = match &slot.status {
            SlotStatus::Mine if is_active => "my slot",
            SlotStatus::Mine => "orphaned",
            SlotStatus::OtherOS => "other OS",
            SlotStatus::OtherUser => "other user",
            _ => "occupied",
        };
        let confirm_msg = if is_active {
            "⚠ This is your ACTIVE slot — deleting it will destroy your KeeStart store.\n\
             A full reset will be required."
                .to_string()
        } else {
            format!(
                "⚠ Really delete slot {h:#010x} ({status_str})? This cannot be undone.",
                h = slot.base_handle
            )
        };

        ui.colored_label(COLOR_WARNING, confirm_msg);
        ui.horizontal(|ui| {
            if ui.button("Yes, delete it").clicked() {
                match protector.delete_slot(slot.base_handle) {
                    Ok(()) => {
                        if selected_slot.is_some_and(|s| s == slot.base_handle) {
                            *selected_slot = None;
                        }
                        if show_select {
                            *selected_slot = Some(slot.base_handle);
                        }
                        *pending_delete_slot = None;
                        notifications.push(notify(NotificationKind::Success(format!(
                            "Slot {:#010x} deleted.",
                            slot.base_handle
                        ))));
                        if is_active {
                            action = Some(SlotManagerAction::ActiveSlotDestroyed);
                        } else {
                            action = Some(SlotManagerAction::SlotDeleted(slot.base_handle));
                        }
                    }
                    Err(e) => {
                        *pending_delete_slot = None;
                        notifications.push(notify(NotificationKind::Error(format!(
                            "Failed to delete slot {:#010x}: {}",
                            slot.base_handle, e
                        ))));
                    }
                }
            }
            if ui.button("Cancel").clicked() {
                *pending_delete_slot = None;
            }
        });
    }

    action
}

/// Read the real user ID from /proc/self/status (Linux only).
#[cfg(all(unix, not(target_os = "macos")))]
fn getuid() -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .map(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse::<u32>().ok())
                .unwrap_or(0)
        })
        .unwrap_or(0)
}

/// Non-Linux fallback — slot manager is never shown on these platforms.
#[cfg(not(all(unix, not(target_os = "macos"))))]
fn getuid() -> u32 {
    0
}

/// Read the first 4 bytes of /etc/machine-id (decoded from hex) as a u32 LE tag (Linux only).
#[cfg(all(unix, not(target_os = "macos")))]
fn read_machine_id_tag() -> u32 {
    std::fs::read_to_string("/etc/machine-id")
        .ok()
        .and_then(|s| {
            let trimmed = s.trim();
            if trimmed.len() < 8 {
                return None;
            }
            hex::decode(&trimmed[0..8]).ok()
        })
        .and_then(|bytes| bytes.try_into().ok().map(u32::from_le_bytes))
        .unwrap_or(0)
}

/// Non-Linux fallback — slot manager is never shown on these platforms.
#[cfg(not(all(unix, not(target_os = "macos"))))]
fn read_machine_id_tag() -> u32 {
    0
}

/// Resolve a numeric UID to a username by reading /etc/passwd (Linux only).
#[cfg(all(unix, not(target_os = "macos")))]
fn uid_to_username(uid: u32) -> Option<String> {
    std::fs::read_to_string("/etc/passwd")
        .ok()?
        .lines()
        .find_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            let _ = fields.next()?; // password field
            let uid_str = fields.next()?;
            if uid_str.parse::<u32>().ok()? == uid {
                Some(name.to_string())
            } else {
                None
            }
        })
}

/// Non-Linux fallback — slot manager is never shown on these platforms.
#[cfg(not(all(unix, not(target_os = "macos"))))]
fn uid_to_username(_uid: u32) -> Option<String> {
    None
}

/// Format a unix epoch timestamp to a human-readable date.
fn format_epoch(epoch: u64) -> String {
    let days_since_epoch = epoch / 86400;
    let mut y = 1970i64;
    let mut remaining = days_since_epoch as i64;
    loop {
        let year_days = if is_leap(y) { 366 } else { 365 };
        if remaining < year_days {
            break;
        }
        remaining -= year_days;
        y += 1;
    }
    let mut m = 1u32;
    let month_days: [i64; 12] = [
        31,
        if is_leap(y) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    for &md in &month_days {
        if remaining < md {
            break;
        }
        remaining -= md;
        m += 1;
    }
    let d = remaining + 1;
    format!("{y:04}-{m:02}-{d:02}")
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}
