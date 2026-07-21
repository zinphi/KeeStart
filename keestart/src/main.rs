//! `keestart`: the GUI/management application.
//!
//! The only binary that writes the working directory (see plan.md's
//! Architecture section). Manages main-DB entries, the active entry,
//! autostart, and reset (Phase 6 in `plan.md`).

#![forbid(unsafe_code)]

use eframe::egui;

mod app;
mod protector;

fn main() -> eframe::Result<()> {
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([900.0, 700.0])
            .with_min_inner_size([640.0, 480.0]),
        ..Default::default()
    };
    eframe::run_native(
        "KeeStart",
        native_options,
        Box::new(|_cc| Ok(Box::new(app::App::new()))),
    )
}
