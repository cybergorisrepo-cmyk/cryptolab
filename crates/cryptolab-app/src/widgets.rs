//! Shared UI helpers so every tab looks consistent.

use egui::{Color32, RichText, Ui};

// Mid-tone colours chosen to stay readable on BOTH themes (contrast ≥ 4:1 on dark, ≥ 3:1 on light).
pub const ACCENT: Color32 = Color32::from_rgb(0x1e, 0x88, 0xe5);
pub const WARN: Color32 = Color32::from_rgb(0xd9, 0x77, 0x06);
pub const DANGER: Color32 = Color32::from_rgb(0xe0, 0x3e, 0x3a);
pub const OK: Color32 = Color32::from_rgb(0x43, 0xa0, 0x47);
pub const MUTED: Color32 = Color32::from_rgb(0x87, 0x8f, 0x99);

/// Big tab title + one-line subtitle.
pub fn header(ui: &mut Ui, title: &str, subtitle: &str) {
    ui.add_space(4.0);
    ui.label(RichText::new(title).size(22.0).strong().color(ACCENT));
    ui.label(RichText::new(subtitle).color(MUTED));
    ui.add_space(4.0);
    ui.separator();
}

/// Section heading inside a tab.
pub fn section(ui: &mut Ui, title: &str) {
    ui.add_space(6.0);
    ui.label(RichText::new(title).size(16.0).strong());
}

/// The mandatory warning for anything toy / user-designed.
pub fn experimental_banner(ui: &mut Ui) {
    egui::Frame::new()
        .fill(Color32::from_rgb(0x4a, 0x2e, 0x0a))
        .stroke(egui::Stroke::new(1.0, WARN))
        .corner_radius(6.0)
        .inner_margin(8.0)
        .show(ui, |ui| {
            ui.label(
                RichText::new(format!("⚠ {}", cryptolab_core::EXPERIMENTAL))
                    .color(WARN)
                    .strong(),
            );
        });
}

/// Green badge for vetted, standardized algorithms.
pub fn vetted_badge(ui: &mut Ui, text: &str) {
    egui::Frame::new()
        .fill(Color32::from_rgb(0x12, 0x3a, 0x1a))
        .stroke(egui::Stroke::new(1.0, OK))
        .corner_radius(6.0)
        .inner_margin(6.0)
        .show(ui, |ui| {
            ui.label(RichText::new(format!("✔ {text}")).color(OK));
        });
}

/// A note/callout box.
pub fn note(ui: &mut Ui, text: &str) {
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .corner_radius(6.0)
        .inner_margin(8.0)
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(MUTED));
        });
}

/// Monospace text that wraps (for big numbers).
pub fn mono(ui: &mut Ui, text: &str) {
    ui.add(egui::Label::new(RichText::new(text).monospace()).wrap());
}

/// Error line.
pub fn error(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(format!("✖ {text}")).color(DANGER));
}

/// Single-line text field of a given width.
/// The label is linked to the text box so screen readers announce it.
pub fn field(ui: &mut Ui, label: &str, value: &mut String, width: f32) -> egui::Response {
    let label_id = ui.label(label).id;
    ui.add(
        egui::TextEdit::singleline(value)
            .desired_width(width)
            .font(egui::TextStyle::Monospace),
    )
    .labelled_by(label_id)
}
