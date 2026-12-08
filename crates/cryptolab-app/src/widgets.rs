//! Shared UI helpers so every tab looks consistent.

use egui::{Color32, RichText, Ui};

pub const ACCENT: Color32 = Color32::from_rgb(0x4f, 0xc3, 0xf7);
pub const WARN: Color32 = Color32::from_rgb(0xff, 0xb7, 0x4d);
pub const DANGER: Color32 = Color32::from_rgb(0xef, 0x53, 0x50);
pub const OK: Color32 = Color32::from_rgb(0x66, 0xbb, 0x6a);
pub const MUTED: Color32 = Color32::from_rgb(0x9e, 0xa7, 0xb3);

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
pub fn field(ui: &mut Ui, label: &str, value: &mut String, width: f32) -> egui::Response {
    ui.label(label);
    ui.add(
        egui::TextEdit::singleline(value)
            .desired_width(width)
            .font(egui::TextStyle::Monospace),
    )
}
