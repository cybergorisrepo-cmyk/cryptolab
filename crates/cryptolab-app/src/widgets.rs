//! Shared UI helpers so every tab looks and behaves the same: colours, headings, banners,
//! callout cards, result lines, labelled inputs, table headers and locked charts.

use egui::{Color32, RichText, Ui};

// Mid-tone colours chosen to stay readable on BOTH themes (contrast ≥ 4:1 on dark, ≥ 3:1 on light).

/// Brand / highlight colour: titles, selected values, primary data series.
pub const ACCENT: Color32 = Color32::from_rgb(0x1e, 0x88, 0xe5);
/// Warnings and "be careful" values (the EXPERIMENTAL banner uses it).
pub const WARN: Color32 = Color32::from_rgb(0xd9, 0x77, 0x06);
/// Errors, failed checks and broken constructions.
pub const DANGER: Color32 = Color32::from_rgb(0xe0, 0x3e, 0x3a);
/// Success, passed checks and vetted algorithms.
pub const OK: Color32 = Color32::from_rgb(0x43, 0xa0, 0x47);
/// Secondary text: explanations, hints, units.
pub const MUTED: Color32 = Color32::from_rgb(0x87, 0x8f, 0x99);

/// Text colours tuned per theme: the mid-tone constants above on the dark theme, darker shades of
/// the same hues on the light theme (for small text that must stay readable on white).
#[derive(Clone, Copy, Debug)]
pub struct TextPalette {
    /// Highlight colour (see [`ACCENT`]).
    pub accent: Color32,
    /// Success colour (see [`OK`]).
    pub ok: Color32,
    /// Error colour (see [`DANGER`]).
    pub danger: Color32,
}

impl TextPalette {
    /// The palette for the theme `ui` is currently drawn with.
    #[must_use]
    pub fn for_ui(ui: &Ui) -> Self {
        if ui.visuals().dark_mode {
            Self {
                accent: ACCENT,
                ok: OK,
                danger: DANGER,
            }
        } else {
            Self {
                accent: Color32::from_rgb(0x01, 0x57, 0x9b),
                ok: Color32::from_rgb(0x1b, 0x5e, 0x20),
                danger: Color32::from_rgb(0xb7, 0x1c, 0x1c),
            }
        }
    }
}

/// [`OK`] when a check passed, [`DANGER`] when it failed.
#[must_use]
pub fn pass_color(pass: bool) -> Color32 {
    if pass { OK } else { DANGER }
}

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

/// The rounded, faintly filled frame behind cards, callouts and control groups. Callers adjust
/// it (`.stroke(..)`, `.inner_margin(..)`) before `.show(ui, ..)`.
pub fn card(ui: &Ui) -> egui::Frame {
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .corner_radius(6.0)
        .inner_margin(8.0)
}

/// A note/callout box.
pub fn note(ui: &mut Ui, text: &str) {
    card(ui).show(ui, |ui| {
        ui.label(RichText::new(text).color(MUTED));
    });
}

/// Monospace text that wraps (for big numbers).
pub fn mono(ui: &mut Ui, text: &str) {
    ui.add(egui::Label::new(RichText::new(text).monospace()).wrap());
}

/// Error line: `✖ text` in red.
pub fn error(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(format!("✖ {text}")).color(DANGER));
}

/// `✔ good` in green when `pass`, otherwise `✖ bad` in red — style it further (`.strong()`,
/// `.size(..)`) and pass it to `ui.label`.
#[must_use]
pub fn verdict(pass: bool, good: &str, bad: &str) -> RichText {
    if pass {
        RichText::new(format!("✔ {good}")).color(OK)
    } else {
        RichText::new(format!("✖ {bad}")).color(DANGER)
    }
}

/// Outcome of the last file / clipboard action, shown next to a tab's toolbar.
pub type Status = Option<Result<String, String>>;

/// Show a [`Status`] as `✔ message` or `✖ message` in theme-aware colours; nothing when `None`.
pub fn status_line(ui: &mut Ui, status: &Status) {
    let pal = TextPalette::for_ui(ui);
    let (text, color) = match status {
        Some(Ok(msg)) => (format!("✔ {msg}"), pal.ok),
        Some(Err(msg)) => (format!("✖ {msg}"), pal.danger),
        None => return,
    };
    ui.label(RichText::new(text).color(color));
}

/// A spinner followed by `text` ("searching…"): something is running in the background.
/// Call it inside a horizontal layout.
pub fn busy(ui: &mut Ui, text: &str) {
    ui.spinner();
    ui.label(text);
}

/// Single-line monospace text field of a given width.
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

/// First row of an `egui::Grid` table: one bold label per column, then `end_row`.
pub fn table_header(ui: &mut Ui, columns: &[&str]) {
    for c in columns {
        ui.label(RichText::new(*c).strong());
    }
    ui.end_row();
}

/// A chart that cannot be dragged, zoomed or scrolled: for small explanatory plots inside a
/// scrolling page, where the mouse wheel must scroll the page instead.
#[must_use]
pub fn static_plot<'a>(id: impl std::hash::Hash + std::fmt::Debug) -> egui_plot::Plot<'a> {
    egui_plot::Plot::new(id)
        .allow_drag(false)
        .allow_zoom(false)
        .allow_scroll(false)
        .allow_boxed_zoom(false)
}
