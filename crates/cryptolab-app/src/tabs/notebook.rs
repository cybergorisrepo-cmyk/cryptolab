//! Notebook: a MATLAB-style command window over big integers.
//! Layout = toolbar (top), command history with inline plots (centre), input line (bottom),
//! workspace variables + examples + function reference (right), like MATLAB's desktop.

use crate::widgets::{self, ACCENT, DANGER, MUTED, OK};
use cryptolab_core::notebook::{Cell, FUNCTIONS, Notebook, Plot, PlotKind};
use egui::{Color32, Key, RichText, Ui};
use egui_plot::{Bar, BarChart, Line, PlotPoints, Points};

/// One-click example sessions shown in the side panel: (button label, lines to run).
const EXAMPLES: &[(&str, &[&str])] = &[
    (
        "RSA in 5 lines",
        &[
            "# textbook RSA (EXPERIMENTAL — educational only)",
            "p = 61; q = 53; n = p*q; phi = (p-1)*(q-1)",
            "e = 17; d = modinv(e, phi)",
            "c = modpow(65, e, n)",
            "modpow(c, d, n)",
        ],
    ),
    (
        "Diffie–Hellman",
        &[
            "p = 23; g = primroot(p)",
            "a = 6; b = 15; A = modpow(g, a, p); B = modpow(g, b, p)",
            "[modpow(B, a, p), modpow(A, b, p)]",
            "dlog(g, A, p)   # Eve recovers a when p is tiny",
            "plot(powers(g, p), \"g^x mod 23 visits every non-zero residue\")",
        ],
    ),
    (
        "Discrete-log chaos",
        &[
            "# g^x mod p jumps around 'randomly' — that is why discrete log is hard",
            "ys = table(\"modpow(5, x, 1009)\", 0, 1008)",
            "scatter(ys, \"5^x mod 1009\")",
            "len(ys); max(ys)",
        ],
    ),
    (
        "Prime gaps",
        &[
            "ps = primes(1000); len(ps)",
            "gaps = table(\"ps[x + 1] - ps[x]\", 0, len(ps) - 2)",
            "bar(gaps, \"gap after each of the first 167 primes\")",
            "xs = table(\"ps[x]\", 0, len(ps) - 2); plot(xs, gaps, \"gap vs prime\")",
            "max(gaps)",
        ],
    ),
    (
        "Primes & factoring",
        &[
            "isprime(561)   # Carmichael number fools Fermat, not Miller–Rabin",
            "factor(561)",
            "M127 = 2^127 - 1; isprime(M127)",
            "n = nextprime(10^8) * nextprime(10^9); factor(n)   # bigger n gets slow fast",
            "len(primes(100000))",
        ],
    ),
    (
        "Text as numbers",
        &[
            "m = text2int(\"Hi bank\")",
            "hex(m)",
            "k = rsa(64); c = modpow(m, k[1], k[0])",
            "int2text(modpow(c, k[2], k[0]))",
        ],
    ),
    (
        "Hashes & bits",
        &[
            "sha256(\"abc\")",
            "sha3(\"abc\")",
            "# avalanche: one changed letter flips ~half of the 256 bits",
            "hamming(hex2int(sha256(\"abc\")), hex2int(sha256(\"abd\")))",
            "xor(bytes(\"attack\"), bytes(\"secret\"))",
        ],
    ),
    (
        "CRT & orders",
        &["crt([2, 3, 2], [3, 5, 7])", "phi(36)", "order(2, 7)", "egcd(240, 46)"],
    ),
];

/// Lines run on first open, so the tab is never empty (and shows off an inline plot).
const DEMO: &[&str] = &[
    "modpow(5, 117, 19)",
    "gcd(240, 46); egcd(240, 46)",
    "p = nextprime(10^20); q = nextprime(p); n = p*q",
    "isprime(p) && !isprime(n)",
    "phi = (p-1)*(q-1); e = 65537; d = modinv(e, phi)",
    "m = text2int(\"pay $100\"); c = modpow(m, e, n)",
    "int2text(modpow(c, d, n))",
    "factor(2^64 + 1)",
    "sha3(\"CryptoLab\")",
    "ys = table(\"modpow(5, x, 1009)\", 0, 1007); len(ys)",
    "scatter(ys, \"5^x mod 1009 — looks random, so discrete log is hard\")",
];

/// State of the Notebook tab.
pub struct NotebookTab {
    nb: Notebook,
    input: String,
    /// Index into the input history while pressing ↑/↓.
    recall: Option<usize>,
    focus_input: bool,
    fn_filter: String,
    /// Result of the last toolbar action (file open/save/export/copy), shown next to the toolbar.
    status: Option<Result<String, String>>,
}

impl Default for NotebookTab {
    fn default() -> Self {
        let mut nb = Notebook::default();
        for line in DEMO {
            nb.run(line);
        }
        Self {
            nb,
            input: String::new(),
            recall: None,
            focus_input: true,
            fn_filter: String::new(),
            status: None,
        }
    }
}

/// Text colours that stay readable on both the dark and the light theme.
struct Palette {
    accent: Color32,
    ok: Color32,
    danger: Color32,
}

impl Palette {
    fn for_ui(ui: &Ui) -> Self {
        if ui.visuals().dark_mode {
            Self {
                accent: ACCENT,
                ok: OK,
                danger: DANGER,
            }
        } else {
            // Darker shades of the same hues: enough contrast on a white background.
            Self {
                accent: Color32::from_rgb(0x01, 0x57, 0x9b),
                ok: Color32::from_rgb(0x1b, 0x5e, 0x20),
                danger: Color32::from_rgb(0xb7, 0x1c, 0x1c),
            }
        }
    }
}

impl NotebookTab {
    /// Inputs to remember between runs (the app saves these on exit).
    pub fn persisted(&self) -> Vec<String> {
        self.nb.cells.iter().map(|c| c.input.clone()).collect()
    }

    /// Replay saved inputs into a fresh notebook (outputs are recomputed).
    pub fn restore(&mut self, inputs: Vec<String>) {
        self.nb = Notebook::default();
        for line in inputs.iter().take(500) {
            self.nb.run(line);
        }
    }

    fn run_input(&mut self) {
        let line = self.input.trim().to_string();
        if !line.is_empty() {
            self.nb.run(&line);
        }
        self.input.clear();
        self.recall = None;
        self.focus_input = true;
    }

    // ---- File actions (blocking native dialogs; fine from a button click) ----

    /// "Open script…": run every line of a .cln / .txt file.
    fn open_script(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("CryptoLab notebook script", &["cln", "txt"])
            .pick_file()
        else {
            return;
        };
        // Refuse huge files before reading them into memory (a script is a few KB at most).
        const MAX_SCRIPT_BYTES: u64 = 1024 * 1024;
        if let Ok(meta) = std::fs::metadata(&path)
            && meta.len() > MAX_SCRIPT_BYTES
        {
            self.status = Some(Err(format!(
                "{} is {} KB — scripts are limited to 1 MB",
                path.display(),
                meta.len() / 1024
            )));
            return;
        }
        self.status = Some(match std::fs::read_to_string(&path) {
            Ok(text) => {
                let n = self.nb.run_script(&text);
                Ok(format!("ran {n} line(s) from {}", path.display()))
            }
            Err(e) => Err(format!("could not read {}: {e}", path.display())),
        });
    }

    /// "Save script…": write all inputs (no outputs) as a .cln file.
    fn save_script(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("CryptoLab notebook script", &["cln"])
            .set_file_name("session.cln")
            .save_file()
        else {
            return;
        };
        self.status = Some(write_file(&path, &self.nb.script(), "saved script"));
    }

    /// "Export session…": Markdown transcript with inputs, outputs and errors.
    fn export_session(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("Markdown", &["md"])
            .set_file_name("notebook-session.md")
            .save_file()
        else {
            return;
        };
        self.status = Some(write_file(&path, &self.nb.to_markdown(), "exported session"));
    }

    /// Main entry point: draws the whole tab.
    pub fn ui(&mut self, ui: &mut Ui) {
        widgets::header(
            ui,
            "Notebook",
            "MATLAB-style command window: big-integer math, variables, history, inline plots. Type help for the function list.",
        );
        self.toolbar(ui);
        self.side_panel(ui);
        self.input_panel(ui);
        self.history(ui);
    }

    fn toolbar(&mut self, ui: &mut Ui) {
        let pal = Palette::for_ui(ui);
        ui.horizontal_wrapped(|ui| {
            if ui
                .button("Open script…")
                .on_hover_text("Run each line of a .cln / .txt file")
                .clicked()
            {
                self.open_script();
            }
            if ui
                .button("Save script…")
                .on_hover_text("Save the inputs as a .cln script")
                .clicked()
            {
                self.save_script();
            }
            if ui
                .button("Export session…")
                .on_hover_text("Markdown transcript with inputs, outputs and errors")
                .clicked()
            {
                self.export_session();
            }
            if ui
                .button("Copy all")
                .on_hover_text("Copy the whole transcript to the clipboard")
                .clicked()
            {
                ui.ctx().copy_text(self.nb.transcript());
                self.status = Some(Ok(format!("copied {} cell(s) to the clipboard", self.nb.cells.len())));
            }
            match &self.status {
                Some(Ok(msg)) => {
                    ui.label(RichText::new(format!("✔ {msg}")).color(pal.ok));
                }
                Some(Err(msg)) => {
                    ui.label(RichText::new(format!("✖ {msg}")).color(pal.danger));
                }
                None => {}
            }
        });
        ui.add_space(2.0);
    }

    fn side_panel(&mut self, ui: &mut Ui) {
        let pal = Palette::for_ui(ui);
        egui::Panel::right("nb_side")
            .resizable(true)
            .default_size(330.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    ui.label(RichText::new("Workspace").strong().size(15.0));
                    egui::Grid::new("vars")
                        .striped(true)
                        .num_columns(2)
                        .spacing([10.0, 3.0])
                        .show(ui, |ui| {
                            for (k, v) in self.nb.env.vars() {
                                ui.label(RichText::new(k).monospace().color(pal.accent));
                                let s = v.to_string();
                                let short = if s.len() > 34 {
                                    format!("{}… ({} chars)", &s[..s.floor_char_boundary(28)], s.len())
                                } else {
                                    s
                                };
                                ui.label(RichText::new(short).monospace());
                                ui.end_row();
                            }
                        });
                    ui.add_space(8.0);
                    ui.separator();
                    ui.label(RichText::new("Examples").strong().size(15.0));
                    ui.horizontal_wrapped(|ui| {
                        for (name, lines) in EXAMPLES {
                            if ui.button(*name).clicked() {
                                for l in *lines {
                                    self.nb.run(l);
                                }
                            }
                        }
                    });
                    ui.add_space(8.0);
                    ui.separator();
                    ui.label(RichText::new("Functions (click to insert)").strong().size(15.0));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.fn_filter)
                            .hint_text("filter…")
                            .desired_width(f32::INFINITY),
                    );
                    let filt = self.fn_filter.to_lowercase();
                    for (sig, desc) in FUNCTIONS {
                        if !filt.is_empty()
                            && !sig.to_lowercase().contains(&filt)
                            && !desc.to_lowercase().contains(&filt)
                        {
                            continue;
                        }
                        let r =
                            ui.add(egui::Button::new(RichText::new(*sig).monospace().color(pal.accent)).frame(false));
                        if r.clicked() {
                            let name = sig.split('(').next().unwrap_or("");
                            self.input.push_str(name);
                            self.input.push('(');
                            self.focus_input = true;
                        }
                        ui.label(RichText::new(*desc).small().color(MUTED));
                    }
                    ui.add_space(6.0);
                    widgets::note(
                        ui,
                        "Operators: + - * / % ^ (or **)  == != < <= > >=  && || !\n\
                     Literals: 123, 0xff, 0b1010, \"text\", [lists]\n\
                     Statements: separate with ;   last result: ans\n\
                     No comprehensions: use table(\"expr in x\", a, b) or map(\"expr\", list)\n\
                     Plots: plot / scatter / bar, optional \"title\" last\n\
                     Commands: help, vars, clear",
                    );
                });
            });
    }

    fn input_panel(&mut self, ui: &mut Ui) {
        let pal = Palette::for_ui(ui);
        egui::Panel::bottom("nb_input").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(">>").monospace().strong().color(pal.accent).size(16.0));
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.input)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("e.g. plot(powers(5, 23))   ·   Enter = run   ·   ↑/↓ = history")
                        .desired_width(ui.available_width() - 150.0),
                );
                if self.focus_input {
                    resp.request_focus();
                    self.focus_input = false;
                }
                if resp.has_focus() {
                    let (up, down) = ui.input(|i| (i.key_pressed(Key::ArrowUp), i.key_pressed(Key::ArrowDown)));
                    let n = self.nb.cells.len();
                    if up && n > 0 {
                        let idx = self.recall.map(|i| i.saturating_sub(1)).unwrap_or(n - 1);
                        self.recall = Some(idx);
                        self.input = self.nb.cells[idx].input.clone();
                    }
                    if down {
                        match self.recall {
                            Some(i) if i + 1 < n => {
                                self.recall = Some(i + 1);
                                self.input = self.nb.cells[i + 1].input.clone();
                            }
                            _ => {
                                self.recall = None;
                                self.input.clear();
                            }
                        }
                    }
                }
                if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.run_input();
                }
                if ui.button("Run").clicked() {
                    self.run_input();
                }
                if ui.button("Clear").clicked() {
                    self.nb.run("clear");
                    self.status = None;
                }
            });
            ui.add_space(6.0);
        });
    }

    fn history(&mut self, ui: &mut Ui) {
        let pal = Palette::for_ui(ui);
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    let mut rerun: Option<String> = None;
                    for (i, cell) in self.nb.cells.iter().enumerate() {
                        if let Some(s) = draw_cell(ui, i, cell, &pal) {
                            rerun = Some(s);
                        }
                        ui.add_space(4.0);
                    }
                    if let Some(s) = rerun {
                        self.input = s;
                        self.focus_input = true;
                    }
                });
        });
    }
}

/// Draw one history cell (input, output or error, optional plot) in a subtle frame.
/// Returns the input text if the user clicked it (to copy it back into the input line).
fn draw_cell(ui: &mut Ui, i: usize, cell: &Cell, pal: &Palette) -> Option<String> {
    let mut clicked = None;
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .corner_radius(4.0)
        .inner_margin(egui::Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("[{}] >>", i + 1)).monospace().color(MUTED));
                let r = ui
                    .add(egui::Label::new(RichText::new(&cell.input).monospace().strong()).sense(egui::Sense::click()));
                if r.on_hover_text("click to copy into the input line").clicked() {
                    clicked = Some(cell.input.clone());
                }
            });
            match &cell.output {
                Ok(s) if s.is_empty() => {}
                Ok(s) => {
                    ui.indent(("out", i), |ui| {
                        ui.add(egui::Label::new(RichText::new(s).monospace().color(pal.ok)).wrap());
                    });
                }
                Err(e) => {
                    ui.indent(("err", i), |ui| {
                        ui.add(
                            egui::Label::new(RichText::new(format!("error: {e}")).monospace().color(pal.danger)).wrap(),
                        );
                    });
                }
            }
            if let Some(p) = &cell.plot {
                draw_plot(ui, i, p, pal);
            }
        });
    clicked
}

/// Render a notebook [`Plot`] inline with egui_plot (about 180 px tall).
fn draw_plot(ui: &mut Ui, i: usize, p: &Plot, pal: &Palette) {
    if !p.title.is_empty() {
        ui.label(RichText::new(&p.title).strong());
    }
    let name = if p.title.is_empty() {
        p.kind.name().to_string()
    } else {
        p.title.clone()
    };
    egui_plot::Plot::new(("nb_plot", i))
        .height(180.0)
        // Let the mouse wheel scroll the history instead of zooming the chart.
        .allow_scroll(false)
        .allow_zoom(false)
        .show(ui, |pu| match p.kind {
            PlotKind::Line => {
                pu.line(
                    Line::new(name, PlotPoints::new(p.points.clone()))
                        .color(pal.accent)
                        .width(1.5),
                );
            }
            PlotKind::Scatter => {
                pu.points(Points::new(name, p.points.clone()).color(pal.accent).radius(2.0));
            }
            PlotKind::Bar => {
                let bars = p.points.iter().map(|[x, y]| Bar::new(*x, *y).width(0.8)).collect();
                pu.bar_chart(BarChart::new(name, bars).color(pal.accent));
            }
        });
}

/// Write `contents` to `path`, returning a status message for the toolbar.
fn write_file(path: &std::path::Path, contents: &str, what: &str) -> Result<String, String> {
    std::fs::write(path, contents)
        .map(|()| format!("{what} to {}", path.display()))
        .map_err(|e| format!("could not write {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_demo_runs_without_errors_and_has_a_plot() {
        let tab = NotebookTab::default();
        assert_eq!(tab.nb.cells.len(), DEMO.len());
        for c in &tab.nb.cells {
            assert!(c.output.is_ok(), "demo line failed: {} → {:?}", c.input, c.output);
        }
        assert!(tab.nb.cells.iter().any(|c| c.plot.is_some()));
    }

    #[test]
    fn every_example_runs_without_errors() {
        for (name, lines) in EXAMPLES {
            let mut nb = Notebook::default();
            for l in *lines {
                nb.run(l);
            }
            for c in &nb.cells {
                assert!(c.output.is_ok(), "example {name}: {} → {:?}", c.input, c.output);
            }
        }
    }

    #[test]
    fn persist_and_restore_round_trip() {
        let tab = NotebookTab::default();
        let saved = tab.persisted();
        let mut other = NotebookTab::default();
        other.restore(saved.clone());
        assert_eq!(other.persisted(), saved);
        assert!(other.nb.cells.iter().any(|c| c.plot.is_some()));
    }

    #[test]
    fn write_file_reports_errors() {
        let bad = std::path::Path::new("/nonexistent-dir-cryptolab/x.cln");
        assert!(write_file(bad, "x", "saved").is_err());
        let ok = std::env::temp_dir().join("cryptolab_nb_test.cln");
        assert!(write_file(&ok, "a = 1\n", "saved").is_ok());
        let _ = std::fs::remove_file(ok);
    }
}
