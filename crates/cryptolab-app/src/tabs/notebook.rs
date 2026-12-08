//! Notebook: a MATLAB-style command window over big integers.
//! Layout = command history (centre), input line (bottom), workspace
//! variables + function reference (right), like MATLAB's desktop.

use crate::widgets::{self, ACCENT, DANGER, MUTED, OK};
use cryptolab_core::notebook::{FUNCTIONS, Notebook};
use egui::{Key, RichText, Ui};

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
        ],
    ),
    (
        "Primes & factoring",
        &[
            "isprime(561)   # Carmichael number fools Fermat, not Miller–Rabin",
            "factor(561)",
            "M127 = 2^127 - 1; isprime(M127)",
            "n = nextprime(10^12) * nextprime(10^13); factor(n)",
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
        "CRT & orders",
        &["crt([2, 3, 2], [3, 5, 7])", "phi(36)", "order(2, 7)", "egcd(240, 46)"],
    ),
];

pub struct NotebookTab {
    nb: Notebook,
    input: String,
    /// Index into the input history while pressing ↑/↓.
    recall: Option<usize>,
    focus_input: bool,
    fn_filter: String,
}

impl Default for NotebookTab {
    fn default() -> Self {
        let mut nb = Notebook::default();
        for line in [
            "modpow(5, 117, 19)",
            "gcd(240, 46); egcd(240, 46)",
            "p = nextprime(10^20); q = nextprime(p); n = p*q",
            "isprime(p) && !isprime(n)",
            "phi = (p-1)*(q-1); e = 65537; d = modinv(e, phi)",
            "m = text2int(\"pay $100\"); c = modpow(m, e, n)",
            "int2text(modpow(c, d, n))",
            "factor(2^64 + 1)",
            "dlog(2, 123456, 1000003)",
        ] {
            nb.run(line);
        }
        Self {
            nb,
            input: String::new(),
            recall: None,
            focus_input: true,
            fn_filter: String::new(),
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

    pub fn ui(&mut self, ui: &mut Ui) {
        widgets::header(
            ui,
            "Notebook",
            "MATLAB-style command window: big-integer math, variables, history. Type help for the function list.",
        );

        // ---- Right: workspace + reference -------------------------------
        egui::Panel::right("nb_side").resizable(true).default_size(330.0).show(ui, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.label(RichText::new("Workspace").strong().size(15.0));
                egui::Grid::new("vars").striped(true).num_columns(2).spacing([10.0, 3.0]).show(ui, |ui| {
                    for (k, v) in self.nb.env.vars() {
                        ui.label(RichText::new(k).monospace().color(ACCENT));
                        let s = v.to_string();
                        let short = if s.len() > 34 { format!("{}… ({} chars)", &s[..s.floor_char_boundary(28)], s.len()) } else { s };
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
                ui.add(egui::TextEdit::singleline(&mut self.fn_filter).hint_text("filter…").desired_width(f32::INFINITY));
                let filt = self.fn_filter.to_lowercase();
                for (sig, desc) in FUNCTIONS {
                    if !filt.is_empty() && !sig.to_lowercase().contains(&filt) && !desc.to_lowercase().contains(&filt) {
                        continue;
                    }
                    let r = ui.add(egui::Button::new(RichText::new(*sig).monospace().color(ACCENT)).frame(false));
                    if r.clicked() {
                        let name = sig.split('(').next().unwrap_or("");
                        self.input.push_str(name);
                        self.input.push('(');
                        self.focus_input = true;
                    }
                    ui.label(RichText::new(*desc).small().color(MUTED));
                }
                ui.add_space(6.0);
                widgets::note(ui, "Operators: + - * / % ^ (or **)  == != < <= > >=  && || !\nLiterals: 123, 0xff, 0b1010, \"text\", [lists]\nStatements: separate with ;   last result: ans\nCommands: help, vars, clear");
            });
        });

        // ---- Bottom: command input ---------------------------------------
        egui::Panel::bottom("nb_input").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(">>").monospace().strong().color(ACCENT).size(16.0));
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.input)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("e.g. modpow(5,117,19)   ·   Enter = run   ·   ↑/↓ = history")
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
                }
            });
            ui.add_space(6.0);
        });

        // ---- Centre: history ---------------------------------------------
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    let mut rerun: Option<String> = None;
                    for (i, cell) in self.nb.cells.iter().enumerate() {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("[{}] >>", i + 1)).monospace().color(MUTED));
                            let r = ui.add(
                                egui::Label::new(RichText::new(&cell.input).monospace().strong())
                                    .sense(egui::Sense::click()),
                            );
                            if r.on_hover_text("click to copy into the input line").clicked() {
                                rerun = Some(cell.input.clone());
                            }
                        });
                        match &cell.output {
                            Ok(s) if s.is_empty() => {}
                            Ok(s) => {
                                ui.indent(("out", i), |ui| {
                                    ui.add(egui::Label::new(RichText::new(s).monospace().color(OK)).wrap());
                                });
                            }
                            Err(e) => {
                                ui.indent(("err", i), |ui| {
                                    ui.label(RichText::new(format!("error: {e}")).monospace().color(DANGER));
                                });
                            }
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
