//! Top-level application: tab bar, status bar, About/help window, keyboard shortcuts,
//! theme, and saving/restoring the user's work between runs.

use crate::tabs::{
    benchmark::BenchmarkTab, cipher_sandbox::CipherSandboxTab, elliptic::EllipticTab, emulator::EmulatorTab,
    hash_lab::HashLabTab, lattice::LatticeTab, notebook::NotebookTab, number_theory::NumberTheoryTab,
    threat_map::ThreatMapTab,
};
use crate::widgets;
use egui::{Key, KeyboardShortcut, Modifiers, RichText};
use serde::{Deserialize, Serialize};

/// Every workspace tab, in display order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tab {
    NumberTheory,
    Notebook,
    Cipher,
    Emulator,
    HashLab,
    Benchmark,
    Elliptic,
    Lattice,
    Threats,
}

impl Tab {
    pub const ALL: [Tab; 9] = [
        Tab::NumberTheory,
        Tab::Notebook,
        Tab::Cipher,
        Tab::Emulator,
        Tab::HashLab,
        Tab::Benchmark,
        Tab::Elliptic,
        Tab::Lattice,
        Tab::Threats,
    ];

    /// Text shown on the tab button.
    pub fn label(self) -> &'static str {
        match self {
            Tab::NumberTheory => "∑ Number Theory",
            Tab::Notebook => "» Notebook",
            Tab::Cipher => "⚙ Cipher Sandbox",
            Tab::Emulator => "▶ Emulator",
            Tab::HashLab => "# Hash Lab",
            Tab::Benchmark => "⏱ Benchmark",
            Tab::Elliptic => "∿ Elliptic Curves",
            Tab::Lattice => "⊞ Lattice Lab",
            Tab::Threats => "🛡 Threat Map",
        }
    }

    /// Stable short id, used by `--tab` and in the saved state.
    pub fn id(self) -> &'static str {
        match self {
            Tab::NumberTheory => "nt",
            Tab::Notebook => "notebook",
            Tab::Cipher => "cipher",
            Tab::Emulator => "emu",
            Tab::HashLab => "hash",
            Tab::Benchmark => "bench",
            Tab::Elliptic => "ec",
            Tab::Lattice => "lattice",
            Tab::Threats => "threat",
        }
    }

    /// Parse a `--tab` command-line value (several aliases accepted).
    pub fn from_arg(s: &str) -> Option<Tab> {
        Some(match s.to_ascii_lowercase().as_str() {
            "nt" | "number" | "numbertheory" | "number-theory" => Tab::NumberTheory,
            "notebook" | "nb" => Tab::Notebook,
            "cipher" | "sandbox" => Tab::Cipher,
            "emu" | "emulator" | "vm" => Tab::Emulator,
            "hash" | "hashlab" | "hash-lab" | "password" | "passwords" => Tab::HashLab,
            "bench" | "benchmark" => Tab::Benchmark,
            "ec" | "elliptic" | "curves" => Tab::Elliptic,
            "lattice" | "lwe" => Tab::Lattice,
            "threat" | "threats" | "threatmap" => Tab::Threats,
            _ => return None,
        })
    }
}

/// What we remember between runs (stored by eframe in the OS's app-data folder).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedState {
    pub tab: String,
    pub dark: bool,
    /// Notebook command history (inputs only; outputs are recomputed).
    pub notebook_inputs: Vec<String>,
    /// Emulator (source, key hex, plaintext hex).
    pub emulator: Option<(String, String, String)>,
}

const STORAGE_KEY: &str = "cryptolab-state-v1";

/// Options decided before the window opens (from the command line / environment).
#[derive(Clone, Copy, Debug)]
pub struct Launch {
    /// Tab requested with `--tab`; overrides the saved tab.
    pub tab: Option<Tab>,
    /// Don't load saved work (`--reset`, or CRYPTOLAB_NO_PERSIST=1).
    pub fresh: bool,
    /// Save work on exit. `--reset` keeps this on, so the old saved work is overwritten with a fresh state;
    /// CRYPTOLAB_NO_PERSIST=1 turns it off (screenshots/tests never touch your saved work).
    pub persist: bool,
    /// Force a theme (`--light` / `--dark`); `None` keeps the saved or default (dark) theme.
    pub dark: Option<bool>,
}

pub struct CryptoLabApp {
    pub tab: Tab,
    pub dark: bool,
    show_about: bool,
    persist: bool,
    number_theory: NumberTheoryTab,
    notebook: NotebookTab,
    cipher: CipherSandboxTab,
    emulator: EmulatorTab,
    hash_lab: HashLabTab,
    benchmark: BenchmarkTab,
    elliptic: EllipticTab,
    lattice: LatticeTab,
    threats: ThreatMapTab,
}

/// Apply CryptoLab's look (theme + spacing) to an egui context.
pub fn apply_style(ctx: &egui::Context, dark: bool) {
    ctx.set_visuals(if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    });
    ctx.global_style_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8.0, 6.0);
    });
}

impl CryptoLabApp {
    /// Called by eframe when the window opens.
    pub fn new(cc: &eframe::CreationContext<'_>, launch: Launch) -> Self {
        let saved: Option<SavedState> = if launch.fresh {
            None
        } else {
            cc.storage.and_then(|s| eframe::get_value(s, STORAGE_KEY))
        };
        let mut app = Self::with_state(launch.tab, saved, launch.persist);
        if let Some(d) = launch.dark {
            app.dark = d;
        }
        apply_style(&cc.egui_ctx, app.dark);
        app
    }

    /// Build the app without a window (used by `new` and by the GUI tests).
    pub fn with_state(tab: Option<Tab>, saved: Option<SavedState>, persist: bool) -> Self {
        let mut app = Self {
            tab: Tab::NumberTheory,
            dark: true,
            show_about: false,
            persist,
            number_theory: NumberTheoryTab::default(),
            notebook: NotebookTab::default(),
            cipher: CipherSandboxTab::default(),
            emulator: EmulatorTab::default(),
            hash_lab: HashLabTab::default(),
            benchmark: BenchmarkTab::default(),
            elliptic: EllipticTab::default(),
            lattice: LatticeTab::default(),
            threats: ThreatMapTab::default(),
        };
        if let Some(s) = saved {
            app.dark = s.dark;
            if let Some(t) = Tab::from_arg(&s.tab) {
                app.tab = t;
            }
            if !s.notebook_inputs.is_empty() {
                app.notebook.restore(s.notebook_inputs);
            }
            if let Some((src, key, pt)) = s.emulator {
                app.emulator.restore(src, key, pt);
            }
        }
        if let Some(t) = tab {
            app.tab = t;
        }
        app
    }

    /// Snapshot of what should survive a restart.
    pub fn saved_state(&self) -> SavedState {
        SavedState {
            tab: self.tab.id().to_string(),
            dark: self.dark,
            notebook_inputs: self.notebook.persisted(),
            emulator: Some(self.emulator.persisted()),
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        // Ctrl/Cmd + 1…9 jumps to a tab; F1 opens help.
        let keys = [
            Key::Num1,
            Key::Num2,
            Key::Num3,
            Key::Num4,
            Key::Num5,
            Key::Num6,
            Key::Num7,
            Key::Num8,
            Key::Num9,
        ];
        for (key, tab) in keys.iter().zip(Tab::ALL) {
            if ctx.input_mut(|i| i.consume_shortcut(&KeyboardShortcut::new(Modifiers::COMMAND, *key))) {
                self.tab = tab;
            }
        }
        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::F1)) {
            self.show_about = !self.show_about;
        }
    }

    fn about_window(&mut self, ctx: &egui::Context) {
        let mut open = self.show_about;
        egui::Window::new("About CryptoLab")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(460.0)
            .show(ctx, |ui| {
                ui.label(RichText::new("🔐 CryptoLab").size(20.0).strong().color(widgets::ACCENT));
                ui.label(format!(
                    "Version {} · MATLAB for security & cryptography",
                    env!("CARGO_PKG_VERSION")
                ));
                ui.label(RichText::new("License: MIT OR Apache-2.0 · Rust · egui").color(widgets::MUTED));
                ui.add_space(6.0);
                widgets::experimental_banner(ui);
                ui.label(
                    "CryptoLab is an educational and research tool. Toy and user-designed constructions are for \
                     learning only. Real protection always uses standardized, vetted algorithms: AES-256-GCM, \
                     SHA-3, X25519, ML-KEM, ML-DSA, SLH-DSA, Argon2id.",
                );
                ui.add_space(6.0);
                ui.label(RichText::new("Keyboard shortcuts").strong());
                egui::Grid::new("shortcuts").striped(true).show(ui, |ui| {
                    for (i, t) in Tab::ALL.iter().enumerate() {
                        ui.label(RichText::new(format!("Ctrl+{}", i + 1)).monospace());
                        ui.label(t.label());
                        ui.end_row();
                    }
                    ui.label(RichText::new("F1").monospace());
                    ui.label("this window");
                    ui.end_row();
                });
                ui.add_space(6.0);
                ui.label(RichText::new("Command line").strong());
                widgets::mono(
                    ui,
                    "cryptolab-app --tab <nt|notebook|cipher|emu|hash|bench|ec|lattice|threat>\n\
                     cryptolab-app --reset      start fresh (erases saved work)\n\
                     cryptolab-app --light | --dark\n\
                     cryptolab-app --version | --help",
                );
                ui.hyperlink_to("Source code & documentation", env!("CARGO_PKG_REPOSITORY"));
            });
        self.show_about = open;
    }

    /// Draw the whole app into `ui` (no eframe needed — the GUI tests call this directly).
    pub fn ui_body(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        self.handle_shortcuts(&ctx);
        egui::Panel::top("tabs").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("🔐 CryptoLab").size(18.0).strong().color(widgets::ACCENT));
                ui.separator();
                for (i, t) in Tab::ALL.into_iter().enumerate() {
                    ui.selectable_value(&mut self.tab, t, RichText::new(t.label()).size(14.0))
                        .on_hover_text(format!("Ctrl+{}", i + 1));
                }
            });
            ui.add_space(2.0);
        });
        egui::Panel::bottom("status").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(
                        "Educational & research tool · toy constructions are EXPERIMENTAL · \
                         real protection = AES-256-GCM, SHA-3, X25519, ML-KEM, ML-DSA, SLH-DSA",
                    )
                    .small()
                    .color(widgets::MUTED),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("? Help / About (F1)").clicked() {
                        self.show_about = true;
                    }
                    let theme = if self.dark { "☀ Light" } else { "☾ Dark" };
                    if ui.small_button(theme).on_hover_text("switch colour theme").clicked() {
                        self.dark = !self.dark;
                        apply_style(ui.ctx(), self.dark);
                    }
                    ui.label(
                        RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                            .small()
                            .color(widgets::MUTED),
                    );
                });
            });
        });
        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::NumberTheory => self.number_theory.ui(ui),
            Tab::Notebook => self.notebook.ui(ui),
            Tab::Cipher => self.cipher.ui(ui),
            Tab::Emulator => self.emulator.ui(ui),
            Tab::HashLab => self.hash_lab.ui(ui),
            Tab::Benchmark => self.benchmark.ui(ui),
            Tab::Elliptic => self.elliptic.ui(ui),
            Tab::Lattice => self.lattice.ui(ui),
            Tab::Threats => self.threats.ui(ui),
        });
        self.about_window(&ctx);
    }
}

impl eframe::App for CryptoLabApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.ui_body(ui);
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        if self.persist {
            eframe::set_value(storage, STORAGE_KEY, &self.saved_state());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tab_ids_round_trip() {
        for t in Tab::ALL {
            assert_eq!(Tab::from_arg(t.id()), Some(t));
        }
        assert_eq!(Tab::from_arg("nope"), None);
    }

    #[test]
    fn saved_state_round_trip() {
        let mut app = CryptoLabApp::with_state(Some(Tab::Lattice), None, false);
        app.dark = false;
        let s = app.saved_state();
        assert_eq!(s.tab, "lattice");
        let back = CryptoLabApp::with_state(None, Some(s), false);
        assert_eq!(back.tab, Tab::Lattice);
        assert!(!back.dark);
    }
}
