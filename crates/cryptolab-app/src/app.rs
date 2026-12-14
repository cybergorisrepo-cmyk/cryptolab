//! Top-level application: tab bar, status bar, About/help window, keyboard shortcuts,
//! theme, and saving/restoring the user's work between runs.

use crate::tabs::{
    benchmark::BenchmarkTab, cipher_sandbox::CipherSandboxTab, elliptic::EllipticTab, emulator::EmulatorTab,
    hash_lab::HashLabTab, hippo_coins::HippoCoinsTab, lattice::LatticeTab, notebook::NotebookTab,
    number_theory::NumberTheoryTab, threat_map::ThreatMapTab,
};
use crate::widgets;
use egui::{Key, KeyboardShortcut, Modifiers, RichText};
use serde::{Deserialize, Serialize};

/// Copyright notice shown in the About window.
pub const COPYRIGHT: &str = "© 2026 KoolHippo LLC and CryptoLab contributors";

/// Where to send feedback and questions (`KoolHippo` LLC).
pub const CONTACT: &str = "koolhippollc@gmail.com";

/// Every workspace tab, in display order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tab {
    /// Modular arithmetic, primes, GCD, discrete logs, textbook RSA and Diffie–Hellman.
    NumberTheory,
    /// MATLAB-style command window over big integers.
    Notebook,
    /// Build and measure a toy SPN block cipher (EXPERIMENTAL).
    Cipher,
    /// Write ciphers in assembly for a sandboxed CPU, then attack them (EXPERIMENTAL).
    Emulator,
    /// Hash functions, birthday collisions and password storage.
    HashLab,
    /// Speed and sizes of vetted classical and post-quantum algorithms.
    Benchmark,
    /// Elliptic curves over ℝ and `F_p`, and how EC keys are formed.
    Elliptic,
    /// Lattices, basis reduction and Learning With Errors (the math under ML-KEM).
    Lattice,
    /// Ranked attacks and defense plans for everyday targets.
    Threats,
    /// Hippo Coins: mint, send and mine pretend coins on a practice blockchain, then attack it.
    HippoCoins,
}

impl Tab {
    /// All tabs in display order (also the Ctrl+1…9, 0 order).
    pub const ALL: [Tab; 10] = [
        Tab::NumberTheory,
        Tab::Notebook,
        Tab::Cipher,
        Tab::Emulator,
        Tab::HashLab,
        Tab::Benchmark,
        Tab::Elliptic,
        Tab::Lattice,
        Tab::Threats,
        Tab::HippoCoins,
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
            Tab::HippoCoins => "◎ Hippo Coins",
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
            Tab::HippoCoins => "coins",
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
            "coins" | "hippo" | "hippocoins" | "hippo-coins" | "chain" | "blockchain" => Tab::HippoCoins,
            _ => return None,
        })
    }

    /// Keyboard shortcut text for this tab ("Ctrl+1" … "Ctrl+9", then "Ctrl+0").
    pub fn shortcut(self) -> String {
        let pos = Tab::ALL.iter().position(|t| *t == self).unwrap_or(0);
        format!("Ctrl+{}", (pos + 1) % 10)
    }
}

/// What we remember between runs (stored by eframe in the OS's app-data folder).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedState {
    /// The open tab's [`Tab::id`].
    pub tab: String,
    /// Dark (`true`) or light theme.
    pub dark: bool,
    /// Notebook command history (inputs only; outputs are recomputed).
    pub notebook_inputs: Vec<String>,
    /// Emulator (source, key hex, plaintext hex).
    pub emulator: Option<(String, String, String)>,
    /// The first-run welcome screen has been seen.
    pub welcomed: bool,
}

const STORAGE_KEY: &str = "cryptolab-state-v1";

/// Options decided before the window opens (from the command line / environment).
#[derive(Clone, Copy, Debug)]
pub struct Launch {
    /// Tab requested with `--tab`; overrides the saved tab.
    pub tab: Option<Tab>,
    /// Don't load saved work (`--reset`, or `CRYPTOLAB_NO_PERSIST=1`).
    pub fresh: bool,
    /// Save work on exit. `--reset` keeps this on, so the old saved work is overwritten with a fresh state;
    /// `CRYPTOLAB_NO_PERSIST=1` turns it off (screenshots/tests never touch your saved work).
    pub persist: bool,
    /// Force a theme (`--light` / `--dark`); `None` keeps the saved or default (dark) theme.
    pub dark: Option<bool>,
}

/// The whole application: which tab is open, the theme, the dialogs, and every tab's state.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent UI flags (theme, two dialogs, first-run state, persistence), not a state machine"
)]
pub struct CryptoLabApp {
    /// The tab shown in the central panel.
    pub tab: Tab,
    /// Dark (`true`) or light theme.
    pub dark: bool,
    /// The About / help window (F1) is open.
    show_about: bool,
    /// First-run welcome screen (mission + learning paths).
    show_welcome: bool,
    /// The welcome screen has been seen (saved, so it only shows on the first run).
    welcomed: bool,
    /// Save work on exit (off for tests and `CRYPTOLAB_NO_PERSIST=1`).
    persist: bool,
    /// Brief branded splash over the first frames of a real launch (never in tests/screenshots).
    splash: Option<crate::startup::Splash>,
    /// The app icon, loaded on the first frame (tab bar and About window).
    icon: Option<egui::TextureHandle>,
    number_theory: NumberTheoryTab,
    notebook: NotebookTab,
    cipher: CipherSandboxTab,
    emulator: EmulatorTab,
    hash_lab: HashLabTab,
    benchmark: BenchmarkTab,
    elliptic: EllipticTab,
    lattice: LatticeTab,
    threats: ThreatMapTab,
    hippo_coins: HippoCoinsTab,
}

/// Apply `CryptoLab`'s look (theme + spacing) to an egui context.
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
        // CRYPTOLAB_WELCOME=1 shows the welcome screen even when it was seen (docs screenshots).
        if std::env::var("CRYPTOLAB_WELCOME").is_ok_and(|v| v == "1") {
            app.show_welcome = true;
        }
        apply_style(&cc.egui_ctx, app.dark);
        if launch.persist {
            app.splash = Some(crate::startup::Splash::new(&cc.egui_ctx));
        }
        app
    }

    /// Build the app without a window (used by `new` and by the GUI tests).
    pub fn with_state(tab: Option<Tab>, saved: Option<SavedState>, persist: bool) -> Self {
        let mut app = Self {
            tab: Tab::NumberTheory,
            dark: true,
            show_about: false,
            // Shown on the first real run; never in tests/screenshots (persist = false there).
            show_welcome: persist,
            welcomed: false,
            persist,
            splash: None,
            icon: None,
            number_theory: NumberTheoryTab::default(),
            notebook: NotebookTab::default(),
            cipher: CipherSandboxTab::default(),
            emulator: EmulatorTab::default(),
            hash_lab: HashLabTab::default(),
            benchmark: BenchmarkTab::default(),
            elliptic: EllipticTab::default(),
            lattice: LatticeTab::default(),
            threats: ThreatMapTab::default(),
            hippo_coins: HippoCoinsTab::default(),
        };
        if let Some(s) = saved {
            app.dark = s.dark;
            app.welcomed = s.welcomed;
            app.show_welcome = persist && !s.welcomed;
            if let Some(t) = Tab::from_arg(&s.tab) {
                app.tab = t;
            }
            if !s.notebook_inputs.is_empty() {
                app.notebook.restore(&s.notebook_inputs);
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
            welcomed: self.welcomed || !self.show_welcome,
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        // Ctrl/Cmd + 1…9, 0 jumps to a tab; F1 opens help.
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
            Key::Num0,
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
                ui.horizontal(|ui| {
                    if let Some(icon) = &self.icon {
                        ui.add(egui::Image::new((icon.id(), egui::vec2(64.0, 64.0))).alt_text("CryptoLab icon"));
                    }
                    ui.vertical(|ui| {
                        ui.label(RichText::new("CryptoLab").size(22.0).strong().color(widgets::ACCENT));
                        ui.label(RichText::new("by KoolHippo LLC").strong());
                        ui.label(format!(
                            "Version {} · MATLAB for security & cryptography",
                            env!("CARGO_PKG_VERSION")
                        ));
                    });
                });
                ui.label(RichText::new(COPYRIGHT).color(widgets::MUTED));
                ui.label(RichText::new(format!("Publisher: KoolHippo LLC · {CONTACT}")).color(widgets::MUTED));
                ui.label(RichText::new("License: GPL-3.0-or-later · Rust · egui").color(widgets::MUTED));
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
                    for t in Tab::ALL {
                        ui.label(RichText::new(t.shortcut()).monospace());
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
                    "cryptolab-app --tab <nt|notebook|cipher|emu|hash|bench|ec|lattice|threat|coins>\n\
                     cryptolab-app --reset      start fresh (erases saved work)\n\
                     cryptolab-app --light | --dark\n\
                     cryptolab-app --version | --help",
                );
                ui.horizontal(|ui| {
                    ui.hyperlink_to("Source code & documentation", env!("CARGO_PKG_REPOSITORY"));
                    if ui.button("Show welcome screen").clicked() {
                        self.show_welcome = true;
                    }
                });
            });
        self.show_about = open;
    }

    /// First-run welcome: the mission, the one safety rule, and three learning paths.
    fn welcome_window(&mut self, ctx: &egui::Context) {
        if !self.show_welcome {
            return;
        }
        let docs = format!("{}/blob/main/docs", env!("CARGO_PKG_REPOSITORY"));
        let mut open = true;
        let mut go_to: Option<Tab> = None;
        let icon = self.icon.as_ref().map(egui::TextureHandle::id);
        egui::Window::new("Welcome to CryptoLab")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(660.0)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if let Some(id) = icon {
                        ui.add(egui::Image::new((id, egui::vec2(56.0, 56.0))).alt_text("CryptoLab icon"));
                    }
                    ui.vertical(|ui| {
                        ui.label(RichText::new("CryptoLab").size(24.0).strong().color(widgets::ACCENT));
                        ui.label(RichText::new("by KoolHippo LLC").strong());
                    });
                });
                ui.label(
                    RichText::new(
                        "An open workbench where people learn, design and attack cryptography — so we can defend \
                         our infrastructure against AI-accelerated attacks.",
                    )
                    .size(15.0),
                );
                ui.add_space(6.0);
                widgets::experimental_banner(ui);
                ui.label(
                    RichText::new(
                        "Anything you design here is a learning exercise. Real systems use vetted standards: \
                         AES-256-GCM, Argon2id, X25519 + ML-KEM, ML-DSA, passkeys.",
                    )
                    .color(widgets::MUTED),
                );
                ui.add_space(8.0);
                ui.label(RichText::new("Where do you want to start?").strong().size(16.0));
                let paths: [(&str, &str, Tab, &str); 3] = [
                    (
                        "I'm new to cryptography",
                        "Follow textbook RSA and Diffie–Hellman step by step, watch Eve break the small versions, \
                         then explore in the Notebook.",
                        Tab::NumberTheory,
                        "Start with RSA →",
                    ),
                    (
                        "I want to design & attack",
                        "Write your own cipher in the Emulator, then attack it: test bench, Break-it, and an AI \
                         attack. Can you pass challenge 5, \"Beat the AI\"?",
                        Tab::Emulator,
                        "Open the Emulator →",
                    ),
                    (
                        "I defend real systems",
                        "Pick a bank, shop, laptop, phone, email or AI agents and get a ranked defense plan; then \
                         see why passwords need Argon2id in the Hash Lab.",
                        Tab::Threats,
                        "Open the Threat Map →",
                    ),
                ];
                for (title, text, tab, button) in paths {
                    widgets::card(ui)
                        .stroke(egui::Stroke::new(
                            1.0,
                            ui.visuals().widgets.noninteractive.bg_stroke.color,
                        ))
                        .corner_radius(8.0)
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.set_width(ui.available_width() - 170.0);
                                    ui.label(RichText::new(title).strong().color(widgets::ACCENT));
                                    ui.label(text);
                                });
                                if ui.button(RichText::new(button).strong()).clicked() {
                                    go_to = Some(tab);
                                }
                            });
                        });
                    ui.add_space(4.0);
                }
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Read:").color(widgets::MUTED));
                    ui.hyperlink_to("User guide", format!("{docs}/USER_GUIDE.md"));
                    ui.hyperlink_to("Best practices", format!("{docs}/BEST_PRACTICES.md"));
                    ui.hyperlink_to("Real-world code", format!("{docs}/EXAMPLES.md"));
                    ui.hyperlink_to("Mission", format!("{docs}/MISSION.md"));
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("Just explore").clicked() {
                        go_to = Some(self.tab);
                    }
                    ui.label(
                        RichText::new("Shortcuts: Ctrl+1…0 switch tabs · F1 help · reopen this from Help")
                            .small()
                            .color(widgets::MUTED),
                    );
                });
            });
        if let Some(t) = go_to {
            self.tab = t;
            open = false;
        }
        if !open {
            self.show_welcome = false;
            self.welcomed = true;
        }
    }

    /// Draw the whole app into `ui` (no eframe needed — the GUI tests call this directly).
    pub fn ui_body(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        if self.icon.is_none() {
            self.icon = crate::startup::load_icon(&ctx);
        }
        self.handle_shortcuts(&ctx);
        egui::Panel::top("tabs").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if let Some(icon) = &self.icon {
                    ui.add(egui::Image::new((icon.id(), egui::vec2(26.0, 26.0))).alt_text("CryptoLab icon"));
                }
                ui.label(RichText::new("CryptoLab").size(18.0).strong().color(widgets::ACCENT));
                ui.separator();
                for t in Tab::ALL {
                    ui.selectable_value(&mut self.tab, t, RichText::new(t.label()).size(14.0))
                        .on_hover_text(t.shortcut());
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
            Tab::HippoCoins => self.hippo_coins.ui(ui),
        });
        self.about_window(&ctx);
        self.welcome_window(&ctx);
        if self.splash.as_mut().is_some_and(|s| !s.paint(&ctx)) {
            self.splash = None;
        }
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
    fn shortcuts_cover_every_tab() {
        assert_eq!(Tab::NumberTheory.shortcut(), "Ctrl+1");
        assert_eq!(Tab::Threats.shortcut(), "Ctrl+9");
        assert_eq!(Tab::HippoCoins.shortcut(), "Ctrl+0");
    }

    #[test]
    fn welcome_shows_once_and_never_in_tests() {
        // Tests and screenshots (persist = false) never see it.
        assert!(!CryptoLabApp::with_state(None, None, false).show_welcome);
        // First real run: shown; after it was seen, it stays closed.
        let first = CryptoLabApp::with_state(None, None, true);
        assert!(first.show_welcome);
        let seen = SavedState {
            welcomed: true,
            ..first.saved_state()
        };
        assert!(!CryptoLabApp::with_state(None, Some(seen), true).show_welcome);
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
