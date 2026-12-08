//! Top-level application: tab bar + routing to each workspace.

use crate::tabs::{
    benchmark::BenchmarkTab, cipher_sandbox::CipherSandboxTab, elliptic::EllipticTab, emulator::EmulatorTab,
    lattice::LatticeTab, notebook::NotebookTab, number_theory::NumberTheoryTab, threat_map::ThreatMapTab,
};
use crate::widgets;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tab {
    NumberTheory,
    Notebook,
    Cipher,
    Emulator,
    Benchmark,
    Elliptic,
    Lattice,
    Threats,
}

impl Tab {
    pub const ALL: [Tab; 8] = [
        Tab::NumberTheory,
        Tab::Notebook,
        Tab::Cipher,
        Tab::Emulator,
        Tab::Benchmark,
        Tab::Elliptic,
        Tab::Lattice,
        Tab::Threats,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Tab::NumberTheory => "∑ Number Theory",
            Tab::Notebook => "» Notebook",
            Tab::Cipher => "⚙ Cipher Sandbox",
            Tab::Emulator => "▶ Emulator",
            Tab::Benchmark => "⏱ Benchmark",
            Tab::Elliptic => "∿ Elliptic Curves",
            Tab::Lattice => "⊞ Lattice Lab",
            Tab::Threats => "🛡 Threat Map",
        }
    }

    /// Parse a `--tab` command-line value.
    pub fn from_arg(s: &str) -> Option<Tab> {
        Some(match s.to_ascii_lowercase().as_str() {
            "nt" | "number" | "numbertheory" | "number-theory" => Tab::NumberTheory,
            "notebook" | "nb" => Tab::Notebook,
            "cipher" | "sandbox" => Tab::Cipher,
            "emu" | "emulator" | "vm" => Tab::Emulator,
            "bench" | "benchmark" => Tab::Benchmark,
            "ec" | "elliptic" | "curves" => Tab::Elliptic,
            "lattice" | "lwe" => Tab::Lattice,
            "threat" | "threats" | "threatmap" => Tab::Threats,
            _ => return None,
        })
    }
}

pub struct CryptoLabApp {
    pub tab: Tab,
    number_theory: NumberTheoryTab,
    notebook: NotebookTab,
    cipher: CipherSandboxTab,
    emulator: EmulatorTab,
    benchmark: BenchmarkTab,
    elliptic: EllipticTab,
    lattice: LatticeTab,
    threats: ThreatMapTab,
}

impl CryptoLabApp {
    pub fn new(cc: &eframe::CreationContext<'_>, tab: Tab) -> Self {
        cc.egui_ctx.set_visuals(egui::Visuals::dark());
        cc.egui_ctx.global_style_mut(|s| {
            s.spacing.item_spacing = egui::vec2(8.0, 6.0);
        });
        Self {
            tab,
            number_theory: NumberTheoryTab::default(),
            notebook: NotebookTab::default(),
            cipher: CipherSandboxTab::default(),
            emulator: EmulatorTab::default(),
            benchmark: BenchmarkTab::default(),
            elliptic: EllipticTab::default(),
            lattice: LatticeTab::default(),
            threats: ThreatMapTab::default(),
        }
    }
}

impl eframe::App for CryptoLabApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::Panel::top("tabs").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new("🔐 CryptoLab")
                        .size(18.0)
                        .strong()
                        .color(widgets::ACCENT),
                );
                ui.separator();
                for t in Tab::ALL {
                    ui.selectable_value(&mut self.tab, t, egui::RichText::new(t.label()).size(14.0));
                }
            });
            ui.add_space(2.0);
        });
        egui::Panel::bottom("status").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(
                        "Educational & research tool · toy constructions are EXPERIMENTAL · \
                         real protection = AES-256-GCM, SHA-3, X25519, ML-KEM, ML-DSA, SLH-DSA",
                    )
                    .small()
                    .color(widgets::MUTED),
                );
            });
        });
        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::NumberTheory => self.number_theory.ui(ui),
            Tab::Notebook => self.notebook.ui(ui),
            Tab::Cipher => self.cipher.ui(ui),
            Tab::Emulator => self.emulator.ui(ui),
            Tab::Benchmark => self.benchmark.ui(ui),
            Tab::Elliptic => self.elliptic.ui(ui),
            Tab::Lattice => self.lattice.ui(ui),
            Tab::Threats => self.threats.ui(ui),
        });
    }
}
