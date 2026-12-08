//! Cipher Sandbox — build a toy SPN block cipher from building blocks and measure it.
//!
//! EXPERIMENTAL — educational only, not for production. The point of this tab is to *see*
//! why S-boxes, permutations and rounds matter, and to compare against vetted AES-256-GCM.
//!
//! Heavy analysis runs on a background thread (std::thread + mpsc channel) so the UI never freezes.

use std::sync::mpsc;

use cryptolab_core::cipher::{
    self, ALPHA, Avalanche, BlockSize, CipherConfig, Layer, PermChoice, SandboxReport, SboxChoice, TestResult,
    VettedReport,
};
use egui::{Color32, RichText, Ui};
use egui_plot::{Bar, BarChart, Legend, Line, Plot};

use crate::widgets::{self, ACCENT, DANGER, MUTED, OK, WARN};

/// English demo text: plain text has a very skewed byte distribution, which is exactly what a
/// cipher must hide.
const DEMO_TEXT: &str = "Attack at dawn. The quick brown fox jumps over the lazy dog. \
Cryptography is the practice of secure communication in the presence of adversaries. \
A block cipher should behave like a random permutation: flipping a single plaintext bit \
should flip about half of the ciphertext bits. Never roll your own crypto for real data; \
use vetted standards such as AES-256-GCM. Attack at dawn. Attack at dawn. Attack at dawn.";

/// What the background thread sends back.
type JobResult = Result<(SandboxReport, Option<VettedReport>), String>;

/// S-box options shown in the combo box (index into this list).
const SBOX_KINDS: [&str; 4] = [
    "PRESENT (strong)",
    "Identity (none)",
    "Linear / affine (weak)",
    "Custom (16 hex values)",
];
const PERM_KINDS: [&str; 3] = ["PRESENT-style", "Identity (none)", "Random (seeded)"];

pub struct CipherSandboxTab {
    // ---- configuration (as edited in the UI) ----
    block: BlockSize,
    rounds: usize,
    /// All five layers in the user's order, each with an "enabled" flag.
    layers: Vec<(Layer, bool)>,
    sbox_kind: usize,
    custom_sbox: String,
    perm_kind: usize,
    perm_seed: u64,
    rotate_bits: u32,
    key_hex: String,
    plaintext: String,
    samples: usize,
    auto_run: bool,

    // ---- results ----
    report: Option<SandboxReport>,
    /// AES-256-GCM comparison: computed once (it doesn't depend on the toy config).
    vetted: Option<VettedReport>,
    /// Bytes of plaintext the vetted report was computed for.
    vetted_for: String,
    error: Option<String>,
    rx: Option<mpsc::Receiver<JobResult>>,
    /// Config changed while a job was running → rerun when it finishes.
    dirty: bool,
}

impl Default for CipherSandboxTab {
    fn default() -> Self {
        Self {
            block: BlockSize::B64,
            rounds: 8,
            layers: vec![
                (Layer::AddKey, true),
                (Layer::Sbox, true),
                (Layer::Permute, true),
                (Layer::AddMod, false),
                (Layer::Rotate, false),
            ],
            sbox_kind: 0,
            custom_sbox: "C 5 6 B 9 0 A D 3 E F 8 4 7 1 2".into(),
            perm_kind: 0,
            perm_seed: 2024,
            rotate_bits: 7,
            key_hex: "0123456789abcdef fedcba9876543210".into(),
            plaintext: DEMO_TEXT.into(),
            samples: 128,
            auto_run: true,
            report: None,
            vetted: None,
            vetted_for: String::new(),
            error: None,
            rx: None,
            dirty: true, // → the demo is computed on first open
        }
    }
}

impl CipherSandboxTab {
    /// Turn the UI fields into a validated [`CipherConfig`].
    fn build_config(&self) -> Result<CipherConfig, String> {
        let sbox = match self.sbox_kind {
            0 => SboxChoice::Present,
            1 => SboxChoice::Identity,
            2 => SboxChoice::Linear,
            _ => SboxChoice::Custom(cipher::parse_sbox(&self.custom_sbox).map_err(|e| format!("custom S-box: {e}"))?),
        };
        let perm = match self.perm_kind {
            0 => PermChoice::Present,
            1 => PermChoice::Identity,
            _ => PermChoice::Random(self.perm_seed),
        };
        Ok(CipherConfig {
            block: self.block,
            rounds: self.rounds,
            layers: self.layers.iter().filter(|(_, on)| *on).map(|(l, _)| *l).collect(),
            sbox,
            perm,
            rotate_bits: self.rotate_bits,
            key: cipher::parse_hex_key(&self.key_hex).map_err(|e| format!("key: {e}"))?,
        })
    }

    /// Start the analysis on a background thread.
    fn start_job(&mut self) {
        self.dirty = false;
        let cfg = match self.build_config() {
            Ok(c) => c,
            Err(e) => {
                self.error = Some(e);
                return;
            }
        };
        let text = self.plaintext.clone();
        let samples = self.samples;
        // Only recompute AES when the plaintext changed.
        let need_vetted = self.vetted.is_none() || self.vetted_for != text;
        self.vetted_for = text.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let res = cipher::analyze(&cfg, text.as_bytes(), samples).and_then(|r| {
                let v = if need_vetted {
                    Some(cipher::analyze_vetted(text.as_bytes(), 32)?)
                } else {
                    None
                };
                Ok((r, v))
            });
            // If the tab was dropped the receiver is gone; ignoring the error is fine.
            let _ = tx.send(res);
        });
        self.rx = Some(rx);
    }

    /// Check whether the background job finished.
    fn poll_job(&mut self, ui: &Ui) {
        if let Some(rx) = &self.rx {
            match rx.try_recv() {
                Ok(Ok((r, v))) => {
                    self.report = Some(r);
                    if v.is_some() {
                        self.vetted = v;
                    }
                    self.error = None;
                    self.rx = None;
                }
                Ok(Err(e)) => {
                    self.error = Some(e);
                    self.rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => ui.ctx().request_repaint(),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error = Some("analysis thread stopped unexpectedly".into());
                    self.rx = None;
                }
            }
        }
        if self.rx.is_none() && self.dirty {
            self.start_job();
        }
    }

    fn apply_preset(&mut self, preset: usize) {
        let d = Self::default();
        self.block = BlockSize::B64;
        self.layers = d.layers;
        self.rotate_bits = 7;
        self.perm_kind = 0;
        self.sbox_kind = 0;
        self.rounds = 8;
        match preset {
            1 => self.sbox_kind = 2,
            2 => self.rounds = 2,
            3 => {
                self.sbox_kind = 1;
                self.perm_kind = 1;
            }
            4 => {
                // ARX-flavoured: add, rotate, xor — no S-box at all
                self.layers = vec![
                    (Layer::AddMod, true),
                    (Layer::Rotate, true),
                    (Layer::AddKey, true),
                    (Layer::Sbox, false),
                    (Layer::Permute, false),
                ];
            }
            _ => {}
        }
        self.dirty = true;
    }

    pub fn ui(&mut self, ui: &mut Ui) {
        self.poll_job(ui);
        widgets::experimental_banner(ui);
        ui.add_space(4.0);

        egui::Panel::left("cipher_cfg")
            .resizable(false)
            .exact_size(300.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("cipher_cfg_scroll")
                    .show(ui, |ui| {
                        self.config_panel(ui);
                    });
            });
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().id_salt("cipher_results").show(ui, |ui| {
                self.results(ui);
            });
        });
    }

    // -----------------------------------------------------------------------------------------
    // Left: configuration
    // -----------------------------------------------------------------------------------------

    fn config_panel(&mut self, ui: &mut Ui) {
        let mut changed = false;
        ui.label(RichText::new("Cipher Sandbox").size(20.0).strong().color(ACCENT));
        ui.label(RichText::new("Design a toy SPN, then measure it").color(MUTED));

        ui.horizontal_wrapped(|ui| {
            ui.label("Presets:");
            for (i, name) in ["Strong", "Linear S-box", "2 rounds", "No S/P", "ARX"]
                .iter()
                .enumerate()
            {
                if ui.small_button(*name).clicked() {
                    self.apply_preset(i);
                }
            }
        });
        ui.separator();

        ui.horizontal(|ui| {
            ui.label("Block:");
            changed |= ui.radio_value(&mut self.block, BlockSize::B64, "64-bit").changed();
            changed |= ui.radio_value(&mut self.block, BlockSize::B16, "16-bit").changed();
        });
        changed |= ui
            .add(egui::Slider::new(&mut self.rounds, 1..=16).text("rounds"))
            .changed();

        widgets::section(ui, "Round layers (in order)");
        let mut swap: Option<(usize, usize)> = None;
        let n = self.layers.len();
        for i in 0..n {
            ui.horizontal(|ui| {
                if ui.add_enabled(i > 0, egui::Button::new("▲").small()).clicked() {
                    swap = Some((i, i - 1));
                }
                if ui.add_enabled(i + 1 < n, egui::Button::new("▼").small()).clicked() {
                    swap = Some((i, i + 1));
                }
                let (layer, on) = &mut self.layers[i];
                changed |= ui.checkbox(on, layer.label()).changed();
            });
        }
        if let Some((a, b)) = swap {
            self.layers.swap(a, b);
            changed = true;
        }
        ui.label(
            RichText::new("+ final whitening XOR after the last round")
                .small()
                .color(MUTED),
        );

        widgets::section(ui, "S-box (4-bit)");
        egui::ComboBox::from_label("S-box")
            .width(220.0)
            .selected_text(SBOX_KINDS[self.sbox_kind])
            .show_ui(ui, |ui| {
                for (i, k) in SBOX_KINDS.iter().enumerate() {
                    changed |= ui.selectable_value(&mut self.sbox_kind, i, *k).changed();
                }
            });
        if self.sbox_kind == 3 {
            changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.custom_sbox)
                        .hint_text("custom S-box: 16 hex digits")
                        .desired_width(260.0)
                        .font(egui::TextStyle::Monospace),
                )
                .changed();
        }
        // Quick S-box verdict for the current choice.
        if let Ok(cfg) = self.build_config() {
            let t = cfg.sbox.table();
            let a = cipher::analyze_sbox(&t);
            widgets::mono(ui, &t.iter().map(|v| format!("{v:X}")).collect::<Vec<_>>().join(" "));
            let col = if a.nonlinearity >= 4 && a.differential_uniformity <= 4 {
                OK
            } else {
                DANGER
            };
            ui.label(
                RichText::new(format!(
                    "diff. uniformity {} (best 4) · nonlinearity {} (best 4)",
                    a.differential_uniformity, a.nonlinearity
                ))
                .small()
                .color(col),
            );
        }

        widgets::section(ui, "Bit permutation");
        egui::ComboBox::from_label("permutation")
            .width(180.0)
            .selected_text(PERM_KINDS[self.perm_kind])
            .show_ui(ui, |ui| {
                for (i, k) in PERM_KINDS.iter().enumerate() {
                    changed |= ui.selectable_value(&mut self.perm_kind, i, *k).changed();
                }
            });
        if self.perm_kind == 2 {
            ui.horizontal(|ui| {
                ui.label("seed");
                changed |= ui.add(egui::DragValue::new(&mut self.perm_seed)).changed();
            });
        }
        if self.layers.iter().any(|(l, on)| *l == Layer::Rotate && *on) {
            changed |= ui
                .add(egui::Slider::new(&mut self.rotate_bits, 1..=15).text("rotate bits"))
                .changed();
        }

        widgets::section(ui, "Key & data");
        changed |= widgets::field(ui, "Key (hex, ≤128 bits)", &mut self.key_hex, 255.0).changed();
        let pt_label = ui.label("Plaintext (for frequency analysis)").id;
        changed |= ui
            .add(
                egui::TextEdit::multiline(&mut self.plaintext)
                    .desired_rows(3)
                    .desired_width(255.0),
            )
            .labelled_by(pt_label)
            .changed();
        changed |= ui
            .add(egui::Slider::new(&mut self.samples, 16..=512).text("avalanche samples"))
            .changed();

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let running = self.rx.is_some();
            if ui.add_enabled(!running, egui::Button::new("▶ Run analysis")).clicked() {
                self.dirty = true;
            }
            ui.checkbox(&mut self.auto_run, "auto");
            if running {
                ui.spinner();
            }
        });
        if changed && self.auto_run {
            self.dirty = true;
        }
        if let Err(e) = self.build_config() {
            widgets::error(ui, &e);
        }
        if let Some(r) = &self.report {
            ui.add_space(4.0);
            ui.label(RichText::new("Round keys (first 4)").small().color(MUTED));
            let digits = (self.block.bits() / 4) as usize;
            for (i, k) in r.round_keys.iter().take(4).enumerate() {
                widgets::mono(ui, &format!("k{i} = {k:0digits$x}"));
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Right: results
    // -----------------------------------------------------------------------------------------

    fn results(&mut self, ui: &mut Ui) {
        if let Some(e) = &self.error {
            widgets::error(ui, e);
        }
        let Some(r) = &self.report else {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Computing demo analysis…");
            });
            return;
        };
        let vetted = self.vetted.as_ref();
        let av = &r.avalanche;

        // ---- summary cards ----
        ui.horizontal_wrapped(|ui| {
            let good_av = (av.mean_fraction - 0.5).abs() < 0.02;
            stat_card(
                ui,
                "Avalanche",
                &format!("{:.1}%", av.mean_fraction * 100.0),
                "ideal 50%",
                good_av,
            );
            stat_card(
                ui,
                "Worst SAC cell",
                &format!("±{:.2}", av.sac_max_dev),
                "ideal ≈ 0",
                av.sac_max_dev < 0.2,
            );
            let s = &r.sbox;
            stat_card(
                ui,
                "S-box DU / NL",
                &format!("{} / {}", s.differential_uniformity, s.nonlinearity),
                "best 4 / 4",
                s.differential_uniformity <= 4 && s.nonlinearity >= 4,
            );
            let passed = r.keystream_tests.iter().filter(|t| t.pass).count();
            stat_card(
                ui,
                "CTR stat. tests",
                &format!("{passed}/{}", r.keystream_tests.len()),
                "p ≥ 0.01",
                passed == r.keystream_tests.len(),
            );
            stat_card(
                ui,
                "Decrypt(Encrypt)",
                if r.roundtrip_ok { "✔ OK" } else { "✖ FAIL" },
                "inverse check",
                r.roundtrip_ok,
            );
        });
        ui.label(
            RichText::new(format!("ECB ciphertext (first blocks): {}", r.first_ct_hex))
                .monospace()
                .small()
                .color(MUTED),
        );

        // ---- row 1: avalanche per round + bit-difference histogram ----
        let h = 190.0;
        ui.columns(2, |cols| {
            cols[0].label(RichText::new("Avalanche per round").strong());
            per_round_plot(&mut cols[0], av, h);
            cols[1].label(RichText::new("Bit-difference histogram (1-bit input flip)").strong());
            hist_plot(&mut cols[1], av, h);
        });

        // ---- row 2: tests table + heatmap ----
        ui.add_space(6.0);
        ui.columns(2, |cols| {
            cols[0].label(RichText::new("Statistical tests on 2^16-byte CTR keystream").strong());
            test_table(&mut cols[0], r, vetted);
            cols[1].label(RichText::new("Avalanche matrix: P(out bit j flips | in bit i flips)").strong());
            heatmap(&mut cols[1], av);
        });
        ui.add_space(4.0);
        widgets::note(
            ui,
            "⚠ Passing statistical tests does NOT make a cipher secure. Many broken ciphers look perfectly random \
             to these tests — security comes from resisting differential, linear, algebraic and side-channel \
             attacks, proven by years of public cryptanalysis. For real data use AES-256-GCM.",
        );

        // ---- row 3: frequency analysis + S-box DDT ----
        ui.add_space(6.0);
        ui.columns(2, |cols| {
            cols[0].label(RichText::new("Byte frequency: plaintext vs ciphertext").strong());
            freq_plot(&mut cols[0], r, vetted, h);
            cols[0].label(
                RichText::new(format!(
                    "entropy (bits/byte): plaintext {:.2} · toy ECB {:.2}{}",
                    r.plain_entropy,
                    r.cipher_entropy,
                    vetted
                        .map(|v| format!(" · AES-GCM {:.2}", v.cipher_entropy))
                        .unwrap_or_default()
                ))
                .small()
                .color(MUTED),
            );
            cols[1].label(RichText::new("S-box difference distribution table (DDT)").strong());
            ddt_grid(&mut cols[1], &r.sbox);
        });
        ui.add_space(4.0);
        widgets::note(
            ui,
            "Why the linear S-box is weak: S(a⊕b) = S(a)⊕S(b)⊕c, so each input difference maps to exactly one \
             output difference (DDT entry 16) and every output bit is an XOR of input bits (nonlinearity 0). \
             The whole cipher becomes a linear system over GF(2): a few known plaintexts reveal the key by \
             Gaussian elimination — even though avalanche and randomness tests can still look fine!",
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Drawing helpers
// ---------------------------------------------------------------------------------------------

fn pass_color(pass: bool) -> Color32 {
    if pass { OK } else { DANGER }
}

fn stat_card(ui: &mut Ui, title: &str, value: &str, hint: &str, good: bool) {
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(egui::Stroke::new(1.0, pass_color(good).gamma_multiply(0.6)))
        .corner_radius(6.0)
        .inner_margin(6.0)
        .show(ui, |ui| {
            ui.set_min_width(128.0);
            ui.vertical(|ui| {
                ui.label(RichText::new(title).small().color(MUTED));
                ui.label(RichText::new(value).size(18.0).strong().color(pass_color(good)));
                ui.label(RichText::new(hint).small().color(MUTED));
            });
        });
}

fn per_round_plot(ui: &mut Ui, av: &Avalanche, h: f32) {
    let pts: Vec<[f64; 2]> = av
        .per_round
        .iter()
        .enumerate()
        .map(|(i, &f)| [i as f64, f * 100.0])
        .collect();
    let rounds = av.per_round.len().saturating_sub(1) as f64;
    Plot::new("cipher_per_round")
        .height(h)
        .legend(Legend::default())
        .include_y(0.0)
        .include_y(60.0)
        .x_axis_label("round")
        .y_axis_label("% bits changed")
        .allow_scroll(false)
        .show(ui, |p| {
            p.line(
                Line::new("ideal 50%", vec![[0.0, 50.0], [rounds.max(1.0), 50.0]])
                    .color(OK.gamma_multiply(0.7))
                    .style(egui_plot::LineStyle::dashed_loose()),
            );
            p.line(Line::new("toy cipher", pts.clone()).color(ACCENT).width(2.0));
            p.points(egui_plot::Points::new("toy cipher", pts).color(ACCENT).radius(3.0));
        });
}

fn hist_plot(ui: &mut Ui, av: &Avalanche, h: f32) {
    let total: u64 = av.hist.iter().sum::<u64>().max(1);
    let bars: Vec<Bar> = av
        .hist
        .iter()
        .enumerate()
        .map(|(w, &c)| Bar::new(w as f64, c as f64 / total as f64).width(0.9))
        .collect();
    let ideal: Vec<[f64; 2]> = cipher::binomial_half(av.bits)
        .iter()
        .enumerate()
        .map(|(k, &p)| [k as f64, p])
        .collect();
    Plot::new("cipher_hist")
        .height(h)
        .legend(Legend::default())
        .x_axis_label("# output bits changed")
        .allow_scroll(false)
        .show(ui, |p| {
            p.bar_chart(BarChart::new("toy cipher", bars).color(WARN));
            p.line(Line::new("ideal Binomial(n, ½)", ideal).color(OK).width(2.0));
        });
}

fn freq_plot(ui: &mut Ui, r: &SandboxReport, vetted: Option<&VettedReport>, h: f32) {
    let norm = |hist: &[u64]| -> Vec<f64> {
        let t = hist.iter().sum::<u64>().max(1) as f64;
        hist.iter().map(|&c| c as f64 / t * 100.0).collect()
    };
    let plain: Vec<Bar> = norm(&r.plain_hist)
        .iter()
        .enumerate()
        .map(|(i, &v)| Bar::new(i as f64, v).width(1.0))
        .collect();
    let toy: Vec<[f64; 2]> = norm(&r.cipher_hist)
        .iter()
        .enumerate()
        .map(|(i, &v)| [i as f64, v])
        .collect();
    Plot::new("cipher_freq")
        .height(h)
        .legend(Legend::default())
        .x_axis_label("byte value")
        .y_axis_label("% of bytes")
        .allow_scroll(false)
        .show(ui, |p| {
            p.bar_chart(BarChart::new("plaintext", plain).color(MUTED));
            p.line(Line::new("toy ciphertext (ECB)", toy).color(WARN).width(1.5));
            if let Some(v) = vetted {
                let aes: Vec<[f64; 2]> = norm(&v.cipher_hist)
                    .iter()
                    .enumerate()
                    .map(|(i, &v)| [i as f64, v])
                    .collect();
                p.line(Line::new("AES-256-GCM ciphertext", aes).color(OK).width(1.0));
            }
        });
}

fn test_row(ui: &mut Ui, toy: &TestResult, aes: Option<&TestResult>) {
    ui.label(toy.name);
    ui.label(RichText::new(format!("{:.4}", toy.p_value)).monospace());
    ui.label(
        RichText::new(if toy.pass { "PASS" } else { "FAIL" })
            .strong()
            .color(pass_color(toy.pass)),
    );
    match aes {
        Some(a) => {
            ui.label(RichText::new(format!("{:.4}", a.p_value)).monospace());
            ui.label(
                RichText::new(if a.pass { "PASS" } else { "FAIL" })
                    .strong()
                    .color(pass_color(a.pass)),
            );
        }
        None => {
            ui.label("…");
            ui.label("");
        }
    }
    ui.end_row();
}

fn test_table(ui: &mut Ui, r: &SandboxReport, vetted: Option<&VettedReport>) {
    widgets::vetted_badge(ui, "Comparison: AES-256-GCM (NIST-standard, vetted)");
    egui::Grid::new("cipher_tests")
        .striped(true)
        .num_columns(5)
        .show(ui, |ui| {
            ui.label(RichText::new("Test").strong());
            ui.label(RichText::new("toy p").strong());
            ui.label(RichText::new("toy").strong());
            ui.label(RichText::new("AES p").strong());
            ui.label(RichText::new("AES").strong());
            ui.end_row();
            for (i, t) in r.keystream_tests.iter().enumerate() {
                test_row(ui, t, vetted.and_then(|v| v.keystream_tests.get(i)));
            }
            // Avalanche comparison row (not a p-value: mean fraction of flipped bits).
            let toy_ok = (r.avalanche.mean_fraction - 0.5).abs() < 0.02;
            ui.label("Avalanche (ideal 50%)");
            ui.label(RichText::new(format!("{:.1}%", r.avalanche.mean_fraction * 100.0)).monospace());
            ui.label(
                RichText::new(if toy_ok { "PASS" } else { "FAIL" })
                    .strong()
                    .color(pass_color(toy_ok)),
            );
            if let Some(v) = vetted {
                let ok = (v.aes_avalanche - 0.5).abs() < 0.02;
                ui.label(RichText::new(format!("{:.1}%", v.aes_avalanche * 100.0)).monospace());
                ui.label(
                    RichText::new(if ok { "PASS" } else { "FAIL" })
                        .strong()
                        .color(pass_color(ok)),
                );
            }
            ui.end_row();
            ui.label("Keystream entropy");
            ui.label(RichText::new(format!("{:.4}", r.keystream_entropy)).monospace());
            ui.label("bits/B");
            if let Some(v) = vetted {
                ui.label(RichText::new(format!("{:.4}", v.keystream_entropy)).monospace());
                ui.label("bits/B");
            }
            ui.end_row();
        });
    ui.label(
        RichText::new(format!("PASS = p-value ≥ {ALPHA} (NIST SP 800-22 convention)"))
            .small()
            .color(MUTED),
    );
}

/// Colour for a probability: blue (never flips) → dark grey (0.5, ideal) → orange (always flips).
fn prob_color(p: f64) -> Color32 {
    let mid = Color32::from_rgb(0x2a, 0x2f, 0x38);
    let lo = Color32::from_rgb(0x1e, 0x60, 0xc8);
    let hi = Color32::from_rgb(0xff, 0x8a, 0x30);
    let t = ((p - 0.5).abs() * 2.0).clamp(0.0, 1.0) as f32;
    let target = if p < 0.5 { lo } else { hi };
    mid.lerp_to_gamma(target, t)
}

fn heatmap(ui: &mut Ui, av: &Avalanche) {
    let n = av.bits.max(1);
    let side = 200.0_f32.min(ui.available_width() - 70.0).max(64.0);
    let cell = side / n as f32;
    ui.horizontal(|ui| {
        let (resp, painter) = ui.allocate_painter(egui::vec2(side, side), egui::Sense::hover());
        let origin = resp.rect.min;
        for (i, row) in av.matrix.iter().enumerate() {
            for (j, &p) in row.iter().enumerate() {
                let r = egui::Rect::from_min_size(
                    origin + egui::vec2(j as f32 * cell, i as f32 * cell),
                    egui::vec2(cell + 0.3, cell + 0.3),
                );
                painter.rect_filled(r, 0.0, prob_color(p));
            }
        }
        if let Some(pos) = resp.hover_pos() {
            let j = ((pos.x - origin.x) / cell) as usize;
            let i = ((pos.y - origin.y) / cell) as usize;
            if let Some(p) = av.matrix.get(i).and_then(|row| row.get(j)) {
                resp.on_hover_text(format!("in bit {i} → out bit {j}: {:.2}", p));
            }
        }
        ui.vertical(|ui| {
            for (p, label) in [
                (0.0, "0.0 never"),
                (0.25, "0.25"),
                (0.5, "0.5 ideal"),
                (0.75, "0.75"),
                (1.0, "1.0 always"),
            ] {
                ui.horizontal(|ui| {
                    let (r, painter) = ui.allocate_painter(egui::vec2(12.0, 12.0), egui::Sense::hover());
                    painter.rect_filled(r.rect, 2.0, prob_color(p));
                    ui.label(RichText::new(label).small());
                });
            }
            ui.label(RichText::new("rows: input bit\ncols: output bit").small().color(MUTED));
        });
    });
}

fn ddt_grid(ui: &mut Ui, s: &cipher::SboxAnalysis) {
    let cell = 13.0_f32;
    let (resp, painter) = ui.allocate_painter(egui::vec2(16.0 * cell, 16.0 * cell), egui::Sense::hover());
    let origin = resp.rect.min;
    for (din, row) in s.ddt.iter().enumerate() {
        for (dout, &v) in row.iter().enumerate() {
            let r = egui::Rect::from_min_size(
                origin + egui::vec2(dout as f32 * cell, din as f32 * cell),
                egui::vec2(cell - 1.0, cell - 1.0),
            );
            let t = v as f32 / 16.0;
            let col = if din == 0 {
                Color32::from_gray(60)
            } else if v == 0 {
                Color32::from_rgb(0x22, 0x26, 0x2e)
            } else {
                Color32::from_rgb(0x30, 0x50, 0x70).lerp_to_gamma(DANGER, t)
            };
            painter.rect_filled(r, 1.0, col);
        }
    }
    if let Some(pos) = resp.hover_pos() {
        let dout = ((pos.x - origin.x) / cell) as usize;
        let din = ((pos.y - origin.y) / cell) as usize;
        if din < 16 && dout < 16 {
            resp.on_hover_text(format!(
                "Δin {din:X} → Δout {dout:X}: {} of 16 inputs",
                s.ddt[din][dout]
            ));
        }
    }
    ui.label(
        RichText::new(format!(
            "max entry (Δin≠0) = {} → best differential holds with prob {}/16. Max linear bias {}/8.",
            s.differential_uniformity, s.differential_uniformity, s.max_linear_bias
        ))
        .small()
        .color(MUTED),
    );
}
