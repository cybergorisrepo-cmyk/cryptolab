//! Lattice Lab (post-quantum) — the hard problems under ML-KEM.
//!
//! * **Lattice geometry** — the same lattice from a good and a bad basis, and why the closest-vector
//!   problem (CVP) is easy with one and hard with the other.
//! * **Basis reduction & CVP** — reduction steps turning a bad basis back into a good one.
//! * **LWE playground** — a toy Learning-With-Errors scheme: noise makes decryption occasionally
//!   fail, and removing it makes the secret fall to plain linear algebra.
//! * **Why it's quantum-resistant** — why Shor's algorithm does not apply, with ML-KEM parameters.
//!
//! All the math lives in `cryptolab_core::lattice`; this file only draws it.

use cryptolab_core::lattice::{
    self as lat, AttackResult, Basis2, DecryptTrace, DecryptionSample, LweCiphertext, LweKey, LweParams, ML_KEM_PARAMS,
    V2,
};
use egui::{Color32, RichText, Ui};
use egui_plot::{
    Arrows, Bar, BarChart, Corner, Legend, Line, LineStyle, MarkerShape, Plot, PlotPoints, Points, Polygon, VLine,
};

use crate::widgets::{self, ACCENT, DANGER, MUTED, OK, WARN};

/// Colours used consistently across all plots.
const GOOD: Color32 = OK;
const BAD: Color32 = DANGER;
const TRUTH: Color32 = Color32::from_rgb(0xff, 0xd5, 0x4f);
const BIT1: Color32 = Color32::from_rgb(0x7e, 0x57, 0xc2);

/// Which sub-page of the Lattice Lab is visible.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Geometry,
    Reduction,
    Lwe,
    Why,
}

/// Primes offered for the LWE modulus q (prime so Gaussian elimination mod q works).
const Q_CHOICES: [i64; 6] = [97, 257, 769, 1153, 3329, 7681];

/// State of the Lattice Lab: the 2D basis, reduction step and the toy LWE key and results.
pub struct LatticeTab {
    mode: Mode,

    // ---- lattice geometry ----
    /// The "good" basis vectors, editable with sliders.
    b1: [f64; 2],
    b2: [f64; 2],
    /// Scramble factor k: bad basis = good basis × [[k, k-1], [k+1, k]].
    scramble: i64,
    /// Target point for the closest-vector problem.
    target: [f64; 2],
    show_cells: bool,

    // ---- reduction ----
    /// Which reduction step is shown (0 = the starting bad basis).
    step: usize,

    // ---- LWE ----
    params: LweParams,
    seed: u64,
    rng: lat::LabRng,
    key: LweKey,
    /// Last single-bit encryption: (sent bit, ciphertext, decryption trace).
    last: Option<(u8, LweCiphertext, DecryptTrace)>,
    message: String,
    message_result: Option<(String, usize)>,
    samples: Vec<DecryptionSample>,
    /// Measured (σ, error rate) and the predicted curve.
    curve: Vec<(f64, f64)>,
    attack_noisy: AttackResult,
    /// The same attack against a noise-free key (σ = 0) with identical A and s.
    attack_clean: AttackResult,
    clean_key: LweKey,
}

impl Default for LatticeTab {
    fn default() -> Self {
        let g = lat::demo_good_basis();
        let t = lat::demo_target();
        let params = LweParams::default();
        let seed = 2024;
        let mut rng = lat::lab_rng(seed);
        let key = lat::lwe_keygen(&mut rng, params);
        let mut tab = Self {
            mode: Mode::Geometry,
            b1: [g.b1.x, g.b1.y],
            b2: [g.b2.x, g.b2.y],
            scramble: 3,
            target: [t.x, t.y],
            show_cells: true,
            step: 0,
            params,
            seed,
            rng,
            attack_noisy: lat::gaussian_attack(&key),
            attack_clean: lat::gaussian_attack(&key),
            clean_key: key.clone(),
            key,
            last: None,
            message: "PQC".to_string(),
            message_result: None,
            samples: Vec::new(),
            curve: Vec::new(),
        };
        tab.regenerate_lwe();
        tab
    }
}

impl LatticeTab {
    /// Draw the tab (called every frame).
    pub fn ui(&mut self, ui: &mut Ui) {
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            widgets::header(
                ui,
                "Lattice Lab (post-quantum)",
                "Lattices, the closest-vector problem and Learning With Errors — the math under ML-KEM (FIPS 203)",
            );
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.mode, Mode::Geometry, "Lattice geometry");
                ui.selectable_value(&mut self.mode, Mode::Reduction, "Basis reduction & CVP");
                ui.selectable_value(&mut self.mode, Mode::Lwe, "LWE playground");
                ui.selectable_value(&mut self.mode, Mode::Why, "Why it's quantum-resistant");
            });
            ui.add_space(4.0);
            match self.mode {
                Mode::Geometry => self.geometry_ui(ui),
                Mode::Reduction => self.reduction_ui(ui),
                Mode::Lwe => self.lwe_ui(ui),
                Mode::Why => why_ui(ui),
            }
        });
    }

    // -----------------------------------------------------------------------------------------
    // Shared lattice helpers
    // -----------------------------------------------------------------------------------------

    fn good_basis(&self) -> Basis2 {
        Basis2::new((self.b1[0], self.b1[1]), (self.b2[0], self.b2[1]))
    }

    fn bad_basis(&self) -> Basis2 {
        self.good_basis().scrambled(self.scramble)
    }

    fn target_v(&self) -> V2 {
        V2::new(self.target[0], self.target[1])
    }

    /// Sliders for the good basis, the scramble factor and the target.
    fn basis_controls(&mut self, ui: &mut Ui) {
        widgets::section(ui, "Good basis (B)");
        let r = -8.0..=8.0;
        ui.add(egui::Slider::new(&mut self.b1[0], r.clone()).step_by(0.5).text("b1.x"));
        ui.add(egui::Slider::new(&mut self.b1[1], r.clone()).step_by(0.5).text("b1.y"));
        ui.add(egui::Slider::new(&mut self.b2[0], r.clone()).step_by(0.5).text("b2.x"));
        ui.add(egui::Slider::new(&mut self.b2[1], r).step_by(0.5).text("b2.y"));
        widgets::section(ui, "Bad basis (B·U)");
        ui.add(egui::Slider::new(&mut self.scramble, 1..=8).text("scramble k"));
        ui.label(
            RichText::new("U = [[k, k−1], [k+1, k]], det U = 1 → same lattice")
                .small()
                .color(MUTED),
        );
        widgets::section(ui, "Target point t");
        ui.add(
            egui::Slider::new(&mut self.target[0], -10.0..=20.0)
                .step_by(0.1)
                .text("t.x"),
        );
        ui.add(
            egui::Slider::new(&mut self.target[1], -10.0..=20.0)
                .step_by(0.1)
                .text("t.y"),
        );
        if ui.button("↺ Reset demo").clicked() {
            let g = lat::demo_good_basis();
            let t = lat::demo_target();
            self.b1 = [g.b1.x, g.b1.y];
            self.b2 = [g.b2.x, g.b2.y];
            self.target = [t.x, t.y];
            self.scramble = 3;
            self.step = 0;
        }
    }

    // -----------------------------------------------------------------------------------------
    // Mode 1: geometry (good vs bad basis, Babai)
    // -----------------------------------------------------------------------------------------

    fn geometry_ui(&mut self, ui: &mut Ui) {
        widgets::experimental_banner(ui);
        ui.add_space(4.0);
        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.set_width(300.0);
                self.basis_controls(ui);
                ui.checkbox(&mut self.show_cells, "Show Babai rounding cells");
                ui.add_space(6.0);
                self.basis_stats(ui);
            });
            ui.separator();
            ui.vertical(|ui| {
                self.geometry_plot(ui);
            });
        });
    }

    /// Text summary: det, Hadamard ratios, Babai results vs the true closest point.
    fn basis_stats(&self, ui: &mut Ui) {
        let good = self.good_basis();
        if !good.is_valid() {
            widgets::error(ui, "b1 and b2 are parallel (det = 0): not a basis of a 2D lattice.");
            return;
        }
        let bad = self.bad_basis();
        let t = self.target_v();
        egui::Grid::new("lat_stats")
            .num_columns(3)
            .striped(true)
            .show(ui, |ui| {
                ui.label("");
                ui.label(RichText::new("good B").color(GOOD).strong());
                ui.label(RichText::new("bad B·U").color(BAD).strong());
                ui.end_row();
                ui.label("|det| (area)");
                ui.label(format!("{:.2}", good.determinant()));
                ui.label(format!("{:.2}", bad.determinant()));
                ui.end_row();
                ui.label("Hadamard ratio");
                ui.label(format!("{:.3}", good.hadamard_ratio()));
                ui.label(format!("{:.3}", bad.hadamard_ratio()));
                ui.end_row();
                ui.label("|b1|, |b2|");
                ui.label(format!("{:.1}, {:.1}", good.b1.norm(), good.b2.norm()));
                ui.label(format!("{:.1}, {:.1}", bad.b1.norm(), bad.b2.norm()));
                ui.end_row();
                if let (Some(g), Some(b)) = (good.babai_round(t), bad.babai_round(t)) {
                    ui.label("Babai point");
                    ui.label(format!("({:.1}, {:.1})", g.point.x, g.point.y));
                    ui.label(format!("({:.1}, {:.1})", b.point.x, b.point.y));
                    ui.end_row();
                    ui.label("distance to t");
                    ui.label(format!("{:.3}", g.distance));
                    ui.label(format!("{:.3}", b.distance));
                    ui.end_row();
                }
            });
        if let (Some(truth), Some(bb)) = (lat::closest_vector(&good, t), bad.babai_round(t)) {
            let d = (truth.p - t).norm();
            ui.label(format!(
                "True closest (enumeration): ({:.1}, {:.1}), dist {:.3}",
                truth.p.x, truth.p.y, d
            ));
            ui.label(widgets::verdict(
                (bb.point - truth.p).norm() <= 1e-6,
                "Both bases agree here — move t or raise k.",
                "The bad basis gives the WRONG answer — same lattice, same target!",
            ));
        }
        ui.add_space(4.0);
        widgets::note(
            ui,
            "Both bases generate exactly the same points and the same parallelogram area. \
             Rounding coordinates works with short, nearly orthogonal vectors (Hadamard ratio near 1) \
             but fails with long skinny ones. In lattice crypto the good basis is the secret trapdoor; \
             the public sees only a bad one.",
        );
    }

    fn geometry_plot(&self, ui: &mut Ui) {
        let good = self.good_basis();
        let bad = self.bad_basis();
        let t = self.target_v();
        if !good.is_valid() {
            widgets::error(ui, "Degenerate basis — nothing to draw.");
            return;
        }
        let gb = good.babai_round(t);
        let bb = bad.babai_round(t);
        // A window containing the origin, both bases' parallelograms, the target and the Babai cells.
        let mut xs = vec![0.0, t.x];
        let mut ys = vec![0.0, t.y];
        let mut corners = vec![good.b1, good.b2, good.b1 + good.b2, bad.b1, bad.b2, bad.b1 + bad.b2];
        for (r, b) in [(gb, good), (bb, bad)] {
            if let Some(r) = r {
                for (s1, s2) in [(-0.5, -0.5), (-0.5, 0.5), (0.5, -0.5), (0.5, 0.5)] {
                    corners.push(r.point + b.b1 * s1 + b.b2 * s2);
                }
            }
        }
        for v in corners {
            xs.push(v.x);
            ys.push(v.y);
        }
        let h = (ui.available_height() - 40.0).clamp(380.0, 540.0);
        let (x0, x1, y0, y1) = fit_aspect(window(&xs, &ys, 1.5, 60.0), ui.available_width() as f64 / h as f64);
        let pts = good.points_in_window(x0, x1, y0, y1, 6000);
        let truth = lat::closest_vector(&good, t);
        let show_cells = self.show_cells;
        Plot::new("lattice_geometry")
            .data_aspect(1.0)
            .height(h)
            .legend(Legend::default().position(Corner::LeftTop))
            .include_x(x0)
            .include_x(x1)
            .include_y(y0)
            .include_y(y1)
            .show(ui, |p| {
                p.points(
                    Points::new("lattice points", lattice_pp(&pts))
                        .radius(2.5)
                        .color(Color32::from_gray(190)),
                );
                p.polygon(parallelogram("good basis B", V2::zeros(), good.b1, good.b2, GOOD));
                p.polygon(parallelogram("bad basis B·U", V2::zeros(), bad.b1, bad.b2, BAD));
                p.arrows(
                    Arrows::new(
                        "good basis B",
                        PlotPoints::from(vec![[0.0, 0.0], [0.0, 0.0]]),
                        vecs_pp(&[good.b1, good.b2]),
                    )
                    .color(GOOD),
                );
                p.arrows(
                    Arrows::new(
                        "bad basis B·U",
                        PlotPoints::from(vec![[0.0, 0.0], [0.0, 0.0]]),
                        vecs_pp(&[bad.b1, bad.b2]),
                    )
                    .color(BAD),
                );
                if let Some(g) = gb {
                    if show_cells {
                        p.polygon(centered_cell("good basis B", g.point, good, GOOD));
                    }
                    p.line(Line::new("", vecs_pp(&[t, g.point])).color(GOOD).width(2.0));
                    p.points(
                        Points::new("good basis B", vecs_pp(&[g.point]))
                            .shape(MarkerShape::Circle)
                            .radius(7.0)
                            .filled(false)
                            .color(GOOD),
                    );
                }
                if let Some(b) = bb {
                    if show_cells {
                        p.polygon(centered_cell("bad basis B·U", b.point, bad, BAD));
                    }
                    p.line(
                        Line::new("", vecs_pp(&[t, b.point]))
                            .color(BAD)
                            .width(2.0)
                            .style(LineStyle::dashed_dense()),
                    );
                    p.points(
                        Points::new("bad basis B·U", vecs_pp(&[b.point]))
                            .shape(MarkerShape::Cross)
                            .radius(10.0)
                            .color(BAD),
                    );
                }
                if let Some(tr) = truth {
                    p.points(
                        Points::new("true closest vector", vecs_pp(&[tr.p]))
                            .shape(MarkerShape::Diamond)
                            .radius(5.0)
                            .color(TRUTH),
                    );
                }
                p.points(
                    Points::new("target t", vecs_pp(&[t]))
                        .shape(MarkerShape::Asterisk)
                        .radius(8.0)
                        .color(ACCENT),
                );
            });
        ui.label(
            RichText::new(
                "Arrows = basis vectors; solid parallelograms = fundamental domains (equal area!); dashed cells = Babai \
                 rounding cells (every target inside rounds to the marked point: ○ good, ✖ bad). Click legend entries to toggle.",
            )
            .small()
            .color(MUTED),
        );
    }

    // -----------------------------------------------------------------------------------------
    // Mode 2: basis reduction (Gauss/Lagrange = 2D LLL) and CVP / SVP
    // -----------------------------------------------------------------------------------------

    fn reduction_ui(&mut self, ui: &mut Ui) {
        widgets::experimental_banner(ui);
        let good = self.good_basis();
        if !good.is_valid() {
            widgets::error(ui, "b1 and b2 are parallel — adjust them in 'Lattice geometry'.");
            return;
        }
        let bad = self.bad_basis();
        let red = lat::gauss_reduce(bad);
        // Step 0 = the starting basis, step i = after reduction step i.
        let n_steps = red.steps.len();
        self.step = self.step.min(n_steps);
        let current = if self.step == 0 {
            bad
        } else {
            red.steps[self.step - 1].basis
        };
        let t = self.target_v();

        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.set_width(380.0);
                widgets::section(ui, "Gauss / Lagrange reduction (= LLL in 2D)");
                ui.label(
                    RichText::new(
                        "Start from the bad basis B·U. Repeat: keep |b1| ≤ |b2|, subtract round(⟨b1,b2⟩/|b1|²)·b1 from b2. \
                         Every step is an integer move with det ±1, so the lattice never changes.",
                    )
                    .color(MUTED),
                );
                ui.add(egui::Slider::new(&mut self.scramble, 1..=8).text("scramble k (bad basis)"));
                ui.horizontal(|ui| {
                    if ui.button("⏮").clicked() {
                        self.step = 0;
                    }
                    if ui.button("◀ step").clicked() {
                        self.step = self.step.saturating_sub(1);
                    }
                    if ui.button("step ▶").clicked() {
                        self.step = (self.step + 1).min(n_steps);
                    }
                    if ui.button("⏭").clicked() {
                        self.step = n_steps;
                    }
                    ui.label(format!("step {} / {}", self.step, n_steps));
                });
                ui.add_space(4.0);
                egui::Grid::new("red_steps").num_columns(4).striped(true).show(ui, |ui| {
                    ui.label(RichText::new("#").strong());
                    ui.label(RichText::new("operation").strong());
                    ui.label(RichText::new("H").strong());
                    ui.label(RichText::new("|det|").strong());
                    ui.end_row();
                    let row = |ui: &mut Ui, i: usize, text: &str, b: &Basis2, active: bool| {
                        let col = if active { ACCENT } else { ui.visuals().text_color() };
                        ui.label(RichText::new(i.to_string()).color(col));
                        ui.label(RichText::new(text).color(col).small());
                        ui.label(RichText::new(format!("{:.3}", b.hadamard_ratio())).color(col));
                        ui.label(RichText::new(format!("{:.1}", b.determinant())).color(col));
                        ui.end_row();
                    };
                    row(ui, 0, "start: bad basis B·U", &bad, self.step == 0);
                    for (i, s) in red.steps.iter().enumerate() {
                        row(ui, i + 1, &s.description, &s.basis, self.step == i + 1);
                    }
                });
                ui.add_space(4.0);
                ui.label(format!(
                    "current b1 = ({:.1}, {:.1}),  b2 = ({:.1}, {:.1})",
                    current.b1.x, current.b1.y, current.b2.x, current.b2.y
                ));

                widgets::section(ui, "Closest vector to t (Babai rounding)");
                let truth = lat::closest_vector(&current, t);
                if let (Some(b), Some(tr)) = (current.babai_round(t), truth) {
                    let ok = (b.point - tr.p).norm() < 1e-6;
                    ui.label(format!("coords of t in current basis: ({:.2}, {:.2})", b.real_coeffs.x, b.real_coeffs.y));
                    ui.label(format!("rounded → ({}, {}) → point ({:.1}, {:.1}), dist {:.3}", b.c1, b.c2, b.point.x, b.point.y, b.distance));
                    ui.label(format!("exact CVP (enumeration): ({:.1}, {:.1}), dist {:.3}", tr.p.x, tr.p.y, (tr.p - t).norm()));
                    ui.label(widgets::verdict(
                        ok,
                        "Babai found the true closest vector",
                        "Babai is wrong with this basis — keep reducing",
                    ));
                }
                widgets::section(ui, "Shortest vector (enumeration)");
                if let Some(sv) = lat::shortest_vector(&bad) {
                    ui.label(format!(
                        "λ1 = {:.3} at ({:.1}, {:.1}) = {}·b1' + {}·b2'",
                        sv.p.norm(),
                        sv.p.x,
                        sv.p.y,
                        sv.c1,
                        sv.c2
                    ));
                    ui.label(format!("reduced |b1| = {:.3} (Gauss reduction always reaches λ1 in 2D)", red.reduced.b1.norm()));
                }
                widgets::note(
                    ui,
                    "In 2D this is instant. In dimension n, LLL/BKZ only find approximately short vectors and \
                     exact enumeration costs grow exponentially — the hardness ML-KEM relies on (dimension 512–1024).",
                );
            });
            ui.separator();
            ui.vertical(|ui| {
                let mut xs = vec![0.0, t.x];
                let mut ys = vec![0.0, t.y];
                for v in [bad.b1, bad.b2, current.b1, current.b2] {
                    xs.push(v.x);
                    ys.push(v.y);
                }
                let h = (ui.available_height() - 10.0).clamp(380.0, 560.0);
                let (x0, x1, y0, y1) = fit_aspect(window(&xs, &ys, 2.0, 60.0), ui.available_width() as f64 / h as f64);
                let pts = good.points_in_window(x0, x1, y0, y1, 6000);
                let babai = current.babai_round(t);
                Plot::new("lattice_reduction")
                    .data_aspect(1.0)
                    .height(h)
                    .legend(Legend::default().position(Corner::LeftTop))
                    .include_x(x0)
                    .include_x(x1)
                    .include_y(y0)
                    .include_y(y1)
                    .show(ui, |p| {
                        p.points(Points::new("lattice points", lattice_pp(&pts)).radius(2.5).color(Color32::from_gray(190)));
                        p.arrows(
                            Arrows::new("start (bad)", PlotPoints::from(vec![[0.0, 0.0], [0.0, 0.0]]), vecs_pp(&[bad.b1, bad.b2]))
                                .color(BAD.gamma_multiply(0.5)),
                        );
                        p.polygon(parallelogram("current basis", V2::zeros(), current.b1, current.b2, ACCENT));
                        p.arrows(
                            Arrows::new("current basis", PlotPoints::from(vec![[0.0, 0.0], [0.0, 0.0]]), vecs_pp(&[current.b1, current.b2]))
                                .color(ACCENT),
                        );
                        if let Some(b) = babai {
                            p.line(Line::new("", vecs_pp(&[t, b.point])).color(WARN).width(2.0));
                            p.points(Points::new("Babai result", vecs_pp(&[b.point])).shape(MarkerShape::Cross).radius(8.0).color(WARN));
                        }
                        if let Some(tr) = lat::closest_vector(&current, t) {
                            p.points(Points::new("true closest", vecs_pp(&[tr.p])).shape(MarkerShape::Diamond).radius(5.0).color(TRUTH));
                        }
                        p.points(Points::new("target t", vecs_pp(&[t])).shape(MarkerShape::Asterisk).radius(8.0).color(ACCENT));
                    });
            });
        });
    }

    // -----------------------------------------------------------------------------------------
    // Mode 3: LWE playground
    // -----------------------------------------------------------------------------------------

    /// Rebuild key, samples, error curve and attacks from the current parameters + seed.
    fn regenerate_lwe(&mut self) {
        self.params.m = self.params.m.max(self.params.n);
        self.rng = lat::lab_rng(self.seed);
        self.key = lat::lwe_keygen(&mut self.rng, self.params);
        // Same A and s but no error: b = A·s exactly.
        let mut clean = self.key.clone();
        clean.params.sigma = 0.0;
        clean.e = vec![0; clean.e.len()];
        let q = clean.params.q;
        clean.b = clean
            .a
            .iter()
            .map(|row| {
                row.iter()
                    .zip(&clean.s)
                    .fold(0, |acc, (a, s)| lat::modq(acc + a * s, q))
            })
            .collect();
        self.attack_clean = lat::gaussian_attack(&clean);
        self.attack_noisy = lat::gaussian_attack(&self.key);
        self.clean_key = clean;
        self.samples = lat::lwe_decrypt_samples(&mut self.rng, &self.key, 600);
        let max_s = max_sigma(self.params);
        let sigmas: Vec<f64> = (0..=24).map(|i| max_s * i as f64 / 24.0).collect();
        self.curve = lat::lwe_error_curve(&mut self.rng, self.params, &sigmas, 4, 250);
        let ct = lat::lwe_encrypt(&mut self.rng, &self.key, 1);
        let tr = lat::lwe_decrypt(&self.key, &ct);
        self.last = Some((1, ct, tr));
        self.run_message();
    }

    fn run_message(&mut self) {
        let (rec, errs) = lat::lwe_roundtrip_message(&mut self.rng, &self.key, self.message.as_bytes());
        self.message_result = Some((String::from_utf8_lossy(&rec).into_owned(), errs));
    }

    fn lwe_ui(&mut self, ui: &mut Ui) {
        widgets::experimental_banner(ui);
        ui.label(
            RichText::new(
                "Toy Regev LWE over Z_q. Real ML-KEM uses Module-LWE over polynomial rings with n = 256, k = 2/3/4 — see the last page.",
            )
            .color(MUTED),
        );
        let mut changed = false;
        ui.horizontal_top(|ui| {
            // ---------------- left: parameters + key ----------------
            ui.vertical(|ui| {
                ui.set_width(440.0);
                widgets::section(ui, "Parameters");
                changed |= ui.add(egui::Slider::new(&mut self.params.n, 4..=16).text("n (secret dimension)")).changed();
                changed |= ui.add(egui::Slider::new(&mut self.params.m, 4..=64).text("m (samples)")).changed();
                ui.horizontal(|ui| {
                    ui.label("q (prime)");
                    egui::ComboBox::from_id_salt("lwe_q").selected_text(self.params.q.to_string()).show_ui(ui, |ui| {
                        for q in Q_CHOICES {
                            changed |= ui.selectable_value(&mut self.params.q, q, q.to_string()).changed();
                        }
                    });
                    ui.label("seed");
                    changed |= ui.add(egui::DragValue::new(&mut self.seed)).changed();
                    if ui.button("🎲 new key").clicked() {
                        self.seed = self.seed.wrapping_add(1);
                        changed = true;
                    }
                });
                let ms = max_sigma(self.params);
                changed |= ui
                    .add(egui::Slider::new(&mut self.params.sigma, 0.0..=ms).logarithmic(true).text("σ (noise width)"))
                    .changed();
                ui.horizontal(|ui| {
                    if ui.button("small noise (works)").clicked() {
                        self.params.sigma = 2.0;
                        changed = true;
                    }
                    if ui.button("too much noise").clicked() {
                        self.params.sigma = (ms * 0.5).round();
                        changed = true;
                    }
                    if ui.button("no noise (insecure!)").clicked() {
                        self.params.sigma = 0.0;
                        changed = true;
                    }
                });
                let st = lat::lwe_noise_std(self.params);
                let pred = lat::lwe_predicted_error_rate(self.params);
                let pred_txt = if pred < 1e-12 { "< 10⁻¹²".to_string() } else { format!("{pred:.2e}") };
                ui.label(format!(
                    "noise after encryption ≈ σ·√(m/2) = {:.1}  vs threshold q/4 = {:.1}  → predicted error rate {pred_txt}",
                    st,
                    self.params.q as f64 / 4.0,
                ));
                let measured = self.samples.iter().filter(|s| !s.correct).count() as f64 / self.samples.len().max(1) as f64;
                let col = widgets::pass_color(measured == 0.0);
                ui.label(RichText::new(format!("measured error rate on this key: {:.1}% of {} bits", measured * 100.0, self.samples.len())).color(col));

                widgets::section(ui, "Key:  b = A·s + e  (mod q)");
                self.key_grid(ui);

                widgets::section(ui, "Encrypt one bit (Regev)");
                ui.horizontal(|ui| {
                    for bit in [0u8, 1] {
                        if ui.button(format!("encrypt {bit}")).clicked() {
                            let ct = lat::lwe_encrypt(&mut self.rng, &self.key, bit);
                            let tr = lat::lwe_decrypt(&self.key, &ct);
                            self.last = Some((bit, ct, tr));
                        }
                    }
                });
                if let Some((bit, ct, tr)) = &self.last {
                    let q = self.params.q;
                    widgets::mono(
                        ui,
                        &format!(
                            "r = random 0/1 subset of rows ({} chosen)\nu = Aᵀ·r = {}\nv = ⟨b,r⟩ + {}·⌊q/2⌋ = {}",
                            ct.r.iter().filter(|x| **x == 1).count(),
                            short_vec(&ct.u, 8),
                            bit,
                            ct.v
                        ),
                    );
                    widgets::mono(
                        ui,
                        &format!(
                            "d = v − ⟨u,s⟩ = {}  → centered {}  (noise ⟨e,r⟩ = {})\n|d| {} q/4 = {:.0}  ⇒ bit {}",
                            tr.d,
                            tr.d_centered,
                            tr.noise,
                            if (tr.d_centered.abs() as f64) > tr.threshold { ">" } else { "≤" },
                            tr.threshold,
                            tr.bit
                        ),
                    );
                    let _ = q;
                    ui.label(widgets::verdict(
                        tr.bit == *bit,
                        &format!("decrypted correctly (sent {bit})"),
                        &format!("decryption error: sent {bit}, got {} — noise crossed q/4", tr.bit),
                    ));
                }

                widgets::section(ui, "Encrypt a short message (bit by bit)");
                ui.horizontal(|ui| {
                    let r = ui.add(egui::TextEdit::singleline(&mut self.message).desired_width(160.0).char_limit(32));
                    if ui.button("encrypt → decrypt").clicked() || r.lost_focus() {
                        self.run_message();
                    }
                });
                if let Some((rec, errs)) = &self.message_result {
                    let bits = self.message.len() * 8;
                    ui.label(format!(
                        "recovered: \"{}\"   bit errors: {errs}/{bits}   ciphertext: {} numbers mod q ({}× expansion)",
                        rec,
                        bits * (self.params.n + 1),
                        self.params.n + 1
                    ));
                }

                widgets::section(ui, "Attack: Gaussian elimination mod q");
                self.attack_ui(ui);
            });
            ui.separator();
            // ---------------- right: plots ----------------
            ui.vertical(|ui| {
                self.lwe_plots(ui);
            });
        });
        if changed {
            self.regenerate_lwe();
        }
    }

    /// A small grid showing A (first rows), e and b; then s.
    fn key_grid(&self, ui: &mut Ui) {
        let k = &self.key;
        let rows = k.a.len().min(8);
        // Show at most 5 columns of A so e and b stay visible.
        let cols = k.params.n.min(5);
        let more_cols = k.params.n > cols;
        egui::ScrollArea::horizontal().id_salt("lwe_key_grid").show(ui, |ui| {
            egui::Grid::new("lwe_a")
                .spacing([6.0, 2.0])
                .striped(true)
                .show(ui, |ui| {
                    ui.label(RichText::new("A").strong().monospace());
                    for j in 0..cols {
                        ui.label(RichText::new(format!("{j}")).small().color(MUTED));
                    }
                    if more_cols {
                        ui.label(RichText::new("…").small().color(MUTED));
                    }
                    ui.label(RichText::new("e").strong().monospace().color(WARN));
                    ui.label(RichText::new("b").strong().monospace().color(ACCENT));
                    ui.end_row();
                    for i in 0..rows {
                        ui.label(RichText::new(format!("{i}")).small().color(MUTED));
                        for x in &k.a[i][..cols] {
                            ui.label(RichText::new(x.to_string()).monospace().small());
                        }
                        if more_cols {
                            ui.label(RichText::new("…").small().color(MUTED));
                        }
                        ui.label(RichText::new(format!("{:+}", k.e[i])).monospace().small().color(WARN));
                        ui.label(RichText::new(k.b[i].to_string()).monospace().small().color(ACCENT));
                        ui.end_row();
                    }
                    if k.a.len() > rows {
                        ui.label(
                            RichText::new(format!("… {} more rows", k.a.len() - rows))
                                .small()
                                .color(MUTED),
                        );
                        ui.end_row();
                    }
                    ui.label(RichText::new("s").strong().monospace().color(GOOD));
                    for x in &k.s[..cols] {
                        ui.label(RichText::new(x.to_string()).monospace().small().color(GOOD));
                    }
                    if more_cols {
                        ui.label(RichText::new("…").small().color(MUTED));
                    }
                    ui.end_row();
                });
        });
    }

    fn attack_ui(&self, ui: &mut Ui) {
        let n = self.params.n;
        let m = self.params.m;
        let show = |ui: &mut Ui, title: &str, a: &AttackResult, key: &LweKey| {
            ui.label(RichText::new(title).strong());
            match &a.candidate {
                Some(c) => {
                    widgets::mono(ui, &format!("solve first {n} equations → s' = {}", short_vec(c, 8)));
                    widgets::mono(ui, &format!("real secret          s  = {}", short_vec(&key.s, 8)));
                    ui.label(format!("s' satisfies {}/{} equations", a.equations_satisfied, m));
                }
                None => {
                    ui.label("first n×n block not invertible mod q — try another seed");
                }
            }
            ui.label(widgets::verdict(
                !a.recovered_secret,
                "attack failed — the noise makes the system inconsistent",
                "SECRET RECOVERED — without noise LWE is just linear algebra",
            ));
        };
        show(
            ui,
            "σ = 0 (same A and s, no error):",
            &self.attack_clean,
            &self.clean_key,
        );
        ui.add_space(4.0);
        let title = format!("σ = {:.2} (current key):", self.params.sigma);
        show(ui, &title, &self.attack_noisy, &self.key);
        widgets::note(
            ui,
            "Without e, b = A·s is a linear system: Gaussian elimination needs only n equations and O(n³) steps. \
             Adding small noise turns it into Learning With Errors, for which no efficient classical or quantum \
             algorithm is known — elimination amplifies the errors until the answer is garbage.",
        );
    }

    fn lwe_plots(&self, ui: &mut Ui) {
        let q = self.params.q;
        let half = q as f64 / 2.0;
        let quarter = q as f64 / 4.0;
        // ----- histogram of decryption values -----
        widgets::section(ui, "Decryption values d = v − ⟨u,s⟩ (mod q), 600 random bits");
        // Unroll the circle Z_q onto [−3q/8, 5q/8): 0-bits cluster at 0, 1-bits at q/2,
        // and both thresholds (q/4 and 3q/4 ≡ −q/4) are in the interior.
        let lo = -3.0 * q as f64 / 8.0;
        let unroll = |d: i64| {
            let x = lat::modq(d, q) as f64;
            if x >= lo + q as f64 { x - q as f64 } else { x }
        };
        let bins = 128usize;
        let w = q as f64 / bins as f64;
        let mut c0 = vec![0u32; bins];
        let mut c1 = vec![0u32; bins];
        for s in &self.samples {
            let idx = (((unroll(s.d_centered) - lo) / w) as usize).min(bins - 1);
            if s.bit == 0 {
                c0[idx] += 1;
            } else {
                c1[idx] += 1;
            }
        }
        let center = |i: usize| lo + (i as f64 + 0.5) * w;
        let bars0: Vec<Bar> = (0..bins)
            .filter(|&i| c0[i] > 0)
            .map(|i| Bar::new(center(i), c0[i] as f64).width(w))
            .collect();
        let bars1: Vec<Bar> = (0..bins)
            .filter(|&i| c1[i] > 0)
            .map(|i| Bar::new(center(i), c1[i] as f64).width(w))
            .collect();
        Plot::new("lwe_hist")
            .height(250.0)
            .legend(Legend::default().position(Corner::LeftTop))
            .include_x(lo)
            .include_x(lo + q as f64)
            .include_y(0.0)
            .x_axis_label("d (mod q, shown on [−3q/8, 5q/8))")
            .y_axis_label("count")
            .allow_scroll(false)
            .show(ui, |p| {
                p.bar_chart(BarChart::new("sent 0 (d ≈ noise)", bars0).color(GOOD));
                p.bar_chart(BarChart::new("sent 1 (d ≈ q/2 + noise)", bars1).color(BIT1));
                p.vline(
                    VLine::new("threshold ±q/4", -quarter)
                        .color(WARN)
                        .style(LineStyle::dashed_loose()),
                );
                p.vline(
                    VLine::new("q/2 (encodes 1)", half)
                        .color(BIT1.gamma_multiply(0.6))
                        .style(LineStyle::dotted_dense()),
                );
                p.vline(
                    VLine::new("threshold ±q/4", quarter)
                        .color(WARN)
                        .style(LineStyle::dashed_loose()),
                );
            });
        ui.label(
            RichText::new("Decrypt to 0 if d is within q/4 of 0, to 1 if it is within q/4 of q/2. Errors happen when bars cross the dashed lines.")
                .small()
                .color(MUTED),
        );

        // ----- error rate vs sigma -----
        widgets::section(ui, "Decryption error rate vs noise width σ");
        let measured: Vec<[f64; 2]> = self.curve.iter().map(|(s, r)| [*s, *r]).collect();
        let ms = max_sigma(self.params);
        let predicted: Vec<[f64; 2]> = (0..=100)
            .map(|i| {
                let s = ms * i as f64 / 100.0;
                [
                    s,
                    lat::lwe_predicted_error_rate(LweParams {
                        sigma: s,
                        ..self.params
                    }),
                ]
            })
            .collect();
        let sigma_now = self.params.sigma;
        Plot::new("lwe_err")
            .height(230.0)
            .legend(Legend::default().position(Corner::LeftTop))
            .include_y(0.0)
            .include_y(0.55)
            .x_axis_label("σ")
            .y_axis_label("error rate")
            .allow_scroll(false)
            .show(ui, |p| {
                p.line(
                    Line::new("measured (4 keys × 250 bits)", PlotPoints::from(measured.clone()))
                        .color(ACCENT)
                        .width(2.0),
                );
                p.points(
                    Points::new("measured points", PlotPoints::from(measured))
                        .color(ACCENT)
                        .radius(3.0),
                );
                p.line(
                    Line::new("Gaussian prediction", PlotPoints::from(predicted))
                        .color(MUTED)
                        .style(LineStyle::dashed_dense()),
                );
                p.vline(VLine::new("current σ", sigma_now).color(WARN));
            });
        ui.label(
            RichText::new("Too little noise → insecure (see the attack). Too much → wrong decryptions. Real schemes pick the sweet spot and add error correction / compression analysis to make failure ≈ 2⁻¹⁶⁴ (ML-KEM-768).")
                .small()
                .color(MUTED),
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Mode 4: explanation (static text + vetted ML-KEM parameters)
// ---------------------------------------------------------------------------------------------

fn why_ui(ui: &mut Ui) {
    widgets::section(ui, "Why Shor's algorithm breaks RSA and ECC");
    ui.label(
        "Shor's quantum algorithm turns factoring and discrete logarithms (mod p and on elliptic curves) into \
         period finding, which the quantum Fourier transform solves in polynomial time. A large fault-tolerant \
         quantum computer would therefore break RSA, Diffie–Hellman, ECDH and ECDSA completely — key sizes don't help.",
    );
    widgets::section(ui, "Why lattices are different");
    for line in [
        "• Lattice problems (SVP, CVP, LWE) have no hidden periodic structure for the quantum Fourier transform to find.",
        "• No known quantum algorithm solves them efficiently in high dimension; quantum speed-ups known today are modest \
           (Grover-style square-root gains inside sieving).",
        "• The best known attacks are lattice reduction (BKZ with block size β), costing roughly 2^(0.292·β) classically \
           and about 2^(0.265·β) with quantum sieving — still exponential.",
        "• LWE has worst-case to average-case reductions (Regev 2005): breaking random LWE instances would solve hard \
           lattice problems in the worst case.",
        "• 'No known attack' is not a proof: that's why parameters carry safety margins and why hybrids are deployed.",
    ] {
        ui.label(line);
    }

    widgets::section(ui, "From the toy LWE in this lab to ML-KEM (FIPS 203)");
    egui::Grid::new("toy_vs_mlkem")
        .num_columns(3)
        .striped(true)
        .show(ui, |ui| {
            for (a, b, c) in [
                ("", "Toy LWE (this lab)", "ML-KEM (FIPS 203)"),
                ("Problem", "plain LWE over Z_q", "Module-LWE over R_q = Z_q[X]/(X²⁵⁶+1)"),
                (
                    "Secret",
                    "vector s ∈ Z_qⁿ, n = 4…16",
                    "k polynomials of degree < 256 (k = 2/3/4)",
                ),
                (
                    "Effective dimension",
                    "n ≤ 16 (breakable by hand)",
                    "k·256 = 512 / 768 / 1024",
                ),
                ("Modulus", "q = 97 … 7681", "q = 3329"),
                ("Noise", "rounded Gaussian, σ", "centered binomial, η = 2 or 3"),
                ("Message", "1 bit per ciphertext", "32-byte key, 1 bit per coefficient"),
                (
                    "Security",
                    "none (EXPERIMENTAL)",
                    "IND-CCA2 via Fujisaki–Okamoto transform",
                ),
            ] {
                ui.label(RichText::new(a).strong());
                ui.label(RichText::new(b).color(WARN));
                ui.label(RichText::new(c).color(OK));
                ui.end_row();
            }
        });
    ui.add_space(4.0);
    widgets::experimental_banner(ui);

    widgets::section(ui, "ML-KEM parameter sets");
    widgets::vetted_badge(
        ui,
        "ML-KEM — NIST FIPS 203 (Aug 2024), standardized and vetted. ML-KEM-768 is the common default.",
    );
    egui::Grid::new("mlkem_params")
        .num_columns(12)
        .striped(true)
        .show(ui, |ui| {
            widgets::table_header(
                ui,
                &[
                    "set",
                    "n",
                    "k",
                    "q",
                    "η1",
                    "η2",
                    "du",
                    "dv",
                    "public key",
                    "secret key",
                    "ciphertext",
                    "NIST cat.",
                ],
            );
            for p in ML_KEM_PARAMS {
                let col = if p.k == 3 { ACCENT } else { ui.visuals().text_color() };
                ui.label(RichText::new(p.name).color(col).strong());
                for v in [
                    p.n.to_string(),
                    p.k.to_string(),
                    p.q.to_string(),
                    p.eta1.to_string(),
                    p.eta2.to_string(),
                    p.du.to_string(),
                    p.dv.to_string(),
                ] {
                    ui.label(RichText::new(v).color(col));
                }
                ui.label(RichText::new(format!("{} B", p.ek_bytes)).color(col));
                ui.label(RichText::new(format!("{} B", p.dk_bytes)).color(col));
                ui.label(RichText::new(format!("{} B", p.ct_bytes)).color(col));
                ui.label(
                    RichText::new(format!(
                        "{} ({})",
                        p.nist_category,
                        ["", "≈AES-128", "", "≈AES-192", "", "≈AES-256"][p.nist_category as usize]
                    ))
                    .color(col),
                );
                ui.end_row();
            }
        });
    ui.label(
        RichText::new("All sets produce a 32-byte shared secret. Compare: X25519 public key = 32 B.")
            .small()
            .color(MUTED),
    );

    widgets::section(ui, "Hybrid key exchange in practice");
    ui.label(
        "TLS 1.3 deployments (Chrome, Firefox, Cloudflare, …) now use the hybrid group X25519MLKEM768: the client sends \
         an X25519 share and an ML-KEM-768 encapsulation key, and the session key is derived from both secrets. \
         An attacker must break BOTH — classical security is kept even if ML-KEM had an undiscovered flaw, and \
         'harvest now, decrypt later' recordings stay safe against future quantum computers.",
    );
    widgets::vetted_badge(
        ui,
        "Real protection = vetted algorithms: X25519 + ML-KEM-768 for key exchange, AES-256-GCM for data, ML-DSA / SLH-DSA for signatures.",
    );
}

// ---------------------------------------------------------------------------------------------
// Small drawing helpers
// ---------------------------------------------------------------------------------------------

/// Bounding box of the given coordinates, with margin, clamped to ±limit.
fn window(xs: &[f64], ys: &[f64], margin: f64, limit: f64) -> (f64, f64, f64, f64) {
    let min = |v: &[f64]| v.iter().cloned().fold(f64::MAX, f64::min);
    let max = |v: &[f64]| v.iter().cloned().fold(f64::MIN, f64::max);
    (
        (min(xs) - margin).max(-limit),
        (max(xs) + margin).min(limit),
        (min(ys) - margin).max(-limit),
        (max(ys) + margin).min(limit),
    )
}

fn vecs_pp(v: &[V2]) -> PlotPoints<'static> {
    v.iter().map(|p| [p.x, p.y]).collect()
}

fn lattice_pp(v: &[lat::LatticePoint]) -> PlotPoints<'static> {
    v.iter().map(|p| [p.p.x, p.p.y]).collect()
}

/// Grow the shorter side of a window so that width/height matches `aspect` (keeps 1:1 data scale
/// while filling the whole plot with lattice points).
fn fit_aspect((x0, x1, y0, y1): (f64, f64, f64, f64), aspect: f64) -> (f64, f64, f64, f64) {
    let (w, h) = (x1 - x0, y1 - y0);
    if w / h < aspect {
        let extra = (h * aspect - w) / 2.0;
        (x0 - extra, x1 + extra, y0, y1)
    } else {
        let extra = (w / aspect - h) / 2.0;
        (x0, x1, y0 - extra, y1 + extra)
    }
}

/// Parallelogram with corner `o` spanned by `a` and `b`.
fn parallelogram(name: &str, o: V2, a: V2, b: V2, color: Color32) -> Polygon<'static> {
    Polygon::new(name, vecs_pp(&[o, o + a, o + a + b, o + b]))
        .fill_color(color.gamma_multiply(0.15))
        .stroke(egui::Stroke::new(1.5, color))
}

/// Babai's rounding cell: every target in this parallelogram rounds to `center`.
fn centered_cell(name: &str, center: V2, basis: Basis2, color: Color32) -> Polygon<'static> {
    let o = center - basis.b1 * 0.5 - basis.b2 * 0.5;
    parallelogram(name, o, basis.b1, basis.b2, color)
        .style(LineStyle::dashed_loose())
        .width(1.0)
}

/// The largest σ offered by the slider: where the predicted error rate is ~40 %.
fn max_sigma(p: LweParams) -> f64 {
    (p.q as f64 / (2.0 * (p.m.max(1) as f64 / 2.0).sqrt())).round().max(4.0)
}

/// Format a vector, showing at most `limit` entries.
fn short_vec(v: &[i64], limit: usize) -> String {
    let shown: Vec<String> = v.iter().take(limit).map(ToString::to_string).collect();
    if v.len() > limit {
        format!("[{}, …]", shown.join(", "))
    } else {
        format!("[{}]", shown.join(", "))
    }
}
