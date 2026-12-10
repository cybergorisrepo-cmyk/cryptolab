//! Elliptic Curve Explorer — why a point "times a number" makes a good public key.
//!
//! It walks from geometry to the finite groups used by ECDH/ECDSA in three sub-modes:
//! * **Real curve**   — y² = x³ + ax + b over ℝ, with the chord-and-tangent construction of P + Q.
//! * **Finite field** — the same curve over `F_p`: a cloud of dots, group order, Hasse bound,
//!   P + Q and the multiples k·P.
//! * **Key formation** — private key k → public key Q = k·G (double-and-add trace), toy ECDH,
//!   and the parameters of the real, vetted curves P-256 and Curve25519.
//!
//! All the math lives in `cryptolab_core::ec`; this file only draws it.

use cryptolab_core::ec::{self, FpCurve, FpPoint, RealCurve, ScalarStep, ToyEcdh, ToyKeyPair};
use egui::{Align2, Color32, RichText, Ui};
use egui_plot::{Corner, Legend, Line, LineStyle, MarkerShape, Plot, PlotPoint, PlotPoints, Points, Text, VLine};

use crate::widgets::{self, ACCENT, DANGER, MUTED, OK, WARN};

/// Colors used consistently across all three modes.
const COL_P: Color32 = Color32::from_rgb(0x42, 0xa5, 0xf5); // blue
const COL_Q: Color32 = Color32::from_rgb(0xff, 0xa7, 0x26); // orange
const COL_SUM: Color32 = OK; // green
const COL_THIRD: Color32 = Color32::from_rgb(0xce, 0x93, 0xd8); // violet
const COL_CURVE: Color32 = ACCENT;
const COL_DOTS: Color32 = Color32::from_rgb(0x90, 0x9a, 0xa6);

/// Which sub-mode is shown.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Real,
    Finite,
    Keys,
}

/// Which point a click on a plot moves.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Pick {
    P,
    Q,
}

/// State of the Elliptic Curve Explorer: curve parameters, selected points and cached results
/// for each sub-mode.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent UI toggles (which half of the curve P/Q sit on, doubling, animation, overlays)"
)]
pub struct EllipticTab {
    mode: Mode,

    // ---------------- Real curve ----------------
    ra: f64,
    rb: f64,
    /// x coordinates of P and Q, and whether they sit on the lower half (y < 0).
    px: f64,
    p_lower: bool,
    qx: f64,
    q_lower: bool,
    /// When true, Q is forced equal to P (tangent / point doubling).
    real_double: bool,
    real_pick: Pick,

    // ---------------- Finite field ----------------
    fp_p: String,
    fp_a: String,
    fp_b: String,
    fp: Option<FpData>,
    fp_err: Option<String>,
    /// Indices into `FpData::points` for P and Q.
    sel_p: usize,
    sel_q: usize,
    fp_pick: Pick,
    /// Multiples k·P to show.
    mult_k: u64,
    /// How many multiples are currently visible (animation counter).
    anim_shown: u64,
    animating: bool,
    anim_last: f64,
    show_wrap_line: bool,

    // ---------------- Key formation ----------------
    key_p: String,
    key_a: String,
    key_b: String,
    key: Option<KeyData>,
    key_err: Option<String>,
    key_g: usize,
    key_k: u64,
    alice_a: u64,
    bob_b: u64,
}

/// Cached data for the finite-field curve (recomputed only when the curve changes).
struct FpData {
    curve: FpCurve,
    points: Vec<(u64, u64)>,
    order: u64,
    hasse: (u64, u64),
    /// Number of generators (computed only for small groups; None = skipped).
    generators: Option<usize>,
}

/// Cached data for the key-formation curve.
struct KeyData {
    curve: FpCurve,
    points: Vec<(u64, u64)>,
    order: u64,
}

impl Default for EllipticTab {
    fn default() -> Self {
        // Optional: CRYPTOLAB_EC_MODE=finite|keys opens another sub-mode (handy for screenshots).
        let mode = match std::env::var("CRYPTOLAB_EC_MODE").as_deref() {
            Ok("finite") => Mode::Finite,
            Ok("keys") => Mode::Keys,
            _ => Mode::Real,
        };
        let mut t = Self {
            mode,
            ra: -1.0,
            rb: 1.0,
            px: -1.0,
            p_lower: false,
            qx: 1.5,
            q_lower: false,
            real_double: false,
            real_pick: Pick::P,

            fp_p: "97".into(),
            fp_a: "2".into(),
            fp_b: "15".into(),
            fp: None,
            fp_err: None,
            sel_p: 0,
            sel_q: 0,
            fp_pick: Pick::P,
            mult_k: 8,
            anim_shown: 8,
            animating: false,
            anim_last: 0.0,
            show_wrap_line: true,

            key_p: "17".into(),
            key_a: "2".into(),
            key_b: "2".into(),
            key: None,
            key_err: None,
            key_g: 0,
            key_k: 13,
            alice_a: 3,
            bob_b: 7,
        };
        t.rebuild_fp();
        t.rebuild_keys();
        t
    }
}

/// A text label inside a plot. The empty name keeps it out of the legend; the id keeps labels distinct.
fn plot_label(id: impl std::hash::Hash, pos: PlotPoint, text: impl Into<egui::WidgetText>) -> Text {
    Text::new("", pos, text).id(id)
}

/// Monospace label that does not wrap (for table cells).
fn mono_nowrap(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).monospace());
}

/// Parse a non-negative integer typed by the user, with a friendly error.
fn parse_u64(label: &str, s: &str) -> Result<u64, String> {
    s.trim()
        .parse::<u64>()
        .map_err(|_| format!("{label}: '{}' is not a non-negative integer", s.trim()))
}

/// Parse a possibly negative integer and reduce it mod p (so a = −1 works).
fn parse_mod(label: &str, s: &str, p: u64) -> Result<u64, String> {
    let v = s
        .trim()
        .parse::<i64>()
        .map_err(|_| format!("{label}: '{}' is not an integer", s.trim()))?;
    Ok((v as i128).rem_euclid(p as i128) as u64)
}

impl EllipticTab {
    /// Draw the tab (called every frame).
    pub fn ui(&mut self, ui: &mut Ui) {
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            widgets::header(
                ui,
                "Elliptic Curve Explorer",
                "y² = x³ + ax + b — from geometric pictures over ℝ to the finite groups used by ECDH/ECDSA",
            );
            ui.horizontal(|ui| {
                ui.label("Mode:");
                ui.selectable_value(&mut self.mode, Mode::Real, "〰 Real curve");
                ui.selectable_value(&mut self.mode, Mode::Finite, "• Finite field F_p");
                ui.selectable_value(&mut self.mode, Mode::Keys, "🔐 Key formation");
            });
            ui.separator();
            match self.mode {
                Mode::Real => self.real_ui(ui),
                Mode::Finite => self.finite_ui(ui),
                Mode::Keys => self.keys_ui(ui),
            }
        });
    }

    // =========================================================================================
    // Real curve
    // =========================================================================================

    /// Move x onto the curve if it fell into a gap where x³+ax+b < 0 (snap to the nearest root).
    fn snap_x(curve: &RealCurve, x: f64) -> f64 {
        if curve.rhs(x) >= 0.0 {
            return x;
        }
        curve
            .cubic_roots()
            .into_iter()
            .min_by(|a, b| (a - x).abs().total_cmp(&(b - x).abs()))
            .unwrap_or(x)
    }

    fn real_point(curve: &RealCurve, x: f64, lower: bool) -> Option<(f64, f64)> {
        curve.y_at(x).map(|y| (x, if lower { -y } else { y }))
    }

    fn real_ui(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.add(egui::Slider::new(&mut self.ra, -5.0..=5.0).step_by(0.05).text("a"));
            ui.add_space(12.0);
            ui.add(egui::Slider::new(&mut self.rb, -5.0..=5.0).step_by(0.05).text("b"));
            if ui.button("Reset y² = x³ − x + 1").clicked() {
                self.ra = -1.0;
                self.rb = 1.0;
                self.px = -1.0;
                self.qx = 1.5;
                self.p_lower = false;
                self.q_lower = false;
                self.real_double = false;
            }
            if ui.button("Two components: y² = x³ − 2x + 1").clicked() {
                self.ra = -2.0;
                self.rb = 1.0;
                self.px = -1.2;
                self.qx = 1.8;
            }
        });

        let curve = RealCurve::new(self.ra, self.rb);
        let roots = curve.cubic_roots();
        let x_lo = roots.first().copied().unwrap_or(-3.0);
        let x_hi = 4.0_f64.max(x_lo + 3.0);

        ui.horizontal(|ui| {
            ui.label(RichText::new("P").color(COL_P).strong());
            ui.add(egui::Slider::new(&mut self.px, x_lo..=x_hi).text("x_P"));
            ui.checkbox(&mut self.p_lower, "lower half");
            ui.add_space(10.0);
            ui.add_enabled_ui(!self.real_double, |ui| {
                ui.label(RichText::new("Q").color(COL_Q).strong());
                ui.add(egui::Slider::new(&mut self.qx, x_lo..=x_hi).text("x_Q"));
                ui.checkbox(&mut self.q_lower, "lower half");
            });
            ui.checkbox(&mut self.real_double, "Q = P (doubling)");
        });
        ui.horizontal(|ui| {
            ui.label(RichText::new("Click on the curve to move:").color(MUTED));
            ui.radio_value(&mut self.real_pick, Pick::P, "P");
            ui.radio_value(&mut self.real_pick, Pick::Q, "Q");
        });

        // Discriminant check
        let disc = curve.discriminant();
        if !curve.is_smooth() {
            widgets::error(
                ui,
                &format!("Δ = {disc:.3} = 0 → singular curve (cusp or node). Not an elliptic curve; group law breaks."),
            );
        }

        self.px = Self::snap_x(&curve, self.px);
        self.qx = Self::snap_x(&curve, self.qx);
        if self.real_double {
            self.qx = self.px;
            self.q_lower = self.p_lower;
        }
        let p = Self::real_point(&curve, self.px, self.p_lower);
        let q = Self::real_point(&curve, self.qx, self.q_lower);
        let add = curve.add(p, q);

        // Plot window large enough to include the third point / sum.
        let mut x_max = 3.5_f64;
        let mut y_abs = 4.0_f64;
        for pt in [add.third, add.sum].into_iter().flatten() {
            if pt.0.is_finite() && pt.1.is_finite() && pt.0.abs() < 50.0 {
                x_max = x_max.max(pt.0 + 1.0);
                y_abs = y_abs.max(pt.1.abs() + 1.0);
            }
        }
        let x_min = (x_lo - 1.0).min(-2.5);
        let branches = curve.sample_branches(x_max + 2.0, 300);

        let avail = ui.available_width();
        let plot_w = (avail * 0.62).max(380.0);
        let mut clicked_at: Option<PlotPoint> = None;

        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.set_width(plot_w);
                let resp = Plot::new("ec_real_plot")
                    .height(460.0)
                    .width(plot_w)
                    .legend(Legend::default().position(Corner::LeftBottom))
                    .allow_scroll(false)
                    .default_x_bounds(x_min, x_max)
                    .default_y_bounds(-y_abs, y_abs)
                    .show(ui, |pu| {
                        for (i, br) in branches.iter().enumerate() {
                            let name = if i == 0 { "curve" } else { "curve (oval)" };
                            pu.line(Line::new(name, PlotPoints::new(br.clone())).color(COL_CURVE).width(2.5));
                        }
                        // The chord / tangent (or vertical) line.
                        let line_pts = add.line_points(x_min - 5.0, x_max + 5.0, -y_abs - 5.0, y_abs + 5.0);
                        if !line_pts.is_empty() {
                            let label = if add.is_tangent {
                                "tangent at P"
                            } else {
                                "line through P, Q"
                            };
                            pu.line(Line::new(label, PlotPoints::new(line_pts)).color(WARN).width(1.5));
                        }
                        if let (Some(t), Some(s)) = (add.third, add.sum) {
                            pu.line(
                                Line::new("reflect over x-axis", PlotPoints::new(vec![[t.0, t.1], [s.0, s.1]]))
                                    .color(COL_THIRD)
                                    .style(LineStyle::dashed_dense()),
                            );
                            pu.points(Points::new("−(P+Q)", vec![[t.0, t.1]]).color(COL_THIRD).radius(6.0));
                            pu.text(
                                plot_label(
                                    "lbl_r",
                                    PlotPoint::new(t.0, t.1),
                                    RichText::new("  −(P+Q)").strong().size(15.0).color(COL_THIRD),
                                )
                                .color(COL_THIRD)
                                .anchor(Align2::LEFT_BOTTOM),
                            );
                            pu.points(
                                Points::new("P + Q", vec![[s.0, s.1]])
                                    .color(COL_SUM)
                                    .radius(8.0)
                                    .shape(MarkerShape::Diamond),
                            );
                            pu.text(
                                plot_label(
                                    "lbl_s",
                                    PlotPoint::new(s.0, s.1),
                                    RichText::new("  P+Q").strong().size(15.0).color(COL_SUM),
                                )
                                .color(COL_SUM)
                                .anchor(Align2::LEFT_TOP),
                            );
                        }
                        if let Some(pp) = p {
                            pu.points(Points::new("P", vec![[pp.0, pp.1]]).color(COL_P).radius(7.0));
                            pu.text(
                                plot_label(
                                    "lbl_p",
                                    PlotPoint::new(pp.0, pp.1),
                                    RichText::new("P  ").strong().size(15.0).color(COL_P),
                                )
                                .color(COL_P)
                                .anchor(Align2::RIGHT_BOTTOM),
                            );
                        }
                        if let (Some(qq), false) = (q, self.real_double) {
                            pu.points(Points::new("Q", vec![[qq.0, qq.1]]).color(COL_Q).radius(7.0));
                            pu.text(
                                plot_label(
                                    "lbl_q",
                                    PlotPoint::new(qq.0, qq.1),
                                    RichText::new("  Q").strong().size(15.0).color(COL_Q),
                                )
                                .color(COL_Q)
                                .anchor(Align2::LEFT_TOP),
                            );
                        }
                    });
                if resp.response.clicked()
                    && let Some(pos) = resp.response.interact_pointer_pos()
                {
                    clicked_at = Some(resp.transform.value_from_position(pos));
                }
                ui.label(
                    RichText::new("Drag to pan, Ctrl+scroll to zoom, double-click to reset view.")
                        .color(MUTED)
                        .small(),
                );
            });

            ui.vertical(|ui| {
                Self::real_formulas(ui, &curve, &add);
            });
        });

        // Click → nearest point on the curve becomes P or Q.
        if let Some(c) = clicked_at {
            let best = branches
                .iter()
                .flatten()
                .min_by(|a, b| {
                    let da = (a[0] - c.x).powi(2) + (a[1] - c.y).powi(2);
                    let db = (b[0] - c.x).powi(2) + (b[1] - c.y).powi(2);
                    da.total_cmp(&db)
                })
                .copied();
            if let Some([x, y]) = best {
                match self.real_pick {
                    Pick::P => {
                        self.px = x;
                        self.p_lower = y < 0.0;
                    }
                    Pick::Q => {
                        self.qx = x;
                        self.q_lower = y < 0.0;
                        self.real_double = false;
                    }
                }
            }
        }
    }

    /// The formula panel next to the real plot.
    fn real_formulas(ui: &mut Ui, curve: &RealCurve, add: &ec::RealAddition) {
        let fmt = |p: ec::RealPoint| match p {
            Some((x, y)) => format!("({x:.4}, {y:.4})"),
            None => "𝒪 (point at infinity)".into(),
        };
        widgets::section(ui, "Curve");
        widgets::mono(ui, &format!("y² = x³ + ({:.2})·x + ({:.2})", curve.a, curve.b));
        let disc = curve.discriminant();
        let disc_txt = format!("Δ = −16(4a³ + 27b²) = {disc:.3}");
        if curve.is_smooth() {
            ui.label(RichText::new(format!("{disc_txt}  ✔ smooth")).color(OK));
        } else {
            ui.label(RichText::new(format!("{disc_txt}  ✖ singular")).color(DANGER));
        }
        let comps = if curve.discriminant() > 0.0 {
            "2 components (oval + branch)"
        } else {
            "1 component"
        };
        ui.label(RichText::new(format!("Shape: {comps}")).color(MUTED));

        widgets::section(ui, "Chord-and-tangent rule");
        egui::Grid::new("ec_real_vals")
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label(RichText::new("P").color(COL_P).strong());
                widgets::mono(ui, &fmt(add.p));
                ui.end_row();
                ui.label(RichText::new("Q").color(COL_Q).strong());
                widgets::mono(ui, &fmt(add.q));
                ui.end_row();
                ui.label("λ");
                match add.lambda {
                    Some(l) => widgets::mono(ui, &format!("{l:.4}")),
                    None => widgets::mono(ui, "∞ (vertical line)"),
                };
                ui.end_row();
                ui.label(RichText::new("−(P+Q)").color(COL_THIRD));
                widgets::mono(ui, &fmt(add.third));
                ui.end_row();
                ui.label(RichText::new("P+Q").color(COL_SUM).strong());
                widgets::mono(ui, &fmt(add.sum));
                ui.end_row();
            });
        ui.add_space(6.0);
        if add.is_tangent {
            widgets::mono(ui, "λ = (3x_P² + a) / (2y_P)     (tangent)");
        } else {
            widgets::mono(ui, "λ = (y_Q − y_P) / (x_Q − x_P)   (chord)");
        }
        widgets::mono(ui, "x_R = λ² − x_P − x_Q");
        widgets::mono(ui, "y_R = λ(x_P − x_R) − y_P");
        widgets::mono(ui, "P + Q = (x_R, y_R)");
        ui.add_space(6.0);
        widgets::note(
            ui,
            "Draw the line through P and Q. A cubic meets a line in exactly 3 points, so it hits the \
             curve once more at −(P+Q). Reflect that over the x-axis to get P+Q. If the line is \
             vertical, the third point is 'at infinity' 𝒪 — the identity of the group.",
        );
    }

    // =========================================================================================
    // Finite field
    // =========================================================================================

    fn rebuild_fp(&mut self) {
        self.fp_err = None;
        let built = (|| -> Result<FpData, String> {
            let p = parse_u64("p", &self.fp_p)?;
            if p > 20_011 {
                return Err("p must be ≤ 20011 here (plotting every point gets slow beyond that)".into());
            }
            let a = parse_mod("a", &self.fp_a, p.max(1))?;
            let b = parse_mod("b", &self.fp_b, p.max(1))?;
            let curve = FpCurve::new(p, a, b)?;
            let points = curve.points()?;
            let order = curve.group_order();
            let generators = if p <= 2_000 {
                curve.generators().ok().map(|g| g.len())
            } else {
                None
            };
            Ok(FpData {
                curve,
                points,
                order,
                hasse: curve.hasse_interval(),
                generators,
            })
        })();
        match built {
            Ok(d) => {
                // Default selection: P = first point of maximal order, Q = a point a bit later.
                let best = d.curve.best_base_point().ok().flatten();
                self.sel_p = best.and_then(|b| d.points.iter().position(|&x| x == b)).unwrap_or(0);
                self.sel_q = Self::nice_q(&d, self.sel_p);
                self.fp = Some(d);
            }
            Err(e) => {
                self.fp_err = Some(e);
                self.fp = None;
            }
        }
    }

    fn finite_ui(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            let mut enter = false;
            enter |= widgets::field(ui, "p", &mut self.fp_p, 70.0).lost_focus();
            enter |= widgets::field(ui, "a", &mut self.fp_a, 50.0).lost_focus();
            enter |= widgets::field(ui, "b", &mut self.fp_b, 50.0).lost_focus();
            let enter = enter && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if ui.button("Apply").clicked() || enter {
                self.rebuild_fp();
            }
            ui.separator();
            ui.label("Presets:");
            for (p, a, b, label) in [
                ("17", "2", "2", "F₁₇ textbook"),
                ("97", "2", "15", "F₉₇"),
                ("211", "-3", "7", "F₂₁₁"),
                ("1009", "7", "11", "F₁₀₀₉"),
            ] {
                if ui.button(label).clicked() {
                    self.fp_p = p.into();
                    self.fp_a = a.into();
                    self.fp_b = b.into();
                    self.rebuild_fp();
                }
            }
        });
        if let Some(e) = &self.fp_err {
            widgets::error(ui, e);
        }
        let Some(d) = &self.fp else {
            return;
        };
        if d.points.is_empty() {
            widgets::note(ui, "This curve has only the point at infinity.");
            return;
        }
        let curve = d.curve;
        let n_pts = d.points.len();
        self.sel_p = self.sel_p.min(n_pts - 1);
        self.sel_q = self.sel_q.min(n_pts - 1);
        let p_pt: FpPoint = Some(d.points[self.sel_p]);
        let q_pt: FpPoint = Some(d.points[self.sel_q]);
        let (sum, lambda) = curve.add_with_lambda(p_pt, q_pt);
        let third = curve.neg(sum);
        let ord_p = curve.point_order(p_pt);

        // Selection controls
        ui.horizontal(|ui| {
            ui.label(RichText::new("P").color(COL_P).strong());
            Self::point_combo(ui, "fp_sel_p", &d.points, &mut self.sel_p);
            ui.label(RichText::new("Q").color(COL_Q).strong());
            Self::point_combo(ui, "fp_sel_q", &d.points, &mut self.sel_q);
            if ui.button("Q = P").clicked() {
                self.sel_q = self.sel_p;
            }
            ui.separator();
            ui.label(RichText::new("Click a dot to set:").color(MUTED));
            ui.radio_value(&mut self.fp_pick, Pick::P, "P");
            ui.radio_value(&mut self.fp_pick, Pick::Q, "Q");
            ui.checkbox(&mut self.show_wrap_line, "show wrap-around line");
        });
        ui.horizontal(|ui| {
            ui.label("Multiples k·P, k up to");
            let max_k = ord_p.clamp(1, 400);
            if ui
                .add(egui::DragValue::new(&mut self.mult_k).range(1..=max_k))
                .changed()
            {
                self.anim_shown = self.mult_k;
                self.animating = false;
            }
            self.mult_k = self.mult_k.clamp(1, max_k);
            if ui
                .button(if self.animating { "⏸ Pause" } else { "▶ Animate" })
                .clicked()
            {
                if !self.animating && self.anim_shown >= self.mult_k {
                    self.anim_shown = 0;
                }
                self.animating = !self.animating;
            }
            if ui.button("Show all").clicked() {
                self.animating = false;
                self.anim_shown = self.mult_k;
            }
            ui.label(RichText::new(format!("showing 1·P … {}·P", self.anim_shown.min(self.mult_k))).color(MUTED));
        });

        // Animation tick: reveal one more multiple every 0.35 s.
        if self.animating {
            let now = ui.input(|i| i.time);
            if now - self.anim_last > 0.35 {
                self.anim_last = now;
                self.anim_shown += 1;
                if self.anim_shown >= self.mult_k {
                    self.anim_shown = self.mult_k;
                    self.animating = false;
                }
            }
            ui.ctx().request_repaint();
        }
        let shown = self.anim_shown.min(self.mult_k);
        let multiples: Vec<(u64, (u64, u64))> = curve
            .subgroup(p_pt, shown as usize)
            .into_iter()
            .enumerate()
            .filter_map(|(i, pt)| pt.map(|xy| (i as u64 + 1, xy)))
            .collect();

        let pf = curve.p as f64;
        let wrap_segments = if self.show_wrap_line {
            Self::wrap_line(&curve, p_pt, q_pt, lambda)
        } else {
            Vec::new()
        };
        // Over F_p the "line" y = λx + ν is just p dots (one per x), scattered by the mod-p wrap.
        let line_dots: Vec<[f64; 2]> = match (self.show_wrap_line, p_pt, lambda) {
            (true, Some((x1, y1)), Some(l)) if curve.p <= 5_000 => (0..curve.p)
                .map(|x| {
                    let dx = (x + curve.p - x1) % curve.p;
                    let y = (ec::mul_mod(l, dx, curve.p) + y1) % curve.p;
                    [x as f64, y as f64]
                })
                .collect(),
            _ => Vec::new(),
        };
        let avail = ui.available_width();
        let plot_w = (avail * 0.62).max(380.0);
        let mut clicked_at: Option<PlotPoint> = None;
        let small = curve.p <= 120;

        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.set_width(plot_w);
                let resp = Plot::new("ec_fp_plot")
                    .height(470.0)
                    .width(plot_w)
                    .legend(Legend::default())
                    .allow_scroll(false)
                    .data_aspect(1.0)
                    .include_x(-0.5)
                    // extra room on the right so the legend does not cover points
                    .include_x(pf * 1.38)
                    .include_y(-0.5)
                    .include_y(pf)
                    .show(ui, |pu| {
                        let dots: Vec<[f64; 2]> = d.points.iter().map(|&(x, y)| [x as f64, y as f64]).collect();
                        let r = if d.points.len() > 3000 {
                            1.2
                        } else if small {
                            3.5
                        } else {
                            2.2
                        };
                        pu.points(Points::new("points of E(F_p)", dots).color(COL_DOTS).radius(r));
                        // Symmetry axis y = p/2 (points come in pairs (x, y), (x, p − y)).
                        pu.line(
                            Line::new(
                                "symmetry y = p/2",
                                PlotPoints::new(vec![[0.0, pf / 2.0], [pf, pf / 2.0]]),
                            )
                            .color(Color32::from_gray(80))
                            .style(LineStyle::dotted_dense()),
                        );
                        if !line_dots.is_empty() {
                            pu.points(
                                Points::new("line mod p (p dots)", line_dots.clone())
                                    .color(WARN.gamma_multiply(0.7))
                                    .radius(1.3),
                            );
                        }
                        for (i, seg) in wrap_segments.iter().enumerate() {
                            let l = Line::new("line mod p", PlotPoints::new(seg.clone()))
                                .color(WARN.gamma_multiply(0.6))
                                .width(1.0);
                            pu.line(l.id(("wrap", i)));
                        }
                        if wrap_segments.is_empty()
                            && let (Some((x, _)), true) = (p_pt, lambda.is_none() && sum.is_none())
                        {
                            pu.add(VLine::new("vertical line → 𝒪", x as f64).color(WARN));
                        }
                        // Multiples k·P with a connecting path.
                        if !multiples.is_empty() {
                            let path: Vec<[f64; 2]> =
                                multiples.iter().map(|&(_, (x, y))| [x as f64, y as f64]).collect();
                            pu.line(
                                Line::new("path P → 2P → 3P …", PlotPoints::new(path.clone()))
                                    .color(COL_P.gamma_multiply(0.45))
                                    .width(1.0),
                            );
                            pu.points(
                                Points::new("multiples k·P", path)
                                    .color(COL_P.gamma_multiply(0.8))
                                    .radius(r + 1.5)
                                    .filled(false),
                            );
                            if multiples.len() <= 40 {
                                for &(k, (x, y)) in &multiples {
                                    pu.text(
                                        plot_label(
                                            ("k label", k),
                                            PlotPoint::new(x as f64, y as f64),
                                            format!(" {k}P"),
                                        )
                                        .color(MUTED)
                                        .anchor(Align2::LEFT_TOP),
                                    );
                                }
                            }
                        }
                        let mark = |pu: &mut egui_plot::PlotUi,
                                    name: &str,
                                    pt: FpPoint,
                                    col: Color32,
                                    shape: MarkerShape,
                                    lbl: &str,
                                    anchor: Align2| {
                            if let Some((x, y)) = pt {
                                pu.points(
                                    Points::new(name, vec![[x as f64, y as f64]])
                                        .color(col)
                                        .radius(7.0)
                                        .shape(shape),
                                );
                                pu.text(
                                    plot_label(
                                        format!("lbl {name}"),
                                        PlotPoint::new(x as f64, y as f64),
                                        RichText::new(lbl).strong().size(15.0).color(col),
                                    )
                                    .color(col)
                                    .anchor(anchor),
                                );
                            }
                        };
                        mark(
                            pu,
                            "−(P+Q)",
                            third,
                            COL_THIRD,
                            MarkerShape::Square,
                            "  −(P+Q)",
                            Align2::LEFT_BOTTOM,
                        );
                        mark(
                            pu,
                            "P + Q",
                            sum,
                            COL_SUM,
                            MarkerShape::Diamond,
                            "  P+Q",
                            Align2::LEFT_TOP,
                        );
                        mark(pu, "Q", q_pt, COL_Q, MarkerShape::Circle, "Q  ", Align2::RIGHT_TOP);
                        mark(pu, "P", p_pt, COL_P, MarkerShape::Circle, "P  ", Align2::RIGHT_BOTTOM);
                    });
                if resp.response.clicked()
                    && let Some(pos) = resp.response.interact_pointer_pos()
                {
                    // Convert the click to plot coordinates; accept only clicks near a dot (in pixels).
                    let v = resp.transform.value_from_position(pos);
                    let near = d.points.iter().enumerate().min_by(|(_, a), (_, b)| {
                        let da = (a.0 as f64 - v.x).powi(2) + (a.1 as f64 - v.y).powi(2);
                        let db = (b.0 as f64 - v.x).powi(2) + (b.1 as f64 - v.y).powi(2);
                        da.total_cmp(&db)
                    });
                    if let Some((idx, &(x, y))) = near {
                        let sp = resp.transform.position_from_point(&PlotPoint::new(x as f64, y as f64));
                        if sp.distance(pos) < 14.0 {
                            clicked_at = Some(PlotPoint::new(idx as f64, 0.0));
                        }
                    }
                }
                ui.label(
                    RichText::new(
                        "Each dot is a solution (x, y) of y² ≡ x³ + ax + b (mod p). Drag to pan, Ctrl+scroll to zoom.",
                    )
                    .color(MUTED)
                    .small(),
                );
            });

            ui.vertical(|ui| {
                widgets::section(ui, "Group E(F_p)");
                widgets::mono(ui, &format!("y² ≡ x³ + {}x + {}  (mod {})", curve.a, curve.b, curve.p));
                egui::Grid::new("ec_fp_info")
                    .num_columns(2)
                    .spacing([8.0, 4.0])
                    .show(ui, |ui| {
                        ui.label("#E (incl. 𝒪)");
                        ui.label(RichText::new(d.order.to_string()).strong().color(ACCENT));
                        ui.end_row();
                        ui.label("Hasse interval");
                        widgets::mono(ui, &format!("[{}, {}]  = p+1 ± 2√p", d.hasse.0, d.hasse.1));
                        ui.end_row();
                        ui.label("Hasse check");
                        if curve.hasse_ok(d.order) {
                            ui.label(
                                RichText::new(format!(
                                    "✔ |#E − (p+1)| = {} ≤ 2√p",
                                    (d.order as i64 - curve.p as i64 - 1).abs()
                                ))
                                .color(OK),
                            );
                        } else {
                            ui.label(RichText::new("✖ violated (bug!)").color(DANGER));
                        }
                        ui.end_row();
                        ui.label("factor(#E)");
                        let f: Vec<String> = ec::factor_u64(d.order)
                            .iter()
                            .map(|&(q, e)| if e == 1 { q.to_string() } else { format!("{q}^{e}") })
                            .collect();
                        widgets::mono(ui, &f.join(" · "));
                        ui.end_row();
                        ui.label("generators");
                        match d.generators {
                            Some(0) => ui.label("none (group not cyclic)"),
                            Some(g) => ui.label(format!("{g} points generate the whole group")),
                            None => ui.label(RichText::new("(skipped for p > 2000)").color(MUTED)),
                        };
                        ui.end_row();
                    });

                widgets::section(ui, "Addition mod p");
                egui::Grid::new("ec_fp_add")
                    .num_columns(2)
                    .spacing([8.0, 4.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("P").color(COL_P).strong());
                        widgets::mono(ui, &format!("{}   ord = {ord_p}", ec::fmt_point(p_pt)));
                        ui.end_row();
                        ui.label(RichText::new("Q").color(COL_Q).strong());
                        widgets::mono(
                            ui,
                            &format!("{}   ord = {}", ec::fmt_point(q_pt), curve.point_order(q_pt)),
                        );
                        ui.end_row();
                        ui.label("λ");
                        widgets::mono(
                            ui,
                            &lambda.map_or("— (vertical line)".to_string(), |l| format!("{l}  (mod {})", curve.p)),
                        );
                        ui.end_row();
                        ui.label(RichText::new("P+Q").color(COL_SUM).strong());
                        widgets::mono(ui, &ec::fmt_point(sum));
                        ui.end_row();
                    });
                widgets::mono(
                    ui,
                    if p_pt == q_pt {
                        "λ = (3x² + a)·(2y)⁻¹ mod p"
                    } else {
                        "λ = (y_Q − y_P)·(x_Q − x_P)⁻¹ mod p"
                    },
                );
                widgets::mono(ui, "x_R = λ² − x_P − x_Q,  y_R = λ(x_P − x_R) − y_P");

                widgets::section(ui, "Multiples of P");
                let list: Vec<String> = multiples
                    .iter()
                    .take(16)
                    .map(|&(k, xy)| format!("{k}P={}", ec::fmt_point(Some(xy))))
                    .collect();
                let more = if multiples.len() > 16 { " …" } else { "" };
                widgets::mono(ui, &format!("{}{more}", list.join("  ")));
                ui.label(
                    RichText::new(format!(
                        "{ord_p}·P = 𝒪 — the multiples cycle with period ord(P) = {ord_p}."
                    ))
                    .color(MUTED),
                );
                widgets::note(
                    ui,
                    "No visible pattern: k·P jumps around 'randomly'. Going forward (k → k·P) is fast; going \
                     back (k·P → k) is the elliptic-curve discrete log problem (ECDLP) — the basis of ECC.",
                );
            });
        });

        if let Some(c) = clicked_at {
            let idx = c.x as usize;
            match self.fp_pick {
                Pick::P => self.sel_p = idx,
                Pick::Q => self.sel_q = idx,
            }
            self.anim_shown = self.mult_k;
        }
    }

    /// Pick a default Q whose line through P wraps only a few times (λ close to 0 mod p, but not 0).
    fn nice_q(d: &FpData, sel_p: usize) -> usize {
        let Some(&p) = d.points.get(sel_p) else { return 0 };
        let pm = d.curve.p;
        d.points
            .iter()
            .enumerate()
            .filter(|(_, q)| q.0 != p.0)
            .filter_map(|(i, &q)| {
                let (_, l) = d.curve.add_with_lambda(Some(p), Some(q));
                let l = l?;
                let dist = l.min(pm - l);
                // prefer |λ| = 2 or 3; distance from 2.5 as the score
                (dist > 0).then_some((i, (dist as f64 - 2.5).abs()))
            })
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .map_or(0, |(i, _)| i)
    }

    /// A combo box listing all points (by index).
    fn point_combo(ui: &mut Ui, id: &str, points: &[(u64, u64)], sel: &mut usize) {
        let cur = points.get(*sel).map(|&p| ec::fmt_point(Some(p))).unwrap_or_default();
        egui::ComboBox::from_id_salt(id)
            .selected_text(cur)
            .height(300.0)
            .show_ui(ui, |ui| {
                for (i, &pt) in points.iter().enumerate() {
                    ui.selectable_value(sel, i, ec::fmt_point(Some(pt)));
                }
            });
    }

    /// The line through P and Q "wraps around" mod p: y = λx + ν reduced mod p becomes several
    /// parallel segments. Returns those segments (empty if there would be too many to draw).
    fn wrap_line(curve: &FpCurve, p: FpPoint, q: FpPoint, lambda: Option<u64>) -> Vec<Vec<[f64; 2]>> {
        let (Some((x1, y1)), Some(_), Some(l)) = (p, q, lambda) else {
            return Vec::new();
        };
        let pm = curve.p as f64;
        // Use the representative of λ closest to 0 → fewest wraps.
        let lam = if l > curve.p / 2 { l as f64 - pm } else { l as f64 };
        let nu = y1 as f64 - lam * x1 as f64;
        if lam == 0.0 {
            let y = nu.rem_euclid(pm);
            return vec![vec![[0.0, y], [pm, y]]];
        }
        // y(x) = lam·x + nu over x ∈ [0, p]; it crosses k·p for k in a range.
        let (ya, yb) = (nu, lam * pm + nu);
        let (lo, hi) = (ya.min(yb), ya.max(yb));
        let k_lo = (lo / pm).floor() as i64;
        let k_hi = (hi / pm).floor() as i64;
        if k_hi - k_lo > 12 {
            return Vec::new();
        }
        let mut segs = Vec::new();
        for k in k_lo..=k_hi {
            // x where y = k·p and y = (k+1)·p
            let xa = ((k as f64) * pm - nu) / lam;
            let xb = ((k as f64 + 1.0) * pm - nu) / lam;
            let (s, e) = (xa.min(xb).max(0.0), xa.max(xb).min(pm));
            if e > s {
                let shift = k as f64 * pm;
                segs.push(vec![[s, lam * s + nu - shift], [e, lam * e + nu - shift]]);
            }
        }
        segs
    }

    // =========================================================================================
    // Key formation
    // =========================================================================================

    fn rebuild_keys(&mut self) {
        self.key_err = None;
        let built = (|| -> Result<KeyData, String> {
            let p = parse_u64("p", &self.key_p)?;
            if p > 5_000 {
                return Err("keep p ≤ 5000 for the toy key demo".into());
            }
            let a = parse_mod("a", &self.key_a, p.max(1))?;
            let b = parse_mod("b", &self.key_b, p.max(1))?;
            let curve = FpCurve::new(p, a, b)?;
            let points = curve.points()?;
            if points.is_empty() {
                return Err("curve has no affine points".into());
            }
            Ok(KeyData {
                curve,
                points,
                order: curve.group_order(),
            })
        })();
        match built {
            Ok(d) => {
                // Prefer the textbook generator (5, 1) when present, else a point of maximal order.
                let best = if d.points.contains(&(5, 1)) && d.curve.point_order(Some((5, 1))) == d.order {
                    Some((5, 1))
                } else {
                    d.curve.best_base_point().ok().flatten()
                };
                self.key_g = best.and_then(|b| d.points.iter().position(|&x| x == b)).unwrap_or(0);
                self.key = Some(d);
            }
            Err(e) => {
                self.key_err = Some(e);
                self.key = None;
            }
        }
    }

    fn keys_ui(&mut self, ui: &mut Ui) {
        widgets::experimental_banner(ui);
        ui.label(
            RichText::new("Toy curve with tiny numbers so every step is visible. Anyone can brute-force these keys.")
                .color(MUTED),
        );
        ui.horizontal(|ui| {
            widgets::field(ui, "p", &mut self.key_p, 60.0);
            widgets::field(ui, "a", &mut self.key_a, 40.0);
            widgets::field(ui, "b", &mut self.key_b, 40.0);
            if ui.button("Apply").clicked() {
                self.rebuild_keys();
            }
            if ui.button("Textbook F₁₇, G = (5,1)").clicked() {
                self.key_p = "17".into();
                self.key_a = "2".into();
                self.key_b = "2".into();
                self.rebuild_keys();
            }
        });
        if let Some(e) = &self.key_err {
            widgets::error(ui, e);
        }
        let Some(d) = &self.key else {
            Self::real_world_section(ui);
            return;
        };
        let curve = d.curve;
        self.key_g = self.key_g.min(d.points.len() - 1);
        let g: FpPoint = Some(d.points[self.key_g]);
        let n = curve.point_order(g);

        ui.horizontal(|ui| {
            ui.label("Base point G");
            Self::point_combo(ui, "key_g", &d.points, &mut self.key_g);
            ui.label(RichText::new(format!("ord(G) = n = {n},  #E = {}", d.order)).color(MUTED));
        });

        widgets::section(ui, "1. Private key → public key");
        ui.horizontal(|ui| {
            ui.label("private key k =");
            ui.add(egui::DragValue::new(&mut self.key_k).range(1..=n.max(2) - 1));
            ui.label(RichText::new(format!("(secret, 1 ≤ k < n = {n})")).color(MUTED));
            if ui.button("🎲 random").clicked() {
                // Not cryptographic randomness — fine for a toy. Uses the frame time as a seed.
                let t = ui.input(|i| i.time).to_bits();
                self.key_k = 1 + (t.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 11) % (n.max(2) - 1);
            }
        });
        self.key_k = self.key_k.clamp(1, n.max(2) - 1);
        let kp: ToyKeyPair = ec::toy_keypair(&curve, g, self.key_k);

        ui.horizontal_top(|ui| {
            let w = (ui.available_width() * 0.5).max(340.0);
            ui.vertical(|ui| {
                ui.set_width(w);
                ui.label(format!(
                    "k = {} = 0b{:b}  → double-and-add, MSB first:",
                    kp.private_k, kp.private_k
                ));
                Self::trace_grid(ui, "key_trace", &kp.trace);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Public key Q = k·G =").strong());
                    ui.label(
                        RichText::new(ec::fmt_point(kp.public_q))
                            .strong()
                            .monospace()
                            .color(COL_SUM),
                    );
                });
                ui.label(
                    RichText::new(format!(
                        "{} steps instead of {} additions. For a 256-bit k: ~384 steps instead of 2²⁵⁶.",
                        kp.trace.len(),
                        kp.private_k.saturating_sub(1)
                    ))
                    .color(MUTED),
                );
            });
            ui.vertical(|ui| {
                // Small plot: all points, G, the visited accumulators, and Q.
                let visited: Vec<[f64; 2]> = kp
                    .trace
                    .iter()
                    .filter_map(|s| s.point.map(|(x, y)| [x as f64, y as f64]))
                    .collect();
                let dots: Vec<[f64; 2]> = d.points.iter().map(|&(x, y)| [x as f64, y as f64]).collect();
                let pf = curve.p as f64;
                Plot::new("ec_key_plot")
                    .height(300.0)
                    .legend(Legend::default())
                    .allow_scroll(false)
                    .data_aspect(1.0)
                    .include_x(-0.5)
                    .include_x(pf)
                    .include_y(-0.5)
                    .include_y(pf)
                    .show(ui, |pu| {
                        pu.points(Points::new("E(F_p)", dots).color(COL_DOTS).radius(3.0));
                        pu.line(
                            Line::new("accumulator path", PlotPoints::new(visited.clone()))
                                .color(COL_P.gamma_multiply(0.5)),
                        );
                        pu.points(
                            Points::new("accumulator path", visited)
                                .color(COL_P)
                                .radius(4.0)
                                .filled(false),
                        );
                        if let Some((x, y)) = g {
                            pu.points(Points::new("G", vec![[x as f64, y as f64]]).color(COL_Q).radius(7.0));
                            pu.text(
                                plot_label(
                                    "lg",
                                    PlotPoint::new(x as f64, y as f64),
                                    RichText::new("G  ").strong().size(15.0).color(COL_Q),
                                )
                                .color(COL_Q)
                                .anchor(Align2::RIGHT_BOTTOM),
                            );
                        }
                        if let Some((x, y)) = kp.public_q {
                            pu.points(
                                Points::new("Q = k·G", vec![[x as f64, y as f64]])
                                    .color(COL_SUM)
                                    .radius(8.0)
                                    .shape(MarkerShape::Diamond),
                            );
                            pu.text(
                                plot_label(
                                    "lq",
                                    PlotPoint::new(x as f64, y as f64),
                                    RichText::new("  Q").strong().size(15.0).color(COL_SUM),
                                )
                                .color(COL_SUM)
                                .anchor(Align2::LEFT_TOP),
                            );
                        }
                    });
            });
        });

        // Eve's view: brute-force the discrete log (feasible only because the curve is tiny).
        let mut tries = 0u64;
        let mut acc: FpPoint = None;
        let mut found = None;
        while tries < n {
            tries += 1;
            acc = curve.add(acc, g);
            if acc == kp.public_q {
                found = Some(tries);
                break;
            }
        }
        if let Some(k) = found {
            ui.label(
                RichText::new(format!(
                    "⚠ Eve recovers k = {k} from Q by trying G, 2G, 3G, … in {tries} steps. On P-256 or Curve25519 that would take ~2¹²⁸ steps."
                ))
                .color(WARN),
            );
        }

        widgets::section(ui, "2. Toy ECDH: Alice and Bob agree on a secret point");
        ui.horizontal(|ui| {
            ui.label("Alice's secret a =");
            ui.add(egui::DragValue::new(&mut self.alice_a).range(1..=n.max(2) - 1));
            ui.add_space(16.0);
            ui.label("Bob's secret b =");
            ui.add(egui::DragValue::new(&mut self.bob_b).range(1..=n.max(2) - 1));
        });
        self.alice_a = self.alice_a.clamp(1, n.max(2) - 1);
        self.bob_b = self.bob_b.clamp(1, n.max(2) - 1);
        let dh: ToyEcdh = ec::toy_ecdh(&curve, g, self.alice_a, self.bob_b);
        egui::Grid::new("ecdh_grid")
            .num_columns(3)
            .striped(true)
            .spacing([24.0, 4.0])
            .show(ui, |ui| {
                ui.label("");
                ui.label(RichText::new("Alice").strong().color(COL_P));
                ui.label(RichText::new("Bob").strong().color(COL_Q));
                ui.end_row();
                ui.label("secret scalar");
                mono_nowrap(ui, &format!("a = {}", self.alice_a));
                mono_nowrap(ui, &format!("b = {}", self.bob_b));
                ui.end_row();
                ui.label("public point (sent in the clear)");
                mono_nowrap(ui, &format!("A = a·G = {}", ec::fmt_point(dh.alice.public_q)));
                mono_nowrap(ui, &format!("B = b·G = {}", ec::fmt_point(dh.bob.public_q)));
                ui.end_row();
                ui.label("shared secret");
                mono_nowrap(ui, &format!("a·B = {}", ec::fmt_point(dh.alice_shared)));
                mono_nowrap(ui, &format!("b·A = {}", ec::fmt_point(dh.bob_shared)));
                ui.end_row();
            });
        if dh.agree() {
            ui.label(
                RichText::new(format!(
                    "✔ Both get the same point (a·b)·G = {}",
                    ec::fmt_point(dh.alice_shared)
                ))
                .color(OK)
                .strong(),
            );
        } else {
            widgets::error(ui, "Shared points differ — this should never happen.");
        }
        widgets::note(
            ui,
            "Why it works: a·(b·G) = b·(a·G) = (ab)·G. An eavesdropper sees G, A and B but would need to solve \
             the discrete log to get a or b. Real protocols then hash the shared x-coordinate into a key (KDF).",
        );

        Self::real_world_section(ui);
    }

    /// Table of double-and-add steps.
    fn trace_grid(ui: &mut Ui, id: &str, trace: &[ScalarStep]) {
        egui::Grid::new(id)
            .num_columns(4)
            .striped(true)
            .spacing([14.0, 2.0])
            .show(ui, |ui| {
                ui.label(RichText::new("bit").strong());
                ui.label(RichText::new("operation").strong());
                ui.label(RichText::new("acc =").strong());
                ui.label(RichText::new("point").strong());
                ui.end_row();
                for s in trace {
                    ui.label(s.bit.to_string());
                    let (txt, col) = if s.op == "double" {
                        ("double  acc ← 2·acc", ACCENT)
                    } else {
                        ("add     acc ← acc + G", COL_Q)
                    };
                    ui.label(RichText::new(txt).monospace().color(col));
                    ui.label(RichText::new(format!("{}·G", s.coeff)).monospace());
                    ui.label(RichText::new(ec::fmt_point(s.point)).monospace());
                    ui.end_row();
                }
            });
    }

    /// Real, standardized curves (text only) + the recommendation.
    fn real_world_section(ui: &mut Ui) {
        widgets::section(ui, "3. Real-world curves (vetted)");
        ui.horizontal_wrapped(|ui| {
            widgets::vetted_badge(ui, "X25519 (Curve25519) — the vetted default for key exchange");
            widgets::vetted_badge(ui, "P-256 / ECDSA — NIST-standardized, widely deployed");
        });
        ui.label(
            RichText::new(
                "Same math as above, but p has ~256 bits and n ≈ 2²⁵², so brute force needs ~2¹²⁸ operations. \
                 Use audited libraries (e.g. x25519-dalek, p256) — never hand-rolled curve code.",
            )
            .color(MUTED),
        );
        for info in [&ec::CURVE25519_INFO, &ec::P256_INFO] {
            egui::CollapsingHeader::new(RichText::new(info.name).strong())
                .default_open(true)
                .id_salt(info.name)
                .show(ui, |ui| {
                    widgets::mono(ui, info.form);
                    egui::Grid::new(("named_curve", info.name))
                        .num_columns(2)
                        .spacing([10.0, 2.0])
                        .show(ui, |ui| {
                            for (k, v) in info.params {
                                ui.label(RichText::new(*k).color(MUTED));
                                widgets::mono(ui, v);
                                ui.end_row();
                            }
                        });
                    ui.label(RichText::new(info.notes).color(MUTED));
                });
        }
        widgets::note(
            ui,
            "Post-quantum note: Shor's algorithm breaks ECDLP on a large quantum computer. Hybrid X25519 + ML-KEM \
             key exchange is the recommended transition path.",
        );
    }
}
