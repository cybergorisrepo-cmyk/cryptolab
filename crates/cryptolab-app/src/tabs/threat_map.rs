//! Threat Map — think like a defender: which attacks matter most for a given target, and which
//! defenses buy the most risk reduction.
//!
//! Pick a target (Bank, E-commerce, Laptop, Phone, Email, AI agents) and see:
//!
//! * a 5×5 risk matrix (likelihood × impact) with every attack plotted as a numbered dot,
//! * the attack list sorted by risk, with descriptions, MITRE ATT&CK / ATLAS IDs and defenses,
//! * a bar chart of total risk per category,
//! * a deduplicated "defense plan" ranked by how much risk each defense covers.
//!
//! All data lives in `cryptolab_core::threats` (pure static data); this file only draws it.

use cryptolab_core::threats::{self, Attack, Category, RiskLevel, Target};
use egui::text::LayoutJob;
use egui::{Align, Align2, Color32, FontId, Layout, Pos2, RichText, Sense, Stroke, StrokeKind, TextFormat, Ui, Vec2};
use egui_plot::{Bar, BarChart};

use crate::widgets::{self, ACCENT, DANGER, MUTED, OK, WARN};

/// Color used to mark AI-driven attacks (ring around the dot, "AI" tag).
const AI_COLOR: Color32 = Color32::from_rgb(0xff, 0x6e, 0xff);

/// State of the Threat Map tab (selected target, filter and highlighted attack).
pub struct ThreatMapTab {
    /// Currently selected target.
    target: Target,
    /// "AI-driven only" filter.
    ai_only: bool,
    /// Attack highlighted by clicking a dot in the matrix (by name).
    selected: Option<&'static str>,
    /// Set for one frame after a click so that attack's details pop open.
    pending_open: Option<&'static str>,
}

impl Default for ThreatMapTab {
    fn default() -> Self {
        // First open: Bank selected, everything visible.
        // Optional: CRYPTOLAB_THREAT_TARGET=bank|ecommerce|laptop|phone|email|ai opens another
        // target (handy for screenshots). Unknown values fall back to Bank.
        let target = std::env::var("CRYPTOLAB_THREAT_TARGET")
            .ok()
            .and_then(|v| Target::from_key(&v))
            .unwrap_or(Target::Bank);
        Self {
            target,
            ai_only: false,
            selected: None,
            pending_open: None,
        }
    }
}

/// One color per attack category (same order as `Category::ALL`).
fn category_color(c: Category) -> Color32 {
    match c {
        Category::PhishingSocial => Color32::from_rgb(0xff, 0x8a, 0x65),
        Category::Credential => Color32::from_rgb(0xff, 0xd5, 0x4f),
        Category::Malware => Color32::from_rgb(0xe5, 0x39, 0x35),
        Category::Network => Color32::from_rgb(0x64, 0x8f, 0xff),
        Category::SupplyChain => Color32::from_rgb(0x81, 0xc7, 0x84),
        Category::Fraud => Color32::from_rgb(0xf0, 0x62, 0x92),
        Category::Physical => Color32::from_rgb(0xa1, 0x88, 0x7f),
        Category::CryptoQuantum => Color32::from_rgb(0x26, 0xc6, 0xda),
        Category::AiDriven => Color32::from_rgb(0xce, 0x93, 0xd8),
    }
}

/// Text color for a risk band.
fn level_color(l: RiskLevel) -> Color32 {
    match l {
        RiskLevel::Low => OK,
        RiskLevel::Medium => Color32::from_rgb(0xd4, 0xe1, 0x57),
        RiskLevel::High => WARN,
        RiskLevel::Critical => DANGER,
    }
}

/// Dark background of a matrix cell, by risk band.
fn cell_fill(score: u8) -> Color32 {
    match RiskLevel::from_score(score) {
        RiskLevel::Low => Color32::from_rgb(0x1f, 0x3d, 0x26),
        RiskLevel::Medium => Color32::from_rgb(0x4a, 0x4a, 0x1c),
        RiskLevel::High => Color32::from_rgb(0x5e, 0x36, 0x16),
        RiskLevel::Critical => Color32::from_rgb(0x66, 0x1d, 0x22),
    }
}

/// A small rounded "chip" label. Returns the label's response (for hover text).
///
/// Call it inside `horizontal_wrapped`: a chip that no longer fits on the current row starts a
/// new row, and its text never wraps (otherwise egui squeezes it into one letter per line).
fn chip(ui: &mut Ui, text: &str, fg: Color32, bg: Color32, monospace: bool) -> egui::Response {
    // Measure the chip first: text width + inner margin (2 × 7 px) + stroke and a little slack.
    let font = if monospace {
        FontId::monospace(12.0)
    } else {
        FontId::proportional(12.0)
    };
    let text_w = ui.fonts_mut(|f| f.layout_no_wrap(text.to_owned(), font, fg).size().x);
    if text_w + 18.0 > ui.available_size_before_wrap().x {
        ui.end_row();
    }
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, fg.gamma_multiply(0.6)))
        .corner_radius(9.0)
        .inner_margin(egui::Margin::symmetric(7, 2))
        .show(ui, |ui| {
            let mut t = RichText::new(text).color(fg).size(12.0);
            if monospace {
                t = t.monospace();
            }
            ui.add(egui::Label::new(t).wrap_mode(egui::TextWrapMode::Extend))
        })
        .inner
}

impl ThreatMapTab {
    /// Draw the tab (called every frame).
    pub fn ui(&mut self, ui: &mut Ui) {
        egui::ScrollArea::vertical()
            .id_salt("threat_map_scroll")
            .auto_shrink(false)
            .show(ui, |ui| self.body(ui));
    }

    fn body(&mut self, ui: &mut Ui) {
        widgets::header(
            ui,
            "🛡 Threat Map",
            "Who attacks what, how likely, how bad — and which standard defenses stop it (incl. AI-driven and quantum threats).",
        );

        // ---- Target selector: big buttons ---------------------------------
        // Six 150 px buttons need ~940 px; `horizontal_wrapped` moves extras to a second row
        // instead of clipping them when the window is narrower than that.
        ui.horizontal_wrapped(|ui| {
            for t in Target::ALL {
                let selected = self.target == t;
                let text = RichText::new(t.label()).size(17.0).strong().color(if selected {
                    Color32::BLACK
                } else {
                    Color32::WHITE
                });
                let mut b = egui::Button::new(text)
                    .min_size(Vec2::new(150.0, 34.0))
                    .corner_radius(8.0);
                if selected {
                    b = b.fill(ACCENT);
                }
                let summary = threats::profile(t).summary;
                if ui.add(b).on_hover_text(summary).clicked() && !selected {
                    self.target = t;
                    self.selected = None;
                }
            }
        });

        let profile = threats::profile(self.target);
        let ranked = threats::attacks_by_risk(self.target, false);
        let total = threats::total_risk(self.target);
        let n_ai = ranked.iter().filter(|a| a.ai_driven).count();

        ui.add_space(4.0);
        ui.label(RichText::new(profile.summary).italics());
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Assets:").strong());
            for a in profile.assets {
                chip(
                    ui,
                    a,
                    Color32::from_rgb(0xcf, 0xd8, 0xdc),
                    Color32::from_rgb(0x26, 0x32, 0x38),
                    false,
                );
            }
        });
        ui.label(
            RichText::new(format!(
                "⚠ {}  |  {} attacks · {} AI-driven · total risk {} pts",
                threats::DISCLAIMER,
                ranked.len(),
                n_ai,
                total
            ))
            .size(11.5)
            .color(MUTED),
        );
        ui.add_space(4.0);

        // ---- Two columns: matrix + chart (left), attack list (right) -------
        let left_w = 340.0;
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(Vec2::new(left_w, 0.0), Layout::top_down(Align::Min), |ui| {
                ui.set_width(left_w);
                widgets::section(ui, "Risk matrix (likelihood × impact)");
                self.risk_matrix(ui, &ranked, left_w);
                widgets::section(ui, "Risk by category");
                self.category_chart(ui);
            });
            ui.separator();
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    widgets::section(ui, "Attacks, highest risk first");
                    ui.add_space(12.0);
                    ui.checkbox(&mut self.ai_only, RichText::new("AI-driven only").color(AI_COLOR));
                });
                egui::ScrollArea::vertical()
                    .id_salt("threat_attack_list")
                    .max_height(470.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| self.attack_list(ui, &ranked));
            });
        });

        ui.separator();
        self.defense_plan(ui, total);
        self.pending_open = None;
    }

    // ------------------------------------------------------------------ matrix

    fn risk_matrix(&mut self, ui: &mut Ui, ranked: &[&'static Attack], width: f32) {
        let margin_left = 34.0;
        let margin_bottom = 34.0;
        let cell = ((width - margin_left - 6.0) / 5.0).floor().min(48.0);
        let size = Vec2::new(width, cell * 5.0 + margin_bottom + 4.0);
        let (response, painter) = ui.allocate_painter(size, Sense::click());
        let origin = response.rect.min + Vec2::new(margin_left, 2.0);
        let font = FontId::proportional(11.0);

        // Cell rectangle for (likelihood l, impact i), both 1..=5. Impact grows upward.
        let cell_rect = |l: u8, i: u8| {
            let x = origin.x + (l as f32 - 1.0) * cell;
            let y = origin.y + (5.0 - i as f32) * cell;
            egui::Rect::from_min_size(Pos2::new(x, y), Vec2::splat(cell))
        };

        // Background cells with their score in the corner.
        for l in 1..=5u8 {
            for i in 1..=5u8 {
                let r = cell_rect(l, i).shrink(1.0);
                painter.rect_filled(r, 3.0, cell_fill(l * i));
                painter.text(
                    r.left_top() + Vec2::new(3.0, 2.0),
                    Align2::LEFT_TOP,
                    l * i,
                    font.clone(),
                    Color32::from_white_alpha(70),
                );
            }
        }
        // Axis labels.
        for k in 1..=5u8 {
            let r = cell_rect(k, 1);
            painter.text(
                Pos2::new(r.center().x, r.bottom() + 3.0),
                Align2::CENTER_TOP,
                k,
                font.clone(),
                MUTED,
            );
            let r = cell_rect(1, k);
            painter.text(
                Pos2::new(r.left() - 6.0, r.center().y),
                Align2::RIGHT_CENTER,
                k,
                font.clone(),
                MUTED,
            );
        }
        let grid_bottom = origin.y + 5.0 * cell;
        painter.text(
            Pos2::new(origin.x + 2.5 * cell, grid_bottom + 18.0),
            Align2::CENTER_TOP,
            "Likelihood →",
            font.clone(),
            MUTED,
        );
        // Vertical "Impact" label: stack letters to avoid needing text rotation.
        painter.text(
            Pos2::new(response.rect.left() + 6.0, origin.y + 2.5 * cell),
            Align2::CENTER_CENTER,
            "I\nm\np\na\nc\nt\n↑",
            font.clone(),
            MUTED,
        );

        // Dots: group attacks by cell, lay them out in a small grid inside the cell.
        let radius = (cell * 0.15).clamp(7.0, 11.0);
        let mut dots: Vec<(Pos2, usize)> = Vec::new(); // (center, rank index)
        for l in 1..=5u8 {
            for i in 1..=5u8 {
                let in_cell: Vec<usize> = ranked
                    .iter()
                    .enumerate()
                    .filter(|(_, a)| a.likelihood == l && a.impact == i)
                    .map(|(k, _)| k)
                    .collect();
                if in_cell.is_empty() {
                    continue;
                }
                let r = cell_rect(l, i);
                let per_row = 3usize.min(in_cell.len());
                let rows = in_cell.len().div_ceil(per_row);
                let step = radius * 2.3;
                for (j, &k) in in_cell.iter().enumerate() {
                    let (row, col) = (j / per_row, j % per_row);
                    let n_in_row = per_row.min(in_cell.len() - row * per_row);
                    let x = r.center().x + (col as f32 - (n_in_row as f32 - 1.0) / 2.0) * step;
                    let y = r.center().y + 4.0 + (row as f32 - (rows as f32 - 1.0) / 2.0) * step;
                    dots.push((Pos2::new(x, y), k));
                }
            }
        }

        let hover = response.hover_pos();
        let mut hovered: Option<usize> = None;
        for &(c, k) in &dots {
            let a = ranked[k];
            let dim = self.ai_only && !a.ai_driven;
            let mut fill = category_color(a.category);
            if dim {
                fill = fill.gamma_multiply(0.25);
            }
            if a.ai_driven {
                painter.circle_stroke(c, radius + 2.5, Stroke::new(2.0, AI_COLOR));
            }
            painter.circle(c, radius, fill, Stroke::new(1.2, Color32::BLACK));
            if self.selected == Some(a.name) {
                painter.circle_stroke(c, radius + 5.0, Stroke::new(2.0, Color32::WHITE));
            }
            painter.text(
                c,
                Align2::CENTER_CENTER,
                k + 1,
                FontId::proportional(radius * 1.15),
                if dim { Color32::from_gray(90) } else { Color32::BLACK },
            );
            if hover.is_some_and(|p| p.distance(c) <= radius + 2.0) {
                hovered = Some(k);
            }
        }
        // Thin frame around the grid.
        painter.rect_stroke(
            egui::Rect::from_min_size(origin, Vec2::splat(cell * 5.0)),
            3.0,
            Stroke::new(1.0, Color32::from_gray(90)),
            StrokeKind::Outside,
        );

        if let Some(k) = hovered {
            let a = ranked[k];
            if response.clicked() {
                self.selected = Some(a.name);
                self.pending_open = Some(a.name);
                if self.ai_only && !a.ai_driven {
                    self.ai_only = false; // make sure the clicked attack is visible in the list
                }
            }
            response.on_hover_text_at_pointer(format!(
                "#{} {}\n{} · L{} × I{} = {} ({}){}\nClick to open its details",
                k + 1,
                a.name,
                a.category.label(),
                a.likelihood,
                a.impact,
                a.risk(),
                a.level().label(),
                if a.ai_driven { " · AI-driven" } else { "" }
            ));
        }

        // Legend: categories present for this target + the AI ring.
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            for c in Category::ALL {
                if ranked.iter().any(|a| a.category == c) {
                    // One label per category so the dot never wraps away from its name.
                    let mut job = LayoutJob::default();
                    job.append(
                        "● ",
                        0.0,
                        TextFormat::simple(FontId::proportional(11.5), category_color(c)),
                    );
                    job.append(
                        c.label(),
                        0.0,
                        TextFormat::simple(FontId::proportional(11.5), Color32::from_gray(200)),
                    );
                    ui.add(egui::Label::new(job).extend());
                }
            }
            ui.label(RichText::new("◯ AI-driven").color(AI_COLOR).size(11.5));
        });
    }

    // ------------------------------------------------------------------- chart

    fn category_chart(&self, ui: &mut Ui) {
        // Only categories that actually occur for this target, so each bar gets room for its label.
        let totals = threats::risk_by_category(self.target);
        let present: Vec<(Category, u32)> = Category::ALL
            .iter()
            .zip(totals)
            .filter(|(_, v)| *v > 0)
            .map(|(c, v)| (*c, v))
            .collect();
        let n = present.len();
        let bars: Vec<Bar> = present
            .iter()
            .enumerate()
            .map(|(i, (c, v))| {
                Bar::new(i as f64, *v as f64)
                    .name(c.label())
                    .fill(category_color(*c))
                    .width(0.7)
            })
            .collect();
        let labels: Vec<&'static str> = present.iter().map(|(c, _)| c.short()).collect();
        widgets::static_plot(("threat_cat_chart", self.target.label()))
            .height(135.0)
            .allow_double_click_reset(false)
            .include_y(0.0)
            .default_x_bounds(-0.6, n as f64 - 0.4)
            .show_grid([false, true])
            .y_axis_label("risk pts")
            // One x-axis mark per bar (integer positions 0..n).
            .x_grid_spacer(move |_input| {
                (0..n)
                    .map(|i| egui_plot::GridMark {
                        value: i as f64,
                        step_size: 1.0,
                    })
                    .collect()
            })
            // Custom x axis: category names under the bars. The default x-axis only shows
            // labels at least 60 px apart, so we allow tighter spacing.
            .custom_x_axes(vec![
                egui_plot::AxisHints::new_x()
                    .label_spacing(20.0..=30.0)
                    .formatter(move |mark, _range| {
                        let i = mark.value.round();
                        if (mark.value - i).abs() < 1e-6 && i >= 0.0 && (i as usize) < labels.len() {
                            labels[i as usize].to_string()
                        } else {
                            String::new()
                        }
                    }),
            ])
            .show(ui, |plot_ui| {
                plot_ui.bar_chart(
                    BarChart::new("Risk by category", bars)
                        .element_formatter(Box::new(|bar, _| format!("{}: {} pts", bar.name, bar.value))),
                );
            });
    }

    // ------------------------------------------------------------- attack list

    fn attack_list(&mut self, ui: &mut Ui, ranked: &[&'static Attack]) {
        for (k, a) in ranked.iter().enumerate() {
            if self.ai_only && !a.ai_driven {
                continue;
            }
            // Colored, multi-part header text built with a LayoutJob.
            let mut job = LayoutJob::default();
            let f = FontId::proportional(14.0);
            job.append("● ", 0.0, TextFormat::simple(f.clone(), category_color(a.category)));
            job.append(
                &format!("#{:<2} ", k + 1),
                0.0,
                TextFormat::simple(FontId::monospace(13.0), MUTED),
            );
            job.append(
                &format!("{:>2} ", a.risk()),
                0.0,
                TextFormat::simple(FontId::monospace(14.0), level_color(a.level())),
            );
            let name_color = if self.selected == Some(a.name) {
                Color32::WHITE
            } else {
                Color32::from_gray(215)
            };
            job.append(a.name, 0.0, TextFormat::simple(f.clone(), name_color));
            if a.ai_driven {
                job.append("  AI", 0.0, TextFormat::simple(FontId::proportional(12.0), AI_COLOR));
            }

            let mut header = egui::CollapsingHeader::new(job)
                .id_salt(("threat_attack", self.target.label(), a.name))
                .default_open(k == 0);
            if self.pending_open == Some(a.name) {
                header = header.open(Some(true));
            }
            let resp = header.show(ui, |ui| self.attack_details(ui, a));
            if self.pending_open == Some(a.name) {
                resp.header_response.scroll_to_me(Some(Align::Center));
            }
        }
    }

    fn attack_details(&self, ui: &mut Ui, a: &Attack) {
        ui.label(a.description);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(a.category.label())
                    .color(category_color(a.category))
                    .strong(),
            );
            ui.label(RichText::new(format!(
                "· likelihood {} × impact {} = risk {} ({})",
                a.likelihood,
                a.impact,
                a.risk(),
                a.level().label()
            )));
            if a.ai_driven {
                ui.label(RichText::new("· AI-driven").color(AI_COLOR));
            }
        });
        // ATT&CK (enterprise techniques) and ATLAS (attacks on AI systems) share one ID list
        // in the data; split them here so each row is labelled correctly.
        let (atlas, attack): (Vec<&str>, Vec<&str>) = a.attack_ids.iter().partition(|id| threats::is_atlas_id(id));
        if !attack.is_empty() || atlas.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("MITRE ATT&CK:").color(MUTED));
                if attack.is_empty() {
                    ui.label(RichText::new("no well-established technique ID").color(MUTED).italics());
                }
                for id in &attack {
                    chip(ui, id, ACCENT, Color32::from_rgb(0x10, 0x2a, 0x3a), true);
                }
            });
        }
        if !atlas.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("MITRE ATLAS:").color(MUTED))
                    .on_hover_text("ATLAS = MITRE's knowledge base of attacks on AI/ML systems (atlas.mitre.org)");
                for id in &atlas {
                    chip(ui, id, AI_COLOR, Color32::from_rgb(0x2e, 0x14, 0x33), true);
                }
            });
        }
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Defenses:").color(MUTED));
            for d in a.defense_entries() {
                chip(ui, d.name, OK, Color32::from_rgb(0x12, 0x30, 0x18), false).on_hover_text(format!(
                    "{}\nStandards: {}",
                    d.stops,
                    d.standards.join(", ")
                ));
            }
        });
        ui.add_space(4.0);
    }

    // ------------------------------------------------------------ defense plan

    fn defense_plan(&self, ui: &mut Ui, total: u32) {
        widgets::section(
            ui,
            &format!(
                "Defense plan for {} — ranked by total risk covered",
                self.target.label()
            ),
        );
        ui.label(
            RichText::new(
                "Each defense is listed once; its score is the sum of the risk of every attack it helps against. \
Start at the top: one control (like passkeys) often cuts several high risks at once.",
            )
            .color(MUTED),
        );
        ui.add_space(4.0);
        let plan = threats::defense_plan(self.target);
        let max = plan.first().map_or(1, |p| p.covered_risk).max(1);
        for (i, item) in plan.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{:>2}.", i + 1)).monospace().color(MUTED));
                ui.allocate_ui_with_layout(Vec2::new(270.0, 20.0), Layout::left_to_right(Align::Center), |ui| {
                    ui.set_width(270.0);
                    ui.label(RichText::new(item.defense.name).strong().color(OK))
                        .on_hover_text(item.defense.stops);
                });
                let frac = item.covered_risk as f32 / max as f32;
                ui.add(
                    egui::ProgressBar::new(frac)
                        .desired_width(170.0)
                        .fill(ACCENT.gamma_multiply(0.7))
                        .text(format!(
                            "{} pts · {}% · {} attack{}",
                            item.covered_risk,
                            item.covered_risk * 100 / total.max(1),
                            item.covers.len(),
                            if item.covers.len() == 1 { "" } else { "s" }
                        )),
                )
                .on_hover_text(format!("Helps against:\n• {}", item.covers.join("\n• ")));
                ui.horizontal_wrapped(|ui| {
                    for s in item.defense.standards {
                        chip(
                            ui,
                            s,
                            Color32::from_rgb(0xcf, 0xd8, 0xdc),
                            Color32::from_rgb(0x26, 0x32, 0x38),
                            false,
                        );
                    }
                });
            });
        }
        ui.add_space(6.0);
        widgets::note(
            ui,
            "Real protection means standardized, vetted building blocks: AES-256-GCM, SHA-3, X25519 + ML-KEM (hybrid), \
ML-DSA / SLH-DSA, FIDO2 passkeys. The risk numbers above are illustrative teaching values, not a formal risk assessment.",
        );
    }
}
