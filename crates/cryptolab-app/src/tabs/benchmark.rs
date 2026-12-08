//! Algorithm Benchmark tab.
//!
//! Times real, vetted implementations (RSA, ECDSA P-256, X25519, AES-256-GCM, SHA-2/3,
//! ML-KEM, ML-DSA) and compares speed, key/ciphertext/signature sizes and quantum safety.
//!
//! The actual measuring lives in `cryptolab_core::bench`; this file only draws the UI.
//! Benchmarks run on a background thread (`std::thread::spawn`) so the window never freezes.
//! The thread writes its progress and results into a `Shared` struct behind an
//! `Arc<Mutex<..>>`; every frame the UI locks it briefly and copies out what it needs.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use cryptolab_core::bench::{self, Algo, AlgoReport, BenchConfig, BenchResult, SECURITY_TABLE, SizeInfo};
use egui::{Color32, RichText, Ui};
use egui_plot::{AxisHints, Bar, BarChart, Corner, GridInput, GridMark, Legend, Plot};

use crate::widgets::{self, ACCENT, DANGER, MUTED, OK, WARN};

/// Colours for the three operation groups / three size kinds in the charts.
const C_KEYGEN: Color32 = Color32::from_rgb(0x4f, 0xc3, 0xf7); // blue
const C_SEND: Color32 = Color32::from_rgb(0xff, 0xb7, 0x4d); // orange
const C_RECV: Color32 = Color32::from_rgb(0xba, 0x68, 0xc8); // purple

/// State shared between the GUI thread and the benchmark thread.
#[derive(Default)]
struct Shared {
    running: bool,
    /// How many algorithms are finished, out of `total`.
    done: usize,
    total: usize,
    current: Option<Algo>,
    reports: Vec<AlgoReport>,
    errors: Vec<String>,
    /// Wall-clock seconds the whole run took (set when finished).
    elapsed_s: f64,
}

pub struct BenchmarkTab {
    /// One checkbox per algorithm (same order as `Algo::ALL`).
    selected: Vec<(Algo, bool)>,
    /// Iterations slider value.
    iterations: usize,
    /// Log scale on the timing chart?
    log_scale: bool,
    shared: Arc<Mutex<Shared>>,
    /// Description of the last/current run ("quick run, 3 iterations", ...).
    run_label: String,
    /// The quick run is started automatically the first time the tab is drawn.
    auto_started: bool,
}

impl Default for BenchmarkTab {
    fn default() -> Self {
        Self {
            // Everything selected except RSA-3072 (slow keygen) by default.
            selected: Algo::ALL.iter().map(|&a| (a, a != Algo::Rsa3072)).collect(),
            iterations: 30,
            log_scale: true,
            shared: Arc::new(Mutex::new(Shared::default())),
            run_label: String::new(),
            auto_started: false,
        }
    }
}

impl BenchmarkTab {
    pub fn ui(&mut self, ui: &mut Ui) {
        // First open: start a small quick run so charts fill in within a second or two.
        if !self.auto_started {
            self.auto_started = true;
            self.start(BenchConfig::quick(), "automatic quick run (3 iterations)".into());
        }

        // Copy out what we need from the shared state (keep the lock short!).
        let (running, done, total, current, reports, errors, elapsed) = match self.shared.lock() {
            Ok(s) => (
                s.running,
                s.done,
                s.total,
                s.current,
                s.reports.clone(),
                s.errors.clone(),
                s.elapsed_s,
            ),
            Err(_) => (
                false,
                0,
                0,
                None,
                Vec::new(),
                vec!["benchmark thread crashed".into()],
                0.0,
            ),
        };
        if running {
            // Keep redrawing so the progress bar and charts update while the thread works.
            ui.ctx().request_repaint();
        }

        egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
            widgets::header(
                ui,
                "⏱ Algorithm Benchmark",
                "Real, vetted implementations: speed, key / ciphertext / signature sizes and quantum safety",
            );
            ui.horizontal_wrapped(|ui| {
                widgets::vetted_badge(
                    ui,
                    "Vetted RustCrypto implementations: rsa · p256 · x25519-dalek · aes-gcm · sha2 · sha3 · ml-kem (FIPS 203) · ml-dsa (FIPS 204)",
                );
            });
            if cfg!(debug_assertions) {
                ui.label(
                    RichText::new(
                        "⚠ Debug build: crypto runs 10–100× slower. For real numbers use  cargo run --release",
                    )
                    .color(WARN),
                );
            }

            self.controls_ui(ui, running, done, total, current, &errors, elapsed, reports.len());

            ui.add_space(4.0);
            ui.columns(2, |cols| {
                widgets::section(&mut cols[0], "Operation time (median, per call)");
                self.time_chart(&mut cols[0], &reports);
                widgets::section(&mut cols[1], "Sizes in bytes (public key / ciphertext / signature)");
                sizes_chart(&mut cols[1], &reports);
            });

            widgets::section(ui, "Security level & quantum safety");
            security_table(ui);

            widgets::section(ui, "Results");
            if reports.is_empty() {
                ui.label(RichText::new("No results yet — benchmark running…").color(MUTED));
            } else {
                results_table(ui, &reports);
            }

            widgets::section(ui, "Sizes");
            sizes_table(ui, &reports);

            ui.add_space(6.0);
            widgets::note(
                ui,
                "How to read this: the median of N timed runs is shown (robust to scheduler noise). \
                 Post-quantum ML-KEM / ML-DSA are often FASTER than RSA and comparable to elliptic curves, \
                 but their keys, ciphertexts and signatures are much LARGER — that size cost is the main \
                 price of quantum safety. AES-256 and SHA-2/3 stay secure: Grover's algorithm only halves \
                 their effective bit strength.",
            );
        });
    }

    /// Checkboxes, slider, run button and progress bar.
    #[allow(clippy::too_many_arguments)]
    fn controls_ui(
        &mut self,
        ui: &mut Ui,
        running: bool,
        done: usize,
        total: usize,
        current: Option<Algo>,
        errors: &[String],
        elapsed: f64,
        n_reports: usize,
    ) {
        egui::Frame::new()
            .fill(ui.visuals().faint_bg_color)
            .corner_radius(6.0)
            .inner_margin(8.0)
            .show(ui, |ui| {
                // Checkboxes, grouped in three rows.
                let groups: [(&str, &[Algo]); 3] = [
                    (
                        "Classical public key:",
                        &[Algo::Rsa2048, Algo::Rsa3072, Algo::EcdsaP256, Algo::X25519],
                    ),
                    ("Symmetric / hash:", &[Algo::Aes256Gcm, Algo::Sha256, Algo::Sha3_256]),
                    (
                        "Post-quantum:",
                        &[
                            Algo::MlKem512,
                            Algo::MlKem768,
                            Algo::MlKem1024,
                            Algo::MlDsa44,
                            Algo::MlDsa65,
                            Algo::MlDsa87,
                        ],
                    ),
                ];
                for (title, algos) in groups {
                    ui.horizontal_wrapped(|ui| {
                        ui.add_sized([150.0, 18.0], egui::Label::new(RichText::new(title).strong()));
                        for a in algos {
                            if let Some((_, on)) = self.selected.iter_mut().find(|(x, _)| x == a) {
                                ui.add_enabled(!running, egui::Checkbox::new(on, a.name()));
                            }
                        }
                    });
                }
                ui.horizontal_wrapped(|ui| {
                    if ui.add_enabled(!running, egui::Button::new("All")).clicked() {
                        self.selected.iter_mut().for_each(|(_, on)| *on = true);
                    }
                    if ui.add_enabled(!running, egui::Button::new("None")).clicked() {
                        self.selected.iter_mut().for_each(|(_, on)| *on = false);
                    }
                    if ui
                        .add_enabled(!running, egui::Button::new("Classic vs PQ (768/65)"))
                        .clicked()
                    {
                        let pick = [
                            Algo::Rsa2048,
                            Algo::EcdsaP256,
                            Algo::X25519,
                            Algo::MlKem768,
                            Algo::MlDsa65,
                        ];
                        self.selected.iter_mut().for_each(|(a, on)| *on = pick.contains(a));
                    }
                    ui.separator();
                    ui.label("Iterations:");
                    ui.add_enabled(
                        !running,
                        egui::Slider::new(&mut self.iterations, 1..=500)
                            .logarithmic(true)
                            .text("iterations"),
                    );
                    ui.separator();
                    let any = self.selected.iter().any(|(_, on)| *on);
                    let run = ui.add_enabled(
                        !running && any,
                        egui::Button::new(RichText::new("▶ Run benchmark").strong().color(ACCENT)),
                    );
                    if run.clicked() {
                        let cfg = BenchConfig::with_iterations(self.iterations);
                        let label = format!(
                            "{} iterations (RSA keygen {}, 1 MiB ops {})",
                            cfg.iterations, cfg.rsa_keygen_iterations, cfg.large_iterations
                        );
                        self.start(cfg, label);
                    }
                });

                // Progress / status line.
                if running {
                    let frac = if total == 0 { 0.0 } else { done as f32 / total as f32 };
                    let what = current.map(|a| a.name()).unwrap_or("…");
                    ui.add(
                        egui::ProgressBar::new(frac)
                            .text(format!("Running {what}  ({done}/{total})  — {}", self.run_label))
                            .animate(true),
                    );
                } else if n_reports > 0 {
                    ui.label(
                        RichText::new(format!(
                            "✔ Finished {n_reports} algorithm(s) in {elapsed:.1} s — {}",
                            self.run_label
                        ))
                        .color(OK),
                    );
                }
                for e in errors {
                    widgets::error(ui, e);
                }
            });
    }

    /// Start a benchmark on a background thread.
    fn start(&mut self, cfg: BenchConfig, label: String) {
        let algos: Vec<Algo> = self.selected.iter().filter(|(_, on)| *on).map(|(a, _)| *a).collect();
        if algos.is_empty() {
            return;
        }
        self.run_label = label;
        if let Ok(mut s) = self.shared.lock() {
            *s = Shared {
                running: true,
                total: algos.len(),
                ..Shared::default()
            };
        }
        let shared = Arc::clone(&self.shared);
        std::thread::spawn(move || {
            let t0 = Instant::now();
            for (i, algo) in algos.iter().enumerate() {
                if let Ok(mut s) = shared.lock() {
                    s.done = i;
                    s.current = Some(*algo);
                }
                // Run WITHOUT holding the lock, so the UI stays responsive.
                let result = bench::run_algo(*algo, &cfg);
                if let Ok(mut s) = shared.lock() {
                    match result {
                        Ok(r) => s.reports.push(r),
                        Err(e) => s.errors.push(format!("{}: {e}", algo.name())),
                    }
                }
            }
            if let Ok(mut s) = shared.lock() {
                s.done = s.total;
                s.current = None;
                s.running = false;
                s.elapsed_s = t0.elapsed().as_secs_f64();
            }
        });
    }

    /// Grouped bar chart: keygen | encaps/sign/DH | decaps/verify for each public-key algorithm.
    fn time_chart(&mut self, ui: &mut Ui, reports: &[AlgoReport]) {
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.log_scale, "log scale");
            ui.label(
                RichText::new("(RSA keygen is orders of magnitude slower)")
                    .color(MUTED)
                    .small(),
            );
        });
        let asym: Vec<&AlgoReport> = reports.iter().filter(|r| r.algo.is_asymmetric()).collect();
        let log = self.log_scale;
        // Bar height: log10(ns) on log scale (1 ns = 0), otherwise microseconds.
        let height = move |ns: u64| {
            if log {
                (ns.max(1) as f64).log10()
            } else {
                ns as f64 / 1e3
            }
        };

        let mut series: [Vec<Bar>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        for (i, r) in asym.iter().enumerate() {
            for res in &r.results {
                if let Some(g) = res.op.group() {
                    let x = i as f64 + (g as f64 - 1.0) * 0.27;
                    series[g].push(Bar::new(x, height(res.median_ns)).width(0.25).name(format!(
                        "{} {}: {}",
                        r.algo.name(),
                        res.op.label(),
                        fmt_ns(res.median_ns)
                    )));
                }
            }
        }
        let names: Vec<&'static str> = asym.iter().map(|r| short_name(r.algo)).collect();
        let n = names.len();
        let names_x = names;

        let mut plot = Plot::new("bench_time_chart")
            .height(250.0)
            .legend(Legend::default().position(Corner::LeftTop))
            .allow_drag(false)
            .allow_zoom(false)
            .allow_scroll(false)
            .allow_boxed_zoom(false)
            .include_x(-0.6)
            .include_x(n.max(1) as f64 - 0.4)
            .include_y(0.0)
            .x_grid_spacer(move |_inp: GridInput| {
                (0..n)
                    .map(|i| GridMark {
                        value: i as f64,
                        step_size: 1.0,
                    })
                    .collect()
            })
            .custom_x_axes(vec![x_axis(names_x)])
            .label_formatter(|_| None);
        if log {
            plot = plot
                .include_y(12.5) // empty headroom above 10 s for the legend
                .y_grid_spacer(|inp: GridInput| {
                    let (lo, hi) = inp.bounds;
                    let (lo, hi) = (lo.floor().max(0.0) as i32, hi.ceil().min(10.0) as i32);
                    (lo..=hi)
                        .map(|k| GridMark {
                            value: k as f64,
                            step_size: 1.0,
                        })
                        .collect()
                })
                // One label per decade (1 ns, 10 ns, ... 100 s); allow them a bit closer together
                // than egui_plot's default so none get hidden.
                .custom_y_axes(vec![
                    AxisHints::new_y()
                        .label("time (log)")
                        .formatter(|m, _| fmt_ns(10f64.powf(m.value).round() as u64))
                        .label_spacing(12.0..=18.0),
                ]);
        } else {
            plot = plot.y_axis_label("time (µs)");
        }

        let labels = ["keygen", "encaps / sign / DH", "decaps / verify"];
        let colors = [C_KEYGEN, C_SEND, C_RECV];
        let [s0, s1, s2] = series;
        plot.show(ui, |p| {
            for ((bars, label), color) in [s0, s1, s2].into_iter().zip(labels).zip(colors) {
                p.bar_chart(
                    BarChart::new(label, bars)
                        .color(color)
                        .element_formatter(Box::new(|b, _| b.name.clone())),
                );
            }
        });
    }
}

/// Grouped bar chart of public key / ciphertext / signature sizes.
/// Measured sizes are used where available; otherwise the known standard sizes are shown
/// immediately (so the chart is never empty).
fn sizes_chart(ui: &mut Ui, reports: &[AlgoReport]) {
    let rows = size_rows(reports);
    let rows: Vec<SizeInfo> = rows.into_iter().filter(|s| s.algo.is_asymmetric()).collect();
    ui.label(
        RichText::new("(KEM ciphertext = encapsulated key; X25519 sends only its public key)")
            .color(MUTED)
            .small(),
    );

    let mut series: [Vec<Bar>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for (i, s) in rows.iter().enumerate() {
        let vals = [s.public_key, s.ciphertext, s.signature];
        for (g, v) in vals.iter().enumerate() {
            if let Some(b) = v {
                let x = i as f64 + (g as f64 - 1.0) * 0.27;
                series[g].push(Bar::new(x, *b as f64).width(0.25).name(format!(
                    "{} {}: {b} B",
                    s.algo.name(),
                    ["public key", "ciphertext", "signature"][g]
                )));
            }
        }
    }
    let names: Vec<&'static str> = rows.iter().map(|s| short_name(s.algo)).collect();
    let n = names.len();
    let [s0, s1, s2] = series;
    Plot::new("bench_size_chart")
        .height(250.0)
        .legend(Legend::default().position(Corner::LeftTop))
        .allow_drag(false)
        .allow_zoom(false)
        .allow_scroll(false)
        .allow_boxed_zoom(false)
        .include_x(-0.6)
        .include_x(n.max(1) as f64 - 0.4)
        .include_y(0.0)
        .include_y(6600.0)
        .x_grid_spacer(move |_inp: GridInput| {
            (0..n)
                .map(|i| GridMark {
                    value: i as f64,
                    step_size: 1.0,
                })
                .collect()
        })
        .custom_x_axes(vec![x_axis(names)])
        .y_axis_label("bytes")
        .label_formatter(|_| None)
        .show(ui, |p| {
            for ((bars, label), color) in [s0, s1, s2]
                .into_iter()
                .zip(["public key", "ciphertext", "signature"])
                .zip([C_KEYGEN, C_SEND, C_RECV])
            {
                p.bar_chart(
                    BarChart::new(label, bars)
                        .color(color)
                        .element_formatter(Box::new(|b, _| b.name.clone())),
                );
            }
        });
}

/// One SizeInfo per algorithm: measured if we have a report, else the static standard value.
fn size_rows(reports: &[AlgoReport]) -> Vec<SizeInfo> {
    Algo::ALL
        .iter()
        .map(|&a| match reports.iter().find(|r| r.algo == a) {
            Some(r) => r.sizes.clone(),
            None => bench::static_sizes(a),
        })
        .collect()
}

/// The static security-level table (always visible).
fn security_table(ui: &mut Ui) {
    egui::Grid::new("bench_security_grid")
        .striped(true)
        .spacing([14.0, 4.0])
        .show(ui, |ui| {
            for h in [
                "Algorithm",
                "Family",
                "Classical",
                "Quantum",
                "NIST cat.",
                "Standard",
                "Quantum-safe",
                "Note",
            ] {
                ui.label(RichText::new(h).strong());
            }
            ui.end_row();
            for s in SECURITY_TABLE {
                let name = if s.info_only {
                    format!("{} (info)", s.name)
                } else {
                    s.name.to_string()
                };
                ui.label(RichText::new(name).strong());
                ui.label(s.family);
                ui.label(format!("~{} bit", s.classical_bits));
                if s.quantum_bits == 0 {
                    ui.label(RichText::new("broken").color(DANGER));
                } else {
                    ui.label(format!("~{} bit", s.quantum_bits));
                }
                ui.label(s.nist_category.map(|c| c.to_string()).unwrap_or_else(|| "—".into()));
                ui.label(s.standard);
                quantum_badge(ui, s.quantum_safe);
                ui.label(RichText::new(s.note).color(MUTED));
                ui.end_row();
            }
        });
}

/// Full results table: one row per (algorithm, operation).
fn results_table(ui: &mut Ui, reports: &[AlgoReport]) {
    egui::Grid::new("bench_results_grid")
        .striped(true)
        .spacing([14.0, 3.0])
        .show(ui, |ui| {
            for h in [
                "Algorithm",
                "Operation",
                "Median",
                "Ops/s",
                "Throughput",
                "Min … Max",
                "Runs",
                "Quantum-safe",
            ] {
                ui.label(RichText::new(h).strong());
            }
            ui.end_row();
            for r in reports {
                for (k, res) in r.results.iter().enumerate() {
                    // Only print the algorithm name on its first row (easier to read).
                    ui.label(if k == 0 {
                        RichText::new(r.algo.name()).strong()
                    } else {
                        RichText::new("")
                    });
                    ui.label(res.op.label());
                    ui.label(RichText::new(fmt_ns(res.median_ns)).monospace().color(ACCENT));
                    ui.label(RichText::new(fmt_ops(res)).monospace());
                    ui.label(
                        RichText::new(
                            res.throughput_mb_s()
                                .map(|t| format!("{t:.1} MB/s"))
                                .unwrap_or_default(),
                        )
                        .monospace(),
                    );
                    ui.label(
                        RichText::new(format!("{} … {}", fmt_ns(res.min_ns), fmt_ns(res.max_ns)))
                            .monospace()
                            .color(MUTED),
                    );
                    ui.label(res.iterations.to_string());
                    if k == 0 {
                        quantum_badge(ui, r.algo.quantum_safe());
                    } else {
                        ui.label("");
                    }
                    ui.end_row();
                }
            }
        });
}

/// Table of all sizes (measured where available, standard values otherwise).
fn sizes_table(ui: &mut Ui, reports: &[AlgoReport]) {
    let opt = |v: Option<usize>| v.map(|b| format!("{b} B")).unwrap_or_else(|| "—".into());
    egui::Grid::new("bench_sizes_grid")
        .striped(true)
        .spacing([14.0, 3.0])
        .show(ui, |ui| {
            for h in [
                "Algorithm",
                "Public key",
                "Secret key",
                "Ciphertext",
                "Signature",
                "Shared secret",
                "Source / encoding",
            ] {
                ui.label(RichText::new(h).strong());
            }
            ui.end_row();
            for s in size_rows(reports) {
                let measured = reports.iter().any(|r| r.algo == s.algo);
                ui.label(RichText::new(s.algo.name()).strong());
                for v in [s.public_key, s.secret_key, s.ciphertext, s.signature, s.shared_secret] {
                    ui.label(RichText::new(opt(v)).monospace());
                }
                let src = if measured { "measured" } else { "standard" };
                ui.label(RichText::new(format!("{src} — {}", s.note)).color(MUTED));
                ui.end_row();
            }
        });
}

/// Green "✔ PQ-safe" or red "✖ Shor" label.
fn quantum_badge(ui: &mut Ui, safe: bool) {
    if safe {
        ui.label(RichText::new("✔ quantum-safe").color(OK));
    } else {
        ui.label(RichText::new("✖ broken by Shor").color(DANGER));
    }
}

/// Compact axis label for the charts.
fn short_name(a: Algo) -> &'static str {
    match a {
        Algo::Rsa2048 => "RSA2k",
        Algo::Rsa3072 => "RSA3k",
        Algo::EcdsaP256 => "P-256",
        Algo::X25519 => "X25519",
        Algo::MlKem512 => "KEM512",
        Algo::MlKem768 => "KEM768",
        Algo::MlKem1024 => "KEM1k",
        Algo::MlDsa44 => "DSA44",
        Algo::MlDsa65 => "DSA65",
        Algo::MlDsa87 => "DSA87",
        other => other.name(),
    }
}

/// X axis showing algorithm names. egui_plot hides tick labels closer than 60 px by default,
/// which is too wide for 11+ bars, so we lower that threshold.
fn x_axis<'a>(names: Vec<&'static str>) -> AxisHints<'a> {
    AxisHints::new_x()
        .formatter(move |m, _| label_at(&names, m.value))
        .label_spacing(20.0..=30.0)
}

/// Axis label at x (only at whole numbers that index into `names`).
fn label_at(names: &[&str], x: f64) -> String {
    let i = x.round();
    if (x - i).abs() > 1e-6 || i < 0.0 {
        return String::new();
    }
    names.get(i as usize).map(|s| s.to_string()).unwrap_or_default()
}

/// Nanoseconds → "850 ns", "12.3 µs", "4.56 ms", "1.20 s" (3 significant digits).
fn fmt_ns(ns: u64) -> String {
    let f = ns as f64;
    let (v, unit) = if f < 1e3 {
        return format!("{ns} ns");
    } else if f < 1e6 {
        (f / 1e3, "µs")
    } else if f < 1e9 {
        (f / 1e6, "ms")
    } else {
        (f / 1e9, "s")
    };
    // 1.23 / 12.3 / 123 — keep about three significant digits.
    let decimals = if v < 10.0 {
        2
    } else if v < 100.0 {
        1
    } else {
        0
    };
    format!("{v:.decimals$} {unit}")
}

/// Operations per second, with k/M suffixes.
fn fmt_ops(r: &BenchResult) -> String {
    let o = r.ops_per_sec();
    if o >= 1e6 {
        format!("{:.2} M", o / 1e6)
    } else if o >= 1e3 {
        format!("{:.1} k", o / 1e3)
    } else {
        format!("{o:.1}")
    }
}
