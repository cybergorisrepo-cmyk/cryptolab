//! Number Theory Lab — the arithmetic underneath RSA, Diffie–Hellman and ECC, every step shown.
//!
//! Sections: modular arithmetic, primes & factoring, GCD and modular inverses, square-and-multiply
//! exponentiation, discrete logarithms, and textbook RSA and Diffie–Hellman (EXPERIMENTAL), each
//! with the attack that breaks the small version.
//!
//! Anything that can take more than a frame (factoring, discrete logs, Eve's attack) runs in the
//! background via [`crate::job::Cached`], so typing a big number never freezes the window.

use crate::widgets::{self, ACCENT, DANGER, MUTED, OK, WARN};
use cryptolab_core::nt::{self, parse_bigint, parse_biguint};
use cryptolab_core::toy::{DhToy, RsaToy, int_to_text, text_to_int};
use egui::{Color32, RichText, Ui};
use egui_plot::{Legend, Line, Plot, PlotPoints, Points};
use num_bigint::{BigInt, BigUint};
use num_traits::{One, ToPrimitive, Zero};
use std::time::{Duration, Instant};

use crate::job::Cached;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Modular,
    Primes,
    Gcd,
    ModPow,
    DiscreteLog,
    Rsa,
    Dh,
}

impl Section {
    const ALL: [Section; 7] = [
        Section::Modular,
        Section::Primes,
        Section::Gcd,
        Section::ModPow,
        Section::DiscreteLog,
        Section::Rsa,
        Section::Dh,
    ];
    fn label(self) -> &'static str {
        match self {
            Section::Modular => "Modular arithmetic",
            Section::Primes => "Primes & factoring",
            Section::Gcd => "GCD & modular inverse",
            Section::ModPow => "Modular exponentiation",
            Section::DiscreteLog => "Discrete logarithm",
            Section::Rsa => "RSA walkthrough",
            Section::Dh => "Diffie–Hellman walkthrough",
        }
    }
}

/// Prime factors with exponents, or why factoring failed.
type Factorization = Result<Vec<(BigUint, u32)>, String>;

/// Precomputed data for the prime-counting chart (π(x) vs x/ln x).
struct PrimeChart {
    pi: Vec<[f64; 2]>,
    approx: Vec<[f64; 2]>,
}

impl PrimeChart {
    fn new(limit: usize) -> Self {
        let primes = nt::sieve(limit);
        let mut pi = Vec::new();
        let mut approx = Vec::new();
        let step = (limit / 400).max(1);
        let mut idx = 0usize;
        let mut x = 2usize;
        while x <= limit {
            while idx < primes.len() && primes[idx] as usize <= x {
                idx += 1;
            }
            pi.push([x as f64, idx as f64]);
            approx.push([x as f64, x as f64 / (x as f64).ln()]);
            x += step;
        }
        Self { pi, approx }
    }
}

/// State of the Number Theory Lab: the open section, every input field, and cached results.
pub struct NumberTheoryTab {
    section: Section,

    // Modular arithmetic
    mod_a: String,
    mod_b: String,
    mod_m: String,

    // Primes
    prime_n: String,
    prime_bits: u32,
    random_prime: String,
    prime_chart: PrimeChart,

    // GCD
    gcd_a: String,
    gcd_b: String,

    // Modpow
    pow_b: String,
    pow_e: String,
    pow_m: String,

    // Discrete log
    dl_g: String,
    dl_h: String,
    dl_p: String,

    // RSA
    rsa_p: String,
    rsa_q: String,
    rsa_e: String,
    rsa_bits: u32,
    rsa_msg: String,
    rsa_msg_is_text: bool,
    rsa_key: Result<RsaToy, String>,

    // DH
    dh_p: String,
    dh_g: String,
    dh_a: String,
    dh_b: String,

    // Slow results, computed in the background when their inputs change.
    prime_report: Cached<BigUint, Result<PrimeReport, String>>,
    dlog_report: Cached<(u64, u64, u64), Result<DlogReport, String>>,
    rsa_attack: Cached<BigUint, (Factorization, Duration)>,
    dh_attack: Cached<(BigUint, BigUint, BigUint, BigUint), EveReport>,
}

impl Default for NumberTheoryTab {
    fn default() -> Self {
        // Optional: CRYPTOLAB_SECTION=modular|primes|gcd|modpow|dlog|rsa|dh picks the opening section
        // (used for documentation screenshots).
        let section = match std::env::var("CRYPTOLAB_SECTION").unwrap_or_default().as_str() {
            "modular" => Section::Modular,
            "primes" => Section::Primes,
            "gcd" => Section::Gcd,
            "modpow" => Section::ModPow,
            "dlog" => Section::DiscreteLog,
            "dh" => Section::Dh,
            _ => Section::Rsa,
        };
        Self {
            section,
            mod_a: "17".into(),
            mod_b: "5".into(),
            mod_m: "12".into(),
            prime_n: "561".into(),
            prime_bits: 128,
            random_prime: String::new(),
            prime_chart: PrimeChart::new(20_000),
            gcd_a: "240".into(),
            gcd_b: "46".into(),
            pow_b: "5".into(),
            pow_e: "117".into(),
            pow_m: "19".into(),
            dl_g: "5".into(),
            dl_h: "8".into(),
            dl_p: "23".into(),
            rsa_p: "61".into(),
            rsa_q: "53".into(),
            rsa_e: "17".into(),
            rsa_bits: 64,
            rsa_msg: "65".into(),
            rsa_msg_is_text: false,
            rsa_key: RsaToy::from_primes(&BigUint::from(61u32), &BigUint::from(53u32), &BigUint::from(17u32)),
            dh_p: "23".into(),
            dh_g: "5".into(),
            dh_a: "6".into(),
            dh_b: "15".into(),
            prime_report: Cached::default(),
            dlog_report: Cached::default(),
            rsa_attack: Cached::default(),
            dh_attack: Cached::default(),
        }
    }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn kv(ui: &mut Ui, k: &str, v: impl std::fmt::Display) {
    ui.label(RichText::new(k).color(MUTED));
    ui.add(egui::Label::new(RichText::new(v.to_string()).monospace()).wrap());
    ui.end_row();
}

fn step_card(ui: &mut Ui, title: &str, detail: &str) {
    widgets::card(ui)
        .stroke(egui::Stroke::new(1.0, Color32::from_gray(60)))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title).strong().color(ACCENT));
            widgets::mono(ui, detail);
        });
    ui.add_space(4.0);
}

fn trunc(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let head: String = s.chars().take(max / 2).collect();
        let tail: String = s
            .chars()
            .rev()
            .take(max / 2)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("{head}…{tail} ({} digits)", s.len())
    }
}

impl NumberTheoryTab {
    /// Draw the tab (called every frame).
    pub fn ui(&mut self, ui: &mut Ui) {
        widgets::header(
            ui,
            "∑ Number Theory Lab",
            "The arithmetic underneath RSA, Diffie–Hellman and ECC — every step shown.",
        );
        egui::Panel::left("nt_nav")
            .resizable(false)
            .exact_size(210.0)
            .show(ui, |ui| {
                ui.add_space(6.0);
                for s in Section::ALL {
                    let selected = self.section == s;
                    if ui
                        .add_sized([195.0, 28.0], egui::Button::selectable(selected, s.label()))
                        .clicked()
                    {
                        self.section = s;
                    }
                }
                ui.add_space(10.0);
                widgets::note(ui, "Tip: every input accepts big integers, decimal or 0x hex.");
            });
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.add_space(4.0);
                match self.section {
                    Section::Modular => self.modular_ui(ui),
                    Section::Primes => self.primes_ui(ui),
                    Section::Gcd => self.gcd_ui(ui),
                    Section::ModPow => self.modpow_ui(ui),
                    Section::DiscreteLog => self.dlog_ui(ui),
                    Section::Rsa => self.rsa_ui(ui),
                    Section::Dh => self.dh_ui(ui),
                }
            });
        });
    }

    // -----------------------------------------------------------------------
    fn modular_ui(&mut self, ui: &mut Ui) {
        widgets::section(ui, "Modular arithmetic — \"clock math\"");
        ui.label("Numbers wrap around at m. Every public-key system you use is built on this.");
        ui.horizontal(|ui| {
            widgets::field(ui, "a", &mut self.mod_a, 140.0);
            widgets::field(ui, "b", &mut self.mod_b, 140.0);
            widgets::field(ui, "m", &mut self.mod_m, 140.0);
        });
        let parsed = (
            parse_bigint(&self.mod_a),
            parse_bigint(&self.mod_b),
            parse_biguint(&self.mod_m),
        );
        let (a, b, m) = match parsed {
            (Ok(a), Ok(b), Ok(m)) if !m.is_zero() => (a, b, m),
            (_, _, Ok(m)) if m.is_zero() => return widgets::error(ui, "m must be > 0"),
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return widgets::error(ui, &e),
            _ => return,
        };
        let mi = BigInt::from(m.clone());
        let r = |x: BigInt| nt::modulo(&x, &mi);
        let au = r(a.clone()).to_biguint().unwrap_or_default();
        let bu = r(b.clone()).to_biguint().unwrap_or_default();
        egui::Grid::new("mod_grid")
            .num_columns(2)
            .striped(true)
            .spacing([24.0, 6.0])
            .show(ui, |ui| {
                kv(ui, "a mod m", r(a.clone()));
                kv(ui, "b mod m", r(b.clone()));
                kv(ui, "(a + b) mod m", r(&a + &b));
                kv(ui, "(a − b) mod m", r(&a - &b));
                kv(ui, "(a · b) mod m", r(&a * &b));
                kv(
                    ui,
                    "a^b mod m",
                    if b >= BigInt::zero() {
                        au.modpow(&bu.clone().max(BigUint::zero()), &m).to_string()
                    } else {
                        "—".into()
                    },
                );
                kv(
                    ui,
                    "a⁻¹ mod m",
                    nt::mod_inverse(&au, &m)
                        .map(|x| x.to_string())
                        .unwrap_or_else(|| "none (gcd(a, m) ≠ 1)".into()),
                );
                kv(
                    ui,
                    "b⁻¹ mod m",
                    nt::mod_inverse(&bu, &m)
                        .map(|x| x.to_string())
                        .unwrap_or_else(|| "none (gcd(b, m) ≠ 1)".into()),
                );
            });

        if let Some(mm) = m.to_u32().filter(|&x| (2..=24).contains(&x)) {
            widgets::section(ui, &format!("Multiplication table mod {mm}"));
            ui.label(
                RichText::new("Green rows = invertible elements (gcd(x, m) = 1). Their count is φ(m). Row with a 1 in column y ⇒ y is x's inverse.")
                    .color(MUTED),
            );
            egui::Grid::new("mul_table").spacing([4.0, 2.0]).show(ui, |ui| {
                ui.label(RichText::new("×").strong());
                for c in 0..mm {
                    ui.label(RichText::new(format!("{c:>2}")).monospace().strong().color(ACCENT));
                }
                ui.end_row();
                for row in 0..mm {
                    let inv = num_integer::gcd(row, mm) == 1;
                    ui.label(RichText::new(format!("{row:>2}")).monospace().strong().color(if inv {
                        OK
                    } else {
                        MUTED
                    }));
                    for c in 0..mm {
                        let v = row * c % mm;
                        let mut t = RichText::new(format!("{v:>2}")).monospace();
                        if v == 1 {
                            t = t.color(Color32::BLACK).background_color(OK);
                        } else if !inv {
                            t = t.color(Color32::from_gray(110));
                        }
                        ui.label(t);
                    }
                    ui.end_row();
                }
            });
            let phi = (1..mm).filter(|x| num_integer::gcd(*x, mm) == 1).count();
            ui.label(format!("φ({mm}) = {phi} invertible elements"));
        }
    }

    // -----------------------------------------------------------------------
    fn primes_ui(&mut self, ui: &mut Ui) {
        widgets::section(ui, "Is it prime?");
        ui.horizontal(|ui| {
            widgets::field(ui, "n", &mut self.prime_n, 420.0);
            for (lbl, v) in [
                ("561 (Carmichael)", "561"),
                ("2^61−1", "2305843009213693951"),
                ("RSA-ish", "1000000016000000063"),
            ] {
                if ui.small_button(lbl).clicked() {
                    self.prime_n = v.into();
                }
            }
        });
        match parse_biguint(&self.prime_n) {
            Err(e) => widgets::error(ui, &e),
            Ok(n) => {
                let work = {
                    let n = n.clone();
                    move || Ok(PrimeReport::new(&n))
                };
                match self.prime_report.get(ui.ctx(), &n, work, || {
                    Err("the primality test stopped unexpectedly".into())
                }) {
                    Some(report) => PrimeReport::show(report, ui),
                    None => {
                        ui.horizontal(|ui| widgets::busy(ui, "testing and factoring…"));
                    }
                }
            }
        }

        widgets::section(ui, "Generate a random prime");
        ui.horizontal(|ui| {
            ui.add(
                egui::Slider::new(&mut self.prime_bits, 8..=2048)
                    .text("bits")
                    .logarithmic(true),
            );
            if ui.button("Generate").clicked() {
                self.random_prime = nt::random_prime(self.prime_bits as u64).to_string();
            }
        });
        if !self.random_prime.is_empty() {
            widgets::mono(ui, &self.random_prime);
        }

        widgets::section(ui, "Prime Number Theorem: π(x) ≈ x / ln x");
        Plot::new("pi_plot")
            .height(220.0)
            .legend(Legend::default())
            .x_axis_label("x")
            .y_axis_label("count")
            .show(ui, |p| {
                p.line(
                    Line::new(
                        "π(x) — actual primes ≤ x",
                        PlotPoints::from(self.prime_chart.pi.clone()),
                    )
                    .color(ACCENT)
                    .width(2.0),
                );
                p.line(Line::new("x / ln x", PlotPoints::from(self.prime_chart.approx.clone())).color(WARN));
            });
        widgets::note(
            ui,
            "Primes thin out slowly: about 1 in every 710 numbers near 2^1024 is prime — so random 1024-bit primes for RSA are quick to find.",
        );
    }

    // -----------------------------------------------------------------------
    fn gcd_ui(&mut self, ui: &mut Ui) {
        widgets::section(ui, "Euclid's algorithm & the extended version");
        ui.horizontal(|ui| {
            widgets::field(ui, "a", &mut self.gcd_a, 220.0);
            widgets::field(ui, "b", &mut self.gcd_b, 220.0);
            if ui.small_button("RSA example (e=17, φ=3120)").clicked() {
                self.gcd_a = "17".into();
                self.gcd_b = "3120".into();
            }
        });
        let (a, b) = match (parse_biguint(&self.gcd_a), parse_biguint(&self.gcd_b)) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => return widgets::error(ui, &e),
        };
        let (g, steps) = nt::gcd_steps(&a, &b);
        ui.label(RichText::new(format!("gcd({a}, {b}) = {g}")).size(16.0).color(ACCENT));
        ui.columns(2, |cols| {
            cols[0].label(RichText::new("Division steps  a = q·b + r").strong());
            egui::Grid::new("gcd_steps").striped(true).show(&mut cols[0], |ui| {
                for s in steps.iter().take(60) {
                    ui.label(RichText::new(format!("{} = {}·{} + {}", s.a, s.q, s.b, s.r)).monospace());
                    ui.end_row();
                }
            });
            let e = nt::egcd(&BigInt::from(a.clone()), &BigInt::from(b.clone()));
            cols[1].label(RichText::new("Extended table  rᵢ = sᵢ·a + tᵢ·b").strong());
            egui::Grid::new("egcd_steps")
                .striped(true)
                .spacing([14.0, 3.0])
                .show(&mut cols[1], |ui| {
                    widgets::table_header(ui, &["q", "r", "s", "t"]);
                    for row in e.rows.iter().take(60) {
                        ui.label(row.q.as_ref().map_or_else(|| "—".into(), ToString::to_string));
                        ui.label(RichText::new(row.r.to_string()).monospace());
                        ui.label(RichText::new(row.s.to_string()).monospace());
                        ui.label(RichText::new(row.t.to_string()).monospace());
                        ui.end_row();
                    }
                });
            cols[1].add_space(6.0);
            cols[1].label(
                RichText::new(format!("Bézout: ({})·{} + ({})·{} = {}", e.x, a, e.y, b, e.g))
                    .monospace()
                    .color(OK),
            );
        });
        ui.add_space(6.0);
        match nt::mod_inverse(&a, &b) {
            Some(inv) => {
                ui.label(
                    RichText::new(format!(
                        "Modular inverse: {a}⁻¹ ≡ {inv} (mod {b})   check: {a}·{inv} mod {b} = {}",
                        (&a * &inv) % &b
                    ))
                    .color(OK)
                    .monospace(),
                );
            }
            None => {
                ui.label(RichText::new(format!("{a} has no inverse mod {b} because gcd = {g} ≠ 1")).color(WARN));
            }
        }
        widgets::note(
            ui,
            "RSA uses exactly this: the private exponent d is the inverse of e modulo φ(n).",
        );
    }

    // -----------------------------------------------------------------------
    fn modpow_ui(&mut self, ui: &mut Ui) {
        widgets::section(ui, "Square-and-multiply: b^e mod m");
        ui.horizontal(|ui| {
            widgets::field(ui, "base b", &mut self.pow_b, 160.0);
            widgets::field(ui, "exponent e", &mut self.pow_e, 220.0);
            widgets::field(ui, "modulus m", &mut self.pow_m, 160.0);
        });
        let (b, e, m) = match (
            parse_biguint(&self.pow_b),
            parse_biguint(&self.pow_e),
            parse_biguint(&self.pow_m),
        ) {
            (Ok(b), Ok(e), Ok(m)) if !m.is_zero() => (b, e, m),
            (Err(x), _, _) | (_, Err(x), _) | (_, _, Err(x)) => return widgets::error(ui, &x),
            _ => return widgets::error(ui, "m must be > 0"),
        };
        if e.bits() > 4096 {
            return widgets::error(ui, "exponent limited to 4096 bits in the step view");
        }
        let (r, steps) = nt::modpow_steps(&b, &e, &m);
        ui.label(RichText::new(format!("{b}^{e} mod {m} = {r}")).size(16.0).color(ACCENT));
        let mults = steps.iter().filter(|s| s.bit).count();
        ui.label(format!(
            "e in binary: {:b}  →  {} squarings + {} multiplications (naive way: {} multiplications)",
            e,
            steps.len(),
            mults,
            if e.bits() <= 64 {
                e.to_string()
            } else {
                format!("~2^{}", e.bits())
            }
        ));
        egui::Grid::new("pow_steps")
            .striped(true)
            .spacing([18.0, 3.0])
            .show(ui, |ui| {
                widgets::table_header(ui, &["#", "bit", "square: acc² mod m", "multiply: acc·b mod m"]);
                for (i, s) in steps.iter().enumerate().take(200) {
                    ui.label(i.to_string());
                    ui.label(
                        RichText::new(if s.bit { "1" } else { "0" })
                            .monospace()
                            .color(if s.bit { ACCENT } else { MUTED }),
                    );
                    ui.label(RichText::new(trunc(&s.after_square.to_string(), 50)).monospace());
                    ui.label(
                        RichText::new(
                            s.after_multiply
                                .as_ref()
                                .map(|x| trunc(&x.to_string(), 50))
                                .unwrap_or_else(|| "—".into()),
                        )
                        .monospace(),
                    );
                    ui.end_row();
                }
            });
        widgets::note(
            ui,
            "Real implementations use constant-time ladders: the 'multiply only when bit = 1' pattern above leaks the key through timing/power side channels.",
        );
    }

    // -----------------------------------------------------------------------
    fn dlog_ui(&mut self, ui: &mut Ui) {
        widgets::section(ui, "Discrete logarithm: find x with g^x ≡ h (mod p)");
        ui.horizontal(|ui| {
            widgets::field(ui, "g", &mut self.dl_g, 120.0);
            widgets::field(ui, "h", &mut self.dl_h, 160.0);
            widgets::field(ui, "p (prime)", &mut self.dl_p, 200.0);
            if ui.small_button("bigger: p = 1000003").clicked() {
                self.dl_g = "2".into();
                self.dl_h = "123456".into();
                self.dl_p = "1000003".into();
            }
        });
        let vals = (
            self.dl_g.trim().parse::<u64>(),
            self.dl_h.trim().parse::<u64>(),
            self.dl_p.trim().parse::<u64>(),
        );
        let (g, h, p) = match vals {
            (Ok(g), Ok(h), Ok(p)) if p > 2 && p < (1u64 << 44) => (g, h, p),
            _ => return widgets::error(ui, "enter g, h and a prime p with 2 < p < 2^44 (demo limit)"),
        };
        if !nt::is_probable_prime(&BigUint::from(p)) {
            return widgets::error(ui, "p must be prime");
        }
        let key = (g, h, p);
        match self.dlog_report.get(
            ui.ctx(),
            &key,
            move || Ok(DlogReport::new(g, h, p)),
            || Err("the discrete-log search stopped unexpectedly".into()),
        ) {
            Some(r) => DlogReport::show(r, ui, h, p),
            None => {
                ui.horizontal(|ui| widgets::busy(ui, "solving…"));
            }
        }
        widgets::note(
            ui,
            "Best classical algorithms for 2048-bit p need ~2^112 work. Shor's quantum algorithm solves discrete logs (and factoring) in polynomial time — the reason for ML-KEM / ML-DSA.",
        );
    }

    // -----------------------------------------------------------------------
    fn rsa_ui(&mut self, ui: &mut Ui) {
        widgets::section(ui, "Textbook RSA, step by step");
        widgets::experimental_banner(ui);
        ui.label(RichText::new("Textbook RSA has no padding: it's deterministic and malleable. Real systems use RSA-OAEP / RSA-PSS (≥ 3072-bit) — or, for the post-quantum era, ML-KEM and ML-DSA.").color(MUTED));
        ui.add_space(4.0);
        let mut rebuild = false;
        ui.horizontal(|ui| {
            rebuild |= widgets::field(ui, "p", &mut self.rsa_p, 180.0).changed();
            rebuild |= widgets::field(ui, "q", &mut self.rsa_q, 180.0).changed();
            rebuild |= widgets::field(ui, "e", &mut self.rsa_e, 90.0).changed();
        });
        ui.horizontal(|ui| {
            if ui.button("Classic example (61, 53, 17)").clicked() {
                self.rsa_p = "61".into();
                self.rsa_q = "53".into();
                self.rsa_e = "17".into();
                self.rsa_msg = "65".into();
                self.rsa_msg_is_text = false;
                rebuild = true;
            }
            ui.add(
                egui::Slider::new(&mut self.rsa_bits, 16..=1024)
                    .text("bits per prime")
                    .logarithmic(true),
            );
            if ui.button("Generate random primes").clicked() {
                let k = RsaToy::generate(self.rsa_bits as u64);
                self.rsa_p = k.p.to_string();
                self.rsa_q = k.q.to_string();
                self.rsa_e = k.e.to_string();
                if self.rsa_bits >= 32 {
                    self.rsa_msg = "Hi bank!".into();
                    self.rsa_msg_is_text = true;
                }
                rebuild = true;
            }
        });
        if rebuild {
            self.rsa_key = match (
                parse_biguint(&self.rsa_p),
                parse_biguint(&self.rsa_q),
                parse_biguint(&self.rsa_e),
            ) {
                (Ok(p), Ok(q), Ok(e)) => RsaToy::from_primes(&p, &q, &e),
                (Err(x), _, _) | (_, Err(x), _) | (_, _, Err(x)) => Err(x),
            };
        }
        let key = match &self.rsa_key {
            Ok(k) => k.clone(),
            Err(e) => return widgets::error(ui, e),
        };
        ui.columns(2, |cols| {
            let ui = &mut cols[0];
            ui.label(RichText::new("Key generation").strong().size(15.0));
            for s in &key.steps {
                step_card(ui, &s.title, &s.detail);
            }

            let ui = &mut cols[1];
            ui.label(RichText::new("Encrypt → decrypt → sign → verify").strong().size(15.0));
            ui.horizontal(|ui| {
                let msg_label = ui.label("message").id;
                ui.add(egui::TextEdit::singleline(&mut self.rsa_msg).desired_width(200.0)).labelled_by(msg_label);
                ui.checkbox(&mut self.rsa_msg_is_text, "text");
            });
            let m = if self.rsa_msg_is_text { Ok(text_to_int(&self.rsa_msg)) } else { parse_biguint(&self.rsa_msg) };
            match m {
                Err(e) => widgets::error(ui, &e),
                Ok(m) => match key.encrypt(&m) {
                    Err(e) => widgets::error(ui, &e),
                    Ok(c) => {
                        let dec = key.decrypt(&c);
                        let (crt_m, crt_steps) = key.decrypt_crt(&c);
                        step_card(ui, "Message as a number m", &format!("m = {m}"));
                        step_card(ui, "Encrypt: c = m^e mod n", &format!("c = {m}^{} mod {} = {c}", key.e, key.n));
                        step_card(
                            ui,
                            "Decrypt: m = c^d mod n",
                            &format!(
                                "m = {c}^{} mod {} = {dec}{}",
                                key.d,
                                key.n,
                                if self.rsa_msg_is_text { format!("\n→ text: \"{}\"", int_to_text(&dec)) } else { String::new() }
                            ),
                        );
                        let crt_txt = crt_steps.iter().map(|s| format!("{}: {}", s.title, s.detail)).collect::<Vec<_>>().join("\n");
                        step_card(ui, &format!("Faster decrypt with CRT (= {crt_m})"), &crt_txt);
                        let sig = key.sign(&m);
                        step_card(
                            ui,
                            "Sign: s = m^d mod n,  verify: s^e mod n == m",
                            &format!("s = {sig}\nverify → {}", if key.verify(&m, &sig) { "valid ✔" } else { "INVALID" }),
                        );
                        // Malleability demo
                        let two = BigUint::from(2u32);
                        let c2 = (&c * two.modpow(&key.e, &key.n)) % &key.n;
                        step_card(
                            ui,
                            "Why textbook RSA is unsafe: malleability",
                            &format!(
                                "Attacker multiplies c by 2^e without knowing m:\nc' = {c2}\ndecrypts to {} = 2·m mod n  ← changed the message!",
                                key.decrypt(&c2)
                            ),
                        );
                    }
                },
            }
            if key.n.bits() <= 100 {
                ui.add_space(4.0);
                ui.label(RichText::new("Attacker's view: factor n").strong());
                let work = {
                    let n = key.n.clone();
                    move || timed(|| nt::factorize(&n))
                };
                let crashed = || (Err("factoring stopped unexpectedly".to_string()), Duration::ZERO);
                match self.rsa_attack.get(ui.ctx(), &key.n, work, crashed) {
                    Some((Ok(f), dt)) => widgets::mono(ui, &format!(
                        "n = {} factored in {dt:.2?} → {:?}\nWith p and q the attacker recomputes d. Real RSA uses 2048–4096-bit n.",
                        key.n,
                        f.iter().map(|(p, _)| p.to_string()).collect::<Vec<_>>()
                    )),
                    Some((Err(e), _)) => widgets::mono(ui, e),
                    None => {
                        ui.horizontal(|ui| widgets::busy(ui, "factoring…"));
                    }
                }
            }
        });
    }

    // -----------------------------------------------------------------------
    fn dh_ui(&mut self, ui: &mut Ui) {
        widgets::section(ui, "Diffie–Hellman key exchange over Z_p*");
        widgets::experimental_banner(ui);
        ui.horizontal(|ui| {
            widgets::field(ui, "p", &mut self.dh_p, 200.0);
            widgets::field(ui, "g", &mut self.dh_g, 80.0);
            widgets::field(ui, "Alice a", &mut self.dh_a, 120.0);
            widgets::field(ui, "Bob b", &mut self.dh_b, 120.0);
        });
        ui.horizontal(|ui| {
            if ui.button("Classic (23, 5, 6, 15)").clicked() {
                (self.dh_p, self.dh_g, self.dh_a, self.dh_b) = ("23".into(), "5".into(), "6".into(), "15".into());
            }
            if ui.button("Random 40-bit group").clicked() {
                use rand::RngExt;
                let p = nt::random_prime(40);
                let g = nt::primitive_root(&p).unwrap_or_else(|_| BigUint::from(2u32));
                let mut rng = rand::rng();
                let pu = p.to_u64().unwrap_or(1_000_003);
                self.dh_p = p.to_string();
                self.dh_g = g.to_string();
                self.dh_a = rng.random_range(2..pu - 1).to_string();
                self.dh_b = rng.random_range(2..pu - 1).to_string();
            }
            if ui.button("Use smallest generator for p").clicked()
                && let Ok(p) = parse_biguint(&self.dh_p)
                && let Ok(g) = nt::primitive_root(&p)
            {
                self.dh_g = g.to_string();
            }
        });
        let parsed = (
            parse_biguint(&self.dh_p),
            parse_biguint(&self.dh_g),
            parse_biguint(&self.dh_a),
            parse_biguint(&self.dh_b),
        );
        let (p, g, a, b) = match parsed {
            (Ok(p), Ok(g), Ok(a), Ok(b)) => (p, g, a, b),
            (Err(e), ..) | (_, Err(e), ..) | (_, _, Err(e), _) | (.., Err(e)) => return widgets::error(ui, &e),
        };
        let dh = match DhToy::run(&p, &g, &a, &b) {
            Ok(d) => d,
            Err(e) => return widgets::error(ui, &e),
        };
        ui.columns(3, |cols| {
            cols[0].label(RichText::new("Alice").strong().color(ACCENT).size(15.0));
            step_card(&mut cols[0], "secret a", &dh.a.to_string());
            step_card(&mut cols[0], "sends A = g^a mod p", &dh.big_a.to_string());
            step_card(&mut cols[0], "computes s = B^a mod p", &dh.shared_alice.to_string());

            cols[1].label(
                RichText::new("Public channel (Eve sees this)")
                    .strong()
                    .color(WARN)
                    .size(15.0),
            );
            step_card(&mut cols[1], "p, g", &format!("p = {}\ng = {}", dh.p, dh.g));
            step_card(&mut cols[1], "A →", &dh.big_a.to_string());
            step_card(&mut cols[1], "← B", &dh.big_b.to_string());

            cols[2].label(RichText::new("Bob").strong().color(OK).size(15.0));
            step_card(&mut cols[2], "secret b", &dh.b.to_string());
            step_card(&mut cols[2], "sends B = g^b mod p", &dh.big_b.to_string());
            step_card(&mut cols[2], "computes s = A^b mod p", &dh.shared_bob.to_string());
        });
        if dh.shared_alice == dh.shared_bob {
            ui.label(
                RichText::new(format!(
                    "✔ Shared secret s = {} — never sent over the wire",
                    dh.shared_alice
                ))
                .size(16.0)
                .color(OK),
            );
        }
        widgets::section(ui, "Eve's attack: solve the discrete log of A");
        let key = (dh.p.clone(), dh.g.clone(), dh.big_a.clone(), dh.big_b.clone());
        let work = {
            let key = key.clone();
            move || EveReport::new(&key.0, &key.1, &key.2, &key.3)
        };
        let crashed = || EveReport {
            attack: EveAttack::Crashed,
            order: None,
        };
        let eve = self.dh_attack.get(ui.ctx(), &key, work, crashed);
        match eve.map(|e| &e.attack) {
            None => {
                ui.horizontal(|ui| widgets::busy(ui, "Eve is computing…"));
            }
            Some(EveAttack::Found {
                x,
                steps,
                elapsed,
                secret,
            }) => widgets::mono(
                ui,
                &format!(
                    "BSGS found a' = {x} in {elapsed:.2?} ({steps} steps). Eve computes B^a' mod p = {secret} {}",
                    if *secret == dh.shared_alice {
                        "= the shared secret ✖ broken"
                    } else {
                        ""
                    }
                ),
            ),
            Some(EveAttack::NotFound) => widgets::mono(ui, "no discrete log found (g may not generate A)"),
            Some(EveAttack::TooLarge) => widgets::mono(
                ui,
                "p too large for the demo attack — real DH uses ≥ 2048-bit p (or elliptic curves).",
            ),
            Some(EveAttack::Crashed) => widgets::error(ui, "the attack stopped unexpectedly"),
        }
        ui.add_space(6.0);
        widgets::vetted_badge(
            ui,
            "Use instead: X25519 (RFC 7748) — and hybrid X25519 + ML-KEM-768 (as in TLS 1.3 'X25519MLKEM768') for quantum resistance.",
        );
        if let Some(ord) = eve.and_then(|e| e.order.as_ref()) {
            ui.label(
                RichText::new(format!(
                    "order of g mod p = {ord} (out of p−1 = {}) — a small order makes the secret easier to find",
                    &dh.p - 1u32
                ))
                .color(MUTED),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Slow computations, run in the background (see `crate::job::Cached`)
// ---------------------------------------------------------------------------

/// Run `f` and measure how long it took.
fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let t = Instant::now();
    let v = f();
    (v, t.elapsed())
}

/// One Miller–Rabin round, ready to display.
struct MrRow {
    base: u32,
    s: String,
    sequence: String,
    passed: bool,
}

/// Everything the "Is it prime?" section shows about n. Factoring a 160-bit number can take
/// seconds, so this is computed off the UI thread.
struct PrimeReport {
    /// n, shortened for display.
    shown: String,
    is_prime: bool,
    bits: u64,
    /// `None` when skipped (n too large); otherwise the factorization and φ(n), or why it failed.
    factorization: Option<Result<(String, Option<BigUint>), String>>,
    next_prime: String,
    prev_prime: String,
    /// Miller–Rabin rounds for bases 2, 3, 5, 7 (only for odd n > 3).
    rounds: Vec<MrRow>,
}

impl PrimeReport {
    /// Largest n (in bits) we try to factor.
    const MAX_FACTOR_BITS: u64 = 160;

    fn new(n: &BigUint) -> Self {
        let factorization = (n.bits() <= Self::MAX_FACTOR_BITS).then(|| {
            nt::factorize(n).map(|f| {
                let s = f
                    .iter()
                    .map(|(p, e)| if *e > 1 { format!("{p}^{e}") } else { p.to_string() })
                    .collect::<Vec<_>>()
                    .join(" · ");
                (if s.is_empty() { "1".into() } else { s }, nt::euler_phi(n).ok())
            })
        });
        let rounds = if *n > BigUint::from(3u32) && n.bit(0) {
            [2u32, 3, 5, 7]
                .into_iter()
                .filter(|&a| BigUint::from(a) < *n)
                .map(|a| {
                    let t = nt::miller_rabin_round(n, &BigUint::from(a));
                    MrRow {
                        base: a,
                        s: t.s.to_string(),
                        sequence: t
                            .sequence
                            .iter()
                            .map(|x| trunc(&x.to_string(), 24))
                            .collect::<Vec<_>>()
                            .join(" → "),
                        passed: t.passed,
                    }
                })
                .collect()
        } else {
            Vec::new()
        };
        Self {
            shown: trunc(&n.to_string(), 60),
            is_prime: nt::is_probable_prime(n),
            bits: n.bits(),
            factorization,
            next_prime: trunc(&nt::next_prime(n).to_string(), 80),
            prev_prime: nt::prev_prime(n).map_or_else(|| "—".into(), |p| trunc(&p.to_string(), 80)),
            rounds,
        }
    }

    fn show(this: &Result<Self, String>, ui: &mut Ui) {
        let r = match this {
            Ok(r) => r,
            Err(e) => return widgets::error(ui, e),
        };
        ui.label(
            widgets::verdict(
                r.is_prime,
                &format!("{} is (probably) prime", r.shown),
                &format!("{} is composite", r.shown),
            )
            .size(16.0),
        );
        egui::Grid::new("prime_grid")
            .num_columns(2)
            .striped(true)
            .spacing([24.0, 6.0])
            .show(ui, |ui| {
                kv(ui, "bits", r.bits);
                match &r.factorization {
                    Some(Ok((f, phi))) => {
                        kv(ui, "factorization", f);
                        if let Some(phi) = phi {
                            kv(ui, "φ(n)", phi);
                        }
                    }
                    Some(Err(e)) => kv(ui, "factorization", e),
                    None => kv(
                        ui,
                        "factorization",
                        "skipped (> 160 bits) — factoring big numbers is hard, which is why RSA works",
                    ),
                }
                kv(ui, "next prime", &r.next_prime);
                kv(ui, "previous prime", &r.prev_prime);
            });
        if !r.rounds.is_empty() {
            widgets::section(ui, "Miller–Rabin rounds (n − 1 = 2^s · d)");
            egui::Grid::new("mr").striped(true).spacing([18.0, 4.0]).show(ui, |ui| {
                widgets::table_header(ui, &["base a", "s", "sequence a^d, a^(2d), … mod n", "verdict"]);
                for row in &r.rounds {
                    ui.label(row.base.to_string());
                    ui.label(&row.s);
                    widgets::mono(ui, &row.sequence);
                    ui.label(if row.passed {
                        RichText::new("probable prime").color(OK)
                    } else {
                        RichText::new("WITNESS: composite").color(DANGER)
                    });
                    ui.end_row();
                }
            });
        }
    }
}

/// Results of the discrete-log section for (g, h, p). Brute force and baby-step giant-step take
/// up to seconds for p near the 2^44 demo limit, so this is computed off the UI thread.
struct DlogReport {
    brute: Option<u64>,
    bsgs: Option<(u64, u64)>,
    order: Option<BigUint>,
    /// (x, g^x mod p) for the first few hundred x.
    powers: Vec<[f64; 2]>,
}

impl DlogReport {
    /// Brute force gives up after this many tries.
    const BRUTE_LIMIT: u64 = 2_000_000;
    /// How many powers g^x are plotted.
    const PLOTTED: u64 = 600;

    fn new(g: u64, h: u64, p: u64) -> Self {
        let (gb, pb) = (BigUint::from(g), BigUint::from(p));
        Self {
            brute: nt::discrete_log_brute(g, h, p, Self::BRUTE_LIMIT).0,
            bsgs: nt::discrete_log_bsgs(g, h, p),
            order: nt::multiplicative_order(&gb, &pb).ok().flatten(),
            powers: (0..p.min(Self::PLOTTED))
                .map(|x| [x as f64, gb.modpow(&BigUint::from(x), &pb).to_f64().unwrap_or(0.0)])
                .collect(),
        }
    }

    fn show(this: &Result<Self, String>, ui: &mut Ui, h: u64, p: u64) {
        let r = match this {
            Ok(r) => r,
            Err(e) => return widgets::error(ui, e),
        };
        egui::Grid::new("dl_res")
            .num_columns(2)
            .striped(true)
            .spacing([24.0, 6.0])
            .show(ui, |ui| {
                kv(
                    ui,
                    "brute force (try x = 0, 1, 2…)",
                    match r.brute {
                        Some(x) => format!("x = {x}   ({} tries)", x + 1),
                        None => "not found within 2,000,000 tries".into(),
                    },
                );
                kv(
                    ui,
                    "baby-step giant-step",
                    match r.bsgs {
                        Some((x, ops)) => format!("x = {x}   (~{ops} multiplications ≈ 2·√p)"),
                        None => "no solution (h not in the subgroup generated by g)".into(),
                    },
                );
                if let Some(ord) = &r.order {
                    let kind = if *ord == BigUint::from(p - 1) {
                        "(g is a generator)"
                    } else {
                        "(g is NOT a generator)"
                    };
                    kv(ui, "order of g", format!("{ord}  {kind}"));
                }
            });
        let n = p.min(Self::PLOTTED);
        widgets::section(
            ui,
            &format!(
                "g^x mod p for x = 0…{} — looks random, which is why it's hard to invert",
                n - 1
            ),
        );
        Plot::new("dl_plot")
            .height(260.0)
            .legend(Legend::default())
            .x_axis_label("x")
            .y_axis_label("g^x mod p")
            .show(ui, |pl| {
                pl.points(
                    Points::new("g^x mod p", PlotPoints::from(r.powers.clone()))
                        .radius(2.0)
                        .color(ACCENT),
                );
                if let Some((x, _)) = r.bsgs.filter(|(x, _)| *x < n) {
                    pl.points(
                        Points::new("solution", PlotPoints::from(vec![[x as f64, h as f64]]))
                            .radius(6.0)
                            .color(WARN),
                    );
                }
            });
    }
}

/// Eve's discrete-log attack on a Diffie–Hellman run.
enum EveAttack {
    /// p is too large for the demo (≥ 2^44).
    TooLarge,
    /// BSGS found no logarithm of A.
    NotFound,
    /// Eve recovered a' with g^a' = A and computed B^a' mod p.
    Found {
        x: u64,
        steps: u64,
        elapsed: Duration,
        secret: BigUint,
    },
    /// The worker thread panicked.
    Crashed,
}

/// Eve's attack plus the order of g (shown for p < 2^64): BSGS near the 2^44 limit and the order
/// computation (which factors p − 1) are too slow for the UI thread.
struct EveReport {
    attack: EveAttack,
    order: Option<BigUint>,
}

impl EveReport {
    fn new(p: &BigUint, g: &BigUint, big_a: &BigUint, big_b: &BigUint) -> Self {
        let attack = match (p.to_u64(), g.to_u64(), big_a.to_u64()) {
            (Some(pp), Some(gg), Some(aa)) if pp < (1u64 << 44) => match timed(|| nt::discrete_log_bsgs(gg, aa, pp)) {
                (Some((x, steps)), elapsed) => EveAttack::Found {
                    x,
                    steps,
                    elapsed,
                    secret: big_b.modpow(&BigUint::from(x), p),
                },
                (None, _) => EveAttack::NotFound,
            },
            _ => EveAttack::TooLarge,
        };
        let order = if p.bits() < 64 && !g.is_one() {
            nt::multiplicative_order(g, p).ok().flatten()
        } else {
            None
        };
        Self { attack, order }
    }
}
