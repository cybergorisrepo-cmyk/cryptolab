//! Hash & Password Lab — what hashes do for banks, shops and e-mail, and how to store passwords.
//!
//! Three sub-modes:
//! * **Hash explorer** — the four vetted hash functions (SHA-2, SHA-3), plus a "flip one bit" demo
//!   that shows the avalanche effect (about half of the output bits change).
//! * **Collisions (birthday)** — a short toy hash (EXPERIMENTAL) collides after only ~√(2ⁿ) tries,
//!   which is why real digests are 256 bits.
//! * **Password storage** — the same password stored four ways, timed on this machine, with
//!   (illustrative) attacker speeds and time-to-crack.
//!
//! Slow work (birthday searches, PBKDF2, Argon2id) runs on a background thread and the result comes
//! back through an `mpsc` channel, so the window never freezes. The password is never saved to disk,
//! never logged and not kept in the results.

use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Duration;

use cryptolab_core::hash::{
    self, ATTACKER_SPEEDS, AvalancheDemo, BirthdayResult, HashAlg, HashError, PasswordAnalysis, PasswordParams,
    PasswordScheme, WeakHash,
};
use egui::text::LayoutJob;
use egui::{Color32, FontId, RichText, Sense, TextFormat, Ui, vec2};
use egui_plot::{Bar, BarChart, HLine, Legend, Line, LineStyle, Plot, PlotPoint, Points, Text};

use crate::widgets::{self, ACCENT, DANGER, MUTED, OK, WARN};

/// The demo message shown on first open (something a bank would want to protect).
const DEMO_MESSAGE: &str = "Transfer $100 to Alice";
/// Default bit to flip: bit 2 of 'T' (0x54 ^ 0x20 = 't'), so the change is visible as a letter case.
const DEMO_BIT: usize = 2;
/// Maximum number of distinct single-bit flips the avalanche histogram uses (capped at message bits).
const AVALANCHE_SAMPLES: usize = 500;
/// Default password in the storage demo: 8 characters with all four classes — the kind of password
/// many banks and shops still accept. Fast hashes fall in days; slow ones hold for millennia.
const DEMO_PASSWORD: &str = "Alice#42";

/// Which sub-mode is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Explorer,
    Collisions,
    Passwords,
}

/// A background job: `None` when idle, `Some(receiver)` while the worker thread runs.
struct Job<T> {
    rx: Option<Receiver<T>>,
}

impl<T: Send + 'static> Job<T> {
    fn idle() -> Self {
        Self { rx: None }
    }

    fn running(&self) -> bool {
        self.rx.is_some()
    }

    /// Start `work` on a new thread (ignored if one is already running).
    fn start(&mut self, work: impl FnOnce() -> T + Send + 'static) {
        if self.running() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            // If the tab was closed meanwhile the receiver is gone; that's fine.
            let _ = tx.send(work());
        });
        self.rx = Some(rx);
    }

    /// Non-blocking check: `Some(result)` once the worker has finished.
    /// A crashed worker is reported as `Err` through `on_crash`.
    fn poll(&mut self, on_crash: impl FnOnce() -> T) -> Option<T> {
        let rx = self.rx.as_ref()?;
        match rx.try_recv() {
            Ok(v) => {
                self.rx = None;
                Some(v)
            }
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                self.rx = None;
                Some(on_crash())
            }
        }
    }
}

/// One password-storage run: results arrive one scheme at a time (no password inside!).
struct PasswordRun {
    results: Vec<hash::PasswordHashResult>,
    analysis: PasswordAnalysis,
    params: PasswordParams,
}

/// Collision results for one bit width.
struct CollisionRun {
    kind: WeakHash,
    bits: u32,
    runs: Vec<BirthdayResult>,
}

/// The Hash & Password Lab tab.
pub struct HashLabTab {
    mode: Mode,

    // ---- Hash explorer ----
    message: String,
    alg: HashAlg,
    bit: usize,
    /// Cached flip demo for (message, alg, bit).
    demo: Option<Result<AvalancheDemo, HashError>>,
    /// Cached avalanche fractions over many random flips.
    samples: Vec<f64>,
    /// Key the caches were computed for.
    cache_key: Option<(String, HashAlg, usize)>,

    // ---- Collisions ----
    coll_kind: WeakHash,
    coll_bits: u32,
    coll_runs: usize,
    coll: Option<CollisionRun>,
    /// (bits, average tries) for every finished run, to plot the √ scaling.
    coll_history: Vec<(u32, f64)>,
    coll_job: Job<Result<CollisionRun, String>>,
    coll_error: Option<String>,
    coll_auto: bool,

    // ---- Passwords ----
    password: String,
    show_password: bool,
    params: PasswordParams,
    pw: Option<PasswordRun>,
    /// Results stream in one scheme at a time (fast ones first); `None` when idle.
    pw_rx: Option<Receiver<Result<hash::PasswordHashResult, String>>>,
    pw_error: Option<String>,
    pw_auto: bool,
    /// "Try to log in" box, checked against the stored Argon2id PHC string.
    login_attempt: String,
    login_job: Job<Result<bool, String>>,
    login_result: Option<Result<bool, String>>,
}

impl Default for HashLabTab {
    fn default() -> Self {
        // Optional start mode (used for screenshots): CRYPTOLAB_HASH_MODE=collisions|passwords.
        let mode = match std::env::var("CRYPTOLAB_HASH_MODE").as_deref() {
            Ok("collisions") | Ok("birthday") => Mode::Collisions,
            Ok("passwords") | Ok("password") => Mode::Passwords,
            _ => Mode::Explorer,
        };
        let mut tab = Self {
            mode,
            message: DEMO_MESSAGE.into(),
            alg: HashAlg::Sha256,
            bit: DEMO_BIT,
            demo: None,
            samples: Vec::new(),
            cache_key: None,
            coll_kind: WeakHash::TruncatedSha256,
            coll_bits: 24,
            coll_runs: 30,
            coll: None,
            coll_history: Vec::new(),
            coll_job: Job::idle(),
            coll_error: None,
            coll_auto: false,
            password: DEMO_PASSWORD.into(),
            show_password: false,
            params: PasswordParams::default(),
            pw: None,
            pw_rx: None,
            pw_error: None,
            pw_auto: false,
            login_attempt: String::new(),
            login_job: Job::idle(),
            login_result: None,
        };
        // Precompute the explorer demo so the very first frame is already rich.
        tab.refresh_explorer();
        tab
    }
}

impl HashLabTab {
    /// Draw the tab.
    pub fn ui(&mut self, ui: &mut Ui) {
        self.poll_jobs(ui);
        egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
            widgets::header(
                ui,
                "🔐 Hash & Password Lab",
                "Fingerprints for data (bank transfers, downloads, e-mail signatures) and how websites should store passwords",
            );
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.mode, Mode::Explorer, "Hash explorer");
                ui.selectable_value(&mut self.mode, Mode::Collisions, "Collisions (birthday)");
                ui.selectable_value(&mut self.mode, Mode::Passwords, "Password storage");
            });
            ui.separator();
            match self.mode {
                Mode::Explorer => self.explorer_ui(ui),
                Mode::Collisions => self.collisions_ui(ui),
                Mode::Passwords => self.passwords_ui(ui),
            }
        });
    }

    /// Collect finished background work; keep repainting while something runs.
    fn poll_jobs(&mut self, ui: &Ui) {
        if let Some(r) = self.coll_job.poll(|| Err("collision search thread crashed".into())) {
            match r {
                Ok(run) => {
                    let avg = average_tries(&run.runs);
                    self.coll_history.retain(|(b, _)| *b != run.bits);
                    self.coll_history.push((run.bits, avg));
                    self.coll_history.sort_by_key(|(b, _)| *b);
                    self.coll = Some(run);
                    self.coll_error = None;
                }
                Err(e) => self.coll_error = Some(e),
            }
        }
        self.poll_passwords();
        if let Some(r) = self.login_job.poll(|| Err("verification thread crashed".into())) {
            self.login_result = Some(r);
        }
        if self.coll_job.running() || self.pw_rx.is_some() || self.login_job.running() {
            ui.ctx().request_repaint_after(Duration::from_millis(50));
        }
    }

    // =========================================================================================
    // Hash explorer
    // =========================================================================================

    /// Recompute the flip demo and the avalanche histogram if the inputs changed.
    fn refresh_explorer(&mut self) {
        let len_bits = self.message.len() * 8;
        if len_bits > 0 && self.bit >= len_bits {
            self.bit = len_bits - 1;
        }
        let key = (self.message.clone(), self.alg, self.bit);
        if self.cache_key.as_ref() == Some(&key) {
            return;
        }
        let msg = self.message.as_bytes();
        self.demo = Some(hash::avalanche(self.alg, msg, self.bit));
        // Seeded by the message length so the histogram is stable while you move the bit slider.
        let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(msg.len() as u64);
        self.samples = hash::avalanche_samples(self.alg, msg, AVALANCHE_SAMPLES, &mut rng).unwrap_or_default();
        self.cache_key = Some(key);
    }

    fn explorer_ui(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            widgets::vetted_badge(ui, "SHA-256 / SHA-512 (FIPS 180-4) · SHA3-256 / SHA3-512 (FIPS 202) — vetted");
            ui.label(
                RichText::new(
                    "A hash is a fixed-size fingerprint: same input → same digest, any change → a totally different one.",
                )
                .color(MUTED),
            );
        });

        ui.horizontal(|ui| {
            let label = ui.label("Message:");
            ui.add(
                egui::TextEdit::singleline(&mut self.message)
                    .hint_text("type a message to hash")
                    .desired_width(420.0)
                    .font(egui::TextStyle::Monospace),
            )
            .labelled_by(label.id);
            ui.label(RichText::new(format!("{} bytes", self.message.len())).color(MUTED));
        });

        // All four digests of the message.
        let msg = self.message.as_bytes().to_vec();
        egui::Grid::new("hash_digests")
            .num_columns(3)
            .striped(true)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                for alg in HashAlg::ALL {
                    ui.label(RichText::new(alg.name()).strong());
                    ui.label(RichText::new(format!("{} bits", alg.output_bits())).color(MUTED));
                    widgets::mono(ui, &hash::digest_hex(alg, &msg));
                    ui.end_row();
                }
            });

        widgets::section(ui, "Flip ONE input bit — the avalanche effect");
        ui.horizontal_wrapped(|ui| {
            ui.label("Algorithm:");
            for alg in HashAlg::ALL {
                ui.selectable_value(&mut self.alg, alg, alg.name());
            }
            let len_bits = self.message.len() * 8;
            if len_bits > 0 {
                ui.add_space(12.0);
                ui.add(egui::Slider::new(&mut self.bit, 0..=len_bits - 1).text("bit to flip"));
                ui.label(
                    RichText::new(format!("(byte {}, bit {} of that byte)", self.bit / 8, self.bit % 8)).color(MUTED),
                );
            }
        });
        self.refresh_explorer();

        match &self.demo {
            Some(Ok(d)) => {
                let flipped = String::from_utf8_lossy(&d.flipped_message).into_owned();
                egui::Grid::new("hash_flip")
                    .num_columns(2)
                    .spacing([12.0, 4.0])
                    .show(ui, |ui| {
                        ui.label("Original:");
                        ui.label(RichText::new(&self.message).monospace().strong());
                        ui.end_row();
                        ui.label("1 bit flipped:");
                        ui.label(RichText::new(flipped).monospace().strong().color(WARN));
                        ui.end_row();
                        let a = to_hex(&d.digest_a);
                        let b = to_hex(&d.digest_b);
                        let mask = hash::hex_char_diff(&a, &b);
                        ui.label("Digest (original):");
                        highlighted_hex(ui, &a, &mask);
                        ui.end_row();
                        ui.label("Digest (flipped):");
                        highlighted_hex(ui, &b, &mask);
                        ui.end_row();
                    });
                ui.add_space(4.0);
                bit_strip(ui, &d.diff);
                let color = if (d.fraction - 0.5).abs() < 0.1 { OK } else { WARN };
                ui.label(
                    RichText::new(format!(
                        "{} of {} output bits changed ({:.1} %) — ideal is 50 %. Red hex characters differ.",
                        d.changed,
                        d.diff.len(),
                        d.fraction * 100.0
                    ))
                    .strong()
                    .color(color),
                );
            }
            Some(Err(e)) => widgets::error(ui, &e.to_string()),
            None => {}
        }

        widgets::section(
            ui,
            &format!("Avalanche over {} different single-bit flips", self.samples.len()),
        );
        if self.samples.is_empty() {
            widgets::note(ui, "Type a message to see the histogram.");
        } else {
            ui.label(
                RichText::new(format!(
                    "Average: {:.2} % of output bits changed. A good hash gives a narrow bell curve centred on 50 %.",
                    hash::mean(&self.samples) * 100.0
                ))
                .color(MUTED),
            );
            avalanche_histogram(ui, &self.samples, self.alg);
        }
        widgets::note(
            ui,
            "Where you meet this: banks and payment APIs sign a hash of each transfer (change $100 to $900 and the \
             signature no longer matches); app stores and Linux mirrors publish SHA-256 of downloads; DKIM puts a \
             SHA-256 hash of every e-mail body in its signature.",
        );
    }

    // =========================================================================================
    // Collisions
    // =========================================================================================

    fn start_collisions(&mut self) {
        let (kind, bits, runs) = (self.coll_kind, self.coll_bits, self.coll_runs);
        self.coll_job.start(move || {
            let mut rng = rand::thread_rng();
            hash::birthday_runs(kind, bits, runs, &mut rng)
                .map(|runs| CollisionRun { kind, bits, runs })
                .map_err(|e| e.to_string())
        });
    }

    fn collisions_ui(&mut self, ui: &mut Ui) {
        if !self.coll_auto {
            self.coll_auto = true;
            self.start_collisions();
        }
        widgets::experimental_banner(ui);
        ui.label(
            RichText::new(
                "Birthday paradox: with 23 people, two share a birthday with 50 % odds. For an n-bit hash, a \
                 collision appears after about √(2ⁿ) = 2^(n/2) random messages — not 2ⁿ.",
            )
            .color(MUTED),
        );

        ui.horizontal_wrapped(|ui| {
            ui.label("Hash:");
            for k in WeakHash::ALL {
                ui.selectable_value(&mut self.coll_kind, k, k.name());
            }
        });
        let running = self.coll_job.running();
        ui.horizontal_wrapped(|ui| {
            ui.add(egui::Slider::new(&mut self.coll_bits, 8..=32).text("output bits n"));
            ui.add(egui::Slider::new(&mut self.coll_runs, 5..=50).text("runs"));
            if ui
                .add_enabled(!running, egui::Button::new("▶ Find collisions"))
                .clicked()
            {
                self.start_collisions();
            }
            if running {
                ui.spinner();
                ui.label("searching…");
            }
        });
        let n = self.coll_bits;
        ui.label(format!(
            "Prediction for n = {n}: √(2ⁿ) = {:.0} tries (average for an ideal hash ≈ 1.25 × that = {:.0}); \
             brute force over all 2ⁿ values would be {:.0}.",
            hash::birthday_sqrt_bound(n),
            hash::birthday_expected_tries(n),
            2f64.powi(n as i32)
        ));
        if let Some(e) = &self.coll_error {
            widgets::error(ui, e);
        }

        if let Some(run) = &self.coll {
            let avg = average_tries(&run.runs);
            ui.label(
                RichText::new(format!(
                    "Last run: {} — {} bits, {} searches, average {:.0} tries (prediction {:.0}, ratio {:.2})",
                    run.kind.name(),
                    run.bits,
                    run.runs.len(),
                    avg,
                    hash::birthday_expected_tries(run.bits),
                    avg / hash::birthday_expected_tries(run.bits)
                ))
                .strong(),
            );
            if let Some(first) = run.runs.first() {
                egui::Frame::new()
                    .fill(ui.visuals().faint_bg_color)
                    .stroke(egui::Stroke::new(1.0, DANGER))
                    .corner_radius(6.0)
                    .inner_margin(8.0)
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new("Two different payment orders, same hash:")
                                .color(DANGER)
                                .strong(),
                        );
                        let width = (run.bits as usize).div_ceil(4);
                        widgets::mono(ui, &format!("{:<44}  →  {:0width$x}", first.message_a, first.hash));
                        widgets::mono(ui, &format!("{:<44}  →  {:0width$x}", first.message_b, first.hash));
                        ui.label(
                            RichText::new(
                                "If a bank signed only this short hash, a signature on one order would also be valid \
                                 for the other.",
                            )
                            .color(MUTED),
                        );
                    });
            }
            ui.columns(2, |cols| {
                tries_plot(&mut cols[0], run);
                scaling_plot(&mut cols[1], &self.coll_history);
            });
        }

        if self.coll_kind == WeakHash::Poly31 {
            let (a, b) = hash::POLY31_COLLISION;
            let ha = hash::toy_hash(WeakHash::Poly31, 32, a.as_bytes()).unwrap_or(0);
            let hb = hash::toy_hash(WeakHash::Poly31, 32, b.as_bytes()).unwrap_or(0);
            widgets::section(
                ui,
                "Even worse: the toy hash can be collided on purpose, with zero search",
            );
            widgets::mono(ui, &format!("{a}  →  {ha:08x}\n{b}  →  {hb:08x}"));
            ui.label(
                RichText::new("'A'·31 + 'a' = 'B'·31 + 'B' = 2112, so \"Aa\" and \"BB\" are interchangeable.")
                    .color(MUTED),
            );
        }

        widgets::vetted_badge(
            ui,
            "Real 256-bit hashes (SHA-256, SHA3-256): a collision needs ~2¹²⁸ ≈ 3.4·10³⁸ tries — at 10¹⁰ \
             hashes/s that is ~10²¹ years. That is why digests are 256 bits.",
        );
    }

    // =========================================================================================
    // Password storage
    // =========================================================================================

    fn start_passwords(&mut self) {
        if self.pw_rx.is_some() {
            return;
        }
        let params = self.params;
        self.pw = Some(PasswordRun {
            results: Vec::new(),
            analysis: hash::analyze_password(&self.password),
            params,
        });
        self.pw_error = None;
        self.login_result = None;
        // The worker gets its own copy of the password; it is dropped when the thread ends.
        let password = self.password.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut rng = rand::thread_rng();
            for scheme in PasswordScheme::ALL {
                // A fresh random 16-byte salt per hash, as a real site would use per user.
                let mut salt = [0u8; 16];
                rand::RngCore::fill_bytes(&mut rng, &mut salt);
                let r = hash::hash_password(scheme, password.as_bytes(), &salt, &params).map_err(|e| e.to_string());
                let failed = r.is_err();
                // Stop early if the tab no longer listens or something failed.
                if tx.send(r).is_err() || failed {
                    break;
                }
            }
        });
        self.pw_rx = Some(rx);
    }

    /// Collect password results as they arrive; the channel closing means the worker is done.
    fn poll_passwords(&mut self) {
        let Some(rx) = &self.pw_rx else { return };
        loop {
            match rx.try_recv() {
                Ok(Ok(r)) => {
                    if let Some(run) = &mut self.pw {
                        run.results.push(r);
                    }
                }
                Ok(Err(e)) => self.pw_error = Some(e),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.pw_rx = None;
                    break;
                }
            }
        }
    }

    fn passwords_ui(&mut self, ui: &mut Ui) {
        if !self.pw_auto {
            self.pw_auto = true;
            self.start_passwords();
        }
        let running = self.pw_rx.is_some();
        ui.horizontal_wrapped(|ui| {
            let label = ui.label("Password:");
            ui.add(
                egui::TextEdit::singleline(&mut self.password)
                    .hint_text("password to hash")
                    .password(!self.show_password)
                    .desired_width(220.0)
                    .font(egui::TextStyle::Monospace),
            )
            .labelled_by(label.id);
            ui.checkbox(&mut self.show_password, "show");
            if ui
                .add_enabled(!running, egui::Button::new("▶ Hash with all 4 schemes"))
                .clicked()
            {
                self.start_passwords();
            }
            if ui.add_enabled(!running, egui::Button::new("Clear")).clicked() {
                self.password.clear();
                self.pw = None;
                self.login_result = None;
            }
            if running {
                ui.spinner();
                let next = self.pw.as_ref().map_or(0, |r| r.results.len());
                let name = PasswordScheme::ALL.get(next).map_or("", |s| s.name());
                ui.label(format!("hashing with {name} (the slow schemes are slow on purpose)…"));
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::Slider::new(&mut self.params.pbkdf2_iterations, 1_000..=2_000_000)
                    .logarithmic(true)
                    .text("PBKDF2 iterations"),
            );
            ui.add(
                egui::Slider::new(&mut self.params.argon2_m_kib, 1_024..=262_144)
                    .logarithmic(true)
                    .text("Argon2id memory (KiB)"),
            );
            ui.add(egui::Slider::new(&mut self.params.argon2_t, 1..=6).text("Argon2id passes t"));
            if ui.small_button("OWASP defaults").clicked() {
                self.params = PasswordParams::default();
            }
        });
        ui.label(
            RichText::new("Nothing you type here is saved or logged. Defaults = OWASP minimums (PBKDF2 600 000; Argon2id m=19 MiB, t=2, p=1).")
                .color(MUTED)
                .small(),
        );
        if let Some(e) = &self.pw_error {
            widgets::error(ui, e);
        }

        if let Some(run) = self.pw.as_ref().filter(|r| !r.results.is_empty()) {
            password_summary(ui, &run.analysis);
            password_table(ui, run);
            crack_chart(ui, run);
            recommendation(ui);
            self.login_box(ui);
        } else if !running {
            widgets::note(ui, "Press ▶ to hash the password.");
        }

        if cfg!(debug_assertions) {
            ui.label(
                RichText::new("⚠ This is a debug build: measured times are several times slower than a release build.")
                    .color(WARN)
                    .small(),
            );
        }
        attacker_table(ui);
        if self.pw.as_ref().is_none_or(|r| r.results.is_empty()) {
            recommendation(ui);
        }
    }

    /// "Try to log in": verify a typed password against the stored Argon2id PHC string.
    fn login_box(&mut self, ui: &mut Ui) {
        let Some(phc) = self
            .pw
            .as_ref()
            .and_then(|r| r.results.iter().find(|x| x.scheme == PasswordScheme::Argon2id))
            .map(|x| x.stored.clone())
        else {
            return;
        };
        widgets::section(ui, "Log in: check a password against the stored Argon2id hash");
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.login_attempt)
                    .password(!self.show_password)
                    .hint_text("type a password")
                    .desired_width(220.0)
                    .font(egui::TextStyle::Monospace),
            );
            let busy = self.login_job.running();
            if ui.add_enabled(!busy, egui::Button::new("Verify")).clicked() {
                let attempt = self.login_attempt.clone();
                self.login_job
                    .start(move || hash::verify_argon2(attempt.as_bytes(), &phc).map_err(|e| e.to_string()));
            }
            if busy {
                ui.spinner();
            }
            match &self.login_result {
                Some(Ok(true)) => {
                    ui.label(RichText::new("✔ Correct password — login OK").color(OK).strong());
                }
                Some(Ok(false)) => {
                    ui.label(RichText::new("✖ Wrong password — login refused").color(DANGER).strong());
                }
                Some(Err(e)) => widgets::error(ui, e),
                None => {
                    ui.label(
                        RichText::new(
                            "The server stores only the PHC string (salt + params + hash), never the password.",
                        )
                        .color(MUTED),
                    );
                }
            }
        });
    }
}

// =============================================================================================
// Drawing helpers
// =============================================================================================

/// Hex string where characters flagged in `mask` are drawn bold red on a faint background.
fn highlighted_hex(ui: &mut Ui, hex_str: &str, mask: &[bool]) {
    let font = FontId::monospace(13.0);
    let normal = ui.visuals().text_color();
    let mut job = LayoutJob::default();
    job.wrap.max_width = ui.available_width().max(200.0);
    for (i, ch) in hex_str.chars().enumerate() {
        let differs = mask.get(i).copied().unwrap_or(false);
        let fmt = TextFormat {
            font_id: font.clone(),
            color: if differs { DANGER } else { normal },
            background: if differs {
                DANGER.gamma_multiply(0.15)
            } else {
                Color32::TRANSPARENT
            },
            ..Default::default()
        };
        let mut buf = [0u8; 4];
        job.append(ch.encode_utf8(&mut buf), 0.0, fmt);
    }
    ui.label(job);
}

/// One small cell per output bit: red = changed, faint = unchanged.
fn bit_strip(ui: &mut Ui, diff: &[bool]) {
    let per_row = 128usize;
    let rows = diff.len().div_ceil(per_row).max(1);
    let cell = ((ui.available_width() - 8.0) / per_row as f32).clamp(3.0, 9.0);
    let (rect, resp) = ui.allocate_exact_size(vec2(cell * per_row as f32, cell * 1.6 * rows as f32), Sense::hover());
    let painter = ui.painter_at(rect);
    let same = ui.visuals().widgets.inactive.bg_fill;
    for (i, &d) in diff.iter().enumerate() {
        let (r, c) = (i / per_row, i % per_row);
        let min = rect.min + vec2(c as f32 * cell, r as f32 * cell * 1.6);
        let cell_rect = egui::Rect::from_min_size(min, vec2(cell - 1.0, cell * 1.6 - 2.0));
        painter.rect_filled(cell_rect, 1.0, if d { DANGER } else { same });
    }
    resp.on_hover_text("Each cell is one output bit. Red = this bit changed after flipping one input bit.");
}

/// Histogram of "how many output bits changed" over many flips, with the ideal bell curve
/// (Binomial(n, ½) ≈ Normal(n/2, n/4)) drawn on top.
fn avalanche_histogram(ui: &mut Ui, samples: &[f64], alg: HashAlg) {
    let n = alg.output_bits();
    let half = n as f64 / 2.0;
    let sd = (n as f64 / 4.0).sqrt();
    // Bins a few bits wide (about half a standard deviation) so a few hundred samples look smooth.
    let bin = (sd / 2.0).round().max(1.0) as usize;
    let mut counts = vec![0u32; n / bin + 1];
    for &s in samples {
        let k = (s * n as f64).round() as usize / bin;
        if let Some(c) = counts.get_mut(k) {
            *c += 1;
        }
    }
    let (lo, hi) = (half - 4.5 * sd, half + 4.5 * sd);
    let bars: Vec<Bar> = counts
        .iter()
        .enumerate()
        .map(|(i, &c)| (((i * bin) as f64) + (bin as f64 - 1.0) / 2.0, c))
        .filter(|(x, c)| *c > 0 || (*x >= lo && *x <= hi))
        .map(|(x, c)| Bar::new(x, f64::from(c)).width(bin as f64 * 0.9))
        .collect();
    // Expected count per bin: samples × bin width × Normal pdf.
    let scale = samples.len() as f64 * bin as f64 / (sd * (2.0 * std::f64::consts::PI).sqrt());
    let ideal: Vec<[f64; 2]> = (0..=200)
        .map(|i| {
            let x = lo + (hi - lo) * f64::from(i) / 200.0;
            let z = (x - half) / sd;
            [x, scale * (-0.5 * z * z).exp()]
        })
        .collect();
    Plot::new("hash_avalanche_hist")
        .height(170.0)
        .legend(Legend::default())
        .x_axis_label(format!("output bits changed (of {n}); 50 % = {}", n / 2))
        .y_axis_label("count")
        .include_x(lo)
        .include_x(hi)
        .include_y(0.0)
        .allow_scroll(false)
        .allow_drag(false)
        .allow_zoom(false)
        .show(ui, |p| {
            p.bar_chart(BarChart::new(format!("{} flips", alg.name()), bars).color(ACCENT));
            p.line(Line::new("ideal: Binomial(n, ½)", ideal).color(OK).width(2.0));
        });
}

/// Lowercase hex of some bytes.
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn average_tries(runs: &[BirthdayResult]) -> f64 {
    if runs.is_empty() {
        0.0
    } else {
        runs.iter().map(|r| r.tries as f64).sum::<f64>() / runs.len() as f64
    }
}

/// Tries per run vs. the √ prediction.
fn tries_plot(ui: &mut Ui, run: &CollisionRun) {
    let pts: Vec<[f64; 2]> = run
        .runs
        .iter()
        .enumerate()
        .map(|(i, r)| [i as f64 + 1.0, r.tries as f64])
        .collect();
    let avg = average_tries(&run.runs);
    ui.label(RichText::new("Tries until the first collision, per run").strong());
    Plot::new("hash_birthday_tries")
        .height(210.0)
        .legend(Legend::default())
        .x_axis_label("run #")
        .y_axis_label("tries")
        .include_y(0.0)
        .allow_scroll(false)
        .show(ui, |p| {
            p.points(Points::new("tries (this run)", pts).color(WARN).radius(3.5));
            p.hline(
                HLine::new("√(2ⁿ)", hash::birthday_sqrt_bound(run.bits))
                    .color(OK)
                    .style(LineStyle::dashed_loose()),
            );
            p.hline(
                HLine::new("expected ≈1.25·√(2ⁿ)", hash::birthday_expected_tries(run.bits))
                    .color(OK)
                    .width(2.0),
            );
            p.hline(HLine::new("measured average", avg).color(ACCENT).width(2.0));
        });
}

/// log₂(average tries) vs. bits: the slope is ½ — doubling the bits squares the work.
fn scaling_plot(ui: &mut Ui, history: &[(u32, f64)]) {
    ui.label(RichText::new("Scaling: log₂(tries) vs. output bits (try several n)").strong());
    let measured: Vec<[f64; 2]> = history
        .iter()
        .map(|&(b, avg)| [f64::from(b), avg.max(1.0).log2()])
        .collect();
    let ideal: Vec<[f64; 2]> = (8..=32)
        .map(|b| [f64::from(b), hash::birthday_expected_tries(b).log2()])
        .collect();
    let brute: Vec<[f64; 2]> = (8..=32).map(|b| [f64::from(b), f64::from(b)]).collect();
    Plot::new("hash_birthday_scaling")
        .height(210.0)
        .legend(Legend::default())
        .x_axis_label("output bits n")
        .y_axis_label("log₂ tries")
        .allow_scroll(false)
        .show(ui, |p| {
            p.line(
                Line::new("brute force 2ⁿ", brute)
                    .color(MUTED)
                    .style(LineStyle::dashed_loose()),
            );
            p.line(Line::new("birthday ≈ n/2", ideal).color(OK).width(2.0));
            p.points(Points::new("measured", measured).color(WARN).radius(4.5));
        });
}

/// One-line summary of the password's character classes and keyspace.
fn password_summary(ui: &mut Ui, a: &PasswordAnalysis) {
    let classes: Vec<&str> = [
        (a.lower, "a-z"),
        (a.upper, "A-Z"),
        (a.digits, "0-9"),
        (a.symbols, "symbols"),
        (a.other, "non-ASCII"),
    ]
    .iter()
    .filter(|(on, _)| *on)
    .map(|(_, n)| *n)
    .collect();
    ui.label(format!(
        "Analysed password: {} characters, classes [{}] → alphabet of {} → brute-force keyspace ≈ 2^{:.1}",
        a.length,
        classes.join(", "),
        a.charset_size,
        a.keyspace_bits
    ));
    if a.common {
        ui.label(
            RichText::new(
                "⚠ This password is on the list of the most common leaked passwords: every attacker tries it first, \
                 so all schemes fall instantly.",
            )
            .color(DANGER)
            .strong(),
        );
    } else {
        ui.label(
            RichText::new(
                "Keyspace assumes random characters. Real passwords are not random: dictionary + rule attacks \
                 (\"Summer2024!\", l33t-speak) crack them far faster than these figures.",
            )
            .color(MUTED)
            .small(),
        );
    }
}

/// Row colour per scheme (worst = red, best = green).
fn scheme_color(s: PasswordScheme) -> Color32 {
    match s {
        PasswordScheme::PlainSha256 | PasswordScheme::SaltedSha256 => DANGER,
        PasswordScheme::Pbkdf2Sha256 => WARN,
        PasswordScheme::Argon2id => OK,
    }
}

/// Format a guesses-per-second figure compactly ("1.0e10/s").
fn fmt_rate(r: f64) -> String {
    if r >= 1e4 {
        format!("{r:.1e}/s")
    } else {
        format!("{r:.0}/s")
    }
}

/// Format a measured duration ("3.2 µs", "180 ms").
fn fmt_elapsed(d: Duration) -> String {
    let s = d.as_secs_f64();
    if s < 1e-3 {
        format!("{:.1} µs", s * 1e6)
    } else if s < 1.0 {
        format!("{:.0} ms", s * 1e3)
    } else {
        format!("{s:.2} s")
    }
}

/// Seconds to exhaust the keyspace for one scheme of a run.
fn crack_seconds(run: &PasswordRun, r: &hash::PasswordHashResult) -> f64 {
    let rate = hash::attacker_rate(r.scheme, &run.params, r.elapsed);
    hash::crack_time_estimate(rate, run.analysis.effective_keyspace())
}

fn password_table(ui: &mut Ui, run: &PasswordRun) {
    egui::Grid::new("hash_pw_table")
        .num_columns(5)
        .striped(true)
        .spacing([14.0, 6.0])
        .show(ui, |ui| {
            for h in [
                "Scheme",
                "Time / hash (this PC)",
                "Attacker guesses/s*",
                "Time to try all",
                "Stored in the database",
            ] {
                ui.label(RichText::new(h).strong());
            }
            ui.end_row();
            for r in &run.results {
                let c = scheme_color(r.scheme);
                ui.vertical(|ui| {
                    // Fixed width so the verdict wraps nicely instead of squeezing the column.
                    ui.set_width(260.0);
                    ui.label(RichText::new(r.scheme.name()).strong().color(c));
                    ui.label(RichText::new(r.scheme.verdict()).small().color(MUTED));
                });
                ui.label(RichText::new(fmt_elapsed(r.elapsed)).monospace());
                let rate = hash::attacker_rate(r.scheme, &run.params, r.elapsed);
                ui.label(RichText::new(fmt_rate(rate)).monospace());
                ui.label(
                    RichText::new(hash::format_duration(crack_seconds(run, r)))
                        .strong()
                        .color(c),
                );
                let shown = if r.stored.chars().count() > 64 {
                    format!("{}…", r.stored.chars().take(64).collect::<String>())
                } else {
                    r.stored.clone()
                };
                ui.label(RichText::new(shown).monospace().small())
                    .on_hover_text(&r.stored);
                ui.end_row();
            }
        });
    ui.label(
        RichText::new(format!(
            "* Illustrative model, not a benchmark: SHA-256 on a GPU rig ≈ {:.0e}/s; PBKDF2 = that ÷ (2 × iterations); \
             Argon2id = (1 ÷ time measured here) × {:.0} (memory-hardness limits GPU speed-ups).",
            hash::GPU_SHA256_PER_SEC,
            hash::ARGON2_ATTACKER_SPEEDUP
        ))
        .small()
        .color(MUTED),
    );
}

/// Horizontal bar chart of log₁₀(seconds to crack) per scheme.
fn crack_chart(ui: &mut Ui, run: &PasswordRun) {
    let bars: Vec<Bar> = run
        .results
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let secs = crack_seconds(run, r);
            let v = if secs.is_finite() { secs.max(1e-6).log10() } else { 30.0 };
            Bar::new(i as f64, v)
                .name(format!("{}: {}", r.scheme.name(), hash::format_duration(secs)))
                .fill(scheme_color(r.scheme))
                .width(0.6)
        })
        .collect();
    let names: Vec<&'static str> = run.results.iter().map(|r| r.scheme.name()).collect();
    ui.label(RichText::new("Time for an attacker to try every password of this shape (log scale)").strong());
    Plot::new("hash_pw_crack")
        .height(180.0)
        .allow_scroll(false)
        .allow_drag(false)
        .allow_zoom(false)
        .include_x(-1.0)
        .include_x(1.0)
        .include_y(3.9)
        .show_axes([true, true])
        .x_axis_label("seconds (log₁₀)")
        .x_axis_formatter(|m, _| log_seconds_label(m.value))
        .y_axis_formatter(move |m, _| {
            let i = m.value.round();
            if (m.value - i).abs() < 1e-6 && i >= 0.0 {
                names.get(i as usize).map(|s| (*s).to_string()).unwrap_or_default()
            } else {
                String::new()
            }
        })
        .show(ui, |p| {
            p.bar_chart(BarChart::new("time to crack", bars).horizontal());
            for (x, label) in [(0.0, "1 s"), (3.556, "1 h"), (7.499, "1 yr"), (17.64, "universe age")] {
                p.line(
                    Line::new(label, vec![[x, -0.5], [x, 3.5]])
                        .color(MUTED)
                        .style(LineStyle::dotted_loose()),
                );
                p.text(
                    Text::new(label, PlotPoint::new(x, 3.75), RichText::new(label).small())
                        .color(MUTED)
                        .anchor(egui::Align2::CENTER_CENTER),
                );
            }
        });
}

/// Axis label for a log₁₀(seconds) value.
fn log_seconds_label(v: f64) -> String {
    if (v - v.round()).abs() > 1e-6 {
        return String::new();
    }
    format!("1e{}", v.round() as i64)
}

/// Reference table of illustrative attacker speeds.
fn attacker_table(ui: &mut Ui) {
    egui::CollapsingHeader::new("Attacker speeds used for the estimates (illustrative, not measured)")
        .default_open(false)
        .show(ui, |ui| {
            egui::Grid::new("hash_attackers")
                .num_columns(3)
                .striped(true)
                .show(ui, |ui| {
                    for (what, rate, note) in ATTACKER_SPEEDS {
                        ui.label(what);
                        ui.label(RichText::new(fmt_rate(rate)).monospace());
                        ui.label(RichText::new(note).color(MUTED));
                        ui.end_row();
                    }
                });
        });
}

/// The take-away box.
fn recommendation(ui: &mut Ui) {
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(egui::Stroke::new(1.5, OK))
        .corner_radius(6.0)
        .inner_margin(10.0)
        .show(ui, |ui| {
            ui.label(RichText::new("🛡 Recommendation").strong().color(OK).size(15.0));
            ui.label(
                "Use Argon2id (or scrypt / bcrypt) with a unique random salt per user — plus passkeys / MFA, so a \
                 stolen hash database alone is not enough. Never store passwords in plain text or with a fast hash \
                 like SHA-256, salted or not.",
            );
        });
}
