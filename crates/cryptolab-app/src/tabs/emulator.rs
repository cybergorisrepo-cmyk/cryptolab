//! Algorithm Emulator tab: write a block cipher in CryptoLab assembly, single-step it in a
//! sandboxed virtual CPU, then run the full test bench (round trip, linearity, avalanche,
//! NIST-style randomness) and compare against AES.
//!
//! ⚠ EXPERIMENTAL — educational only, not for production.

use crate::widgets::{self, ACCENT, DANGER, MUTED, OK, WARN};
use cryptolab_core::cipher::{TestResult, aes_block_avalanche, aes_gcm_keystream, randomness_suite};
use cryptolab_core::emu::{
    self, AsmError, AttackReport, CHALLENGES, EmuCipher, EmuReport, Entry, MEM_WORDS, Program, StepInfo, TEMPLATES,
    TestConfig, Vm, VmState,
};
use egui::text::{LayoutJob, TextFormat};
use egui::{Color32, FontId, RichText, Sense, Ui};
use egui_plot::{Bar, BarChart, Legend, Line, Plot, PlotPoints};
use std::collections::{BTreeSet, VecDeque};
use std::sync::mpsc::{Receiver, channel};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Debugger,
    Bench,
    Attack,
    Ai,
    Reference,
}

/// AES reference numbers, computed once.
#[derive(Clone)]
struct AesRef {
    avalanche: f64,
    tests: Vec<TestResult>,
}

type BenchResult = Result<(EmuReport, Option<AesRef>), String>;
type MlResult = Result<emu::MlReport, String>;
/// Result of one challenge check: (passed, explanation) or an error.
type CheckResult = Result<(bool, String), String>;

/// Largest .casm file we agree to open (a cipher program is a few KB).
const MAX_CASM_BYTES: u64 = 1024 * 1024;

/// Index of the first template whose name starts with `prefix` (0 if none).
fn template_index(prefix: &str) -> usize {
    TEMPLATES.iter().position(|t| t.0.starts_with(prefix)).unwrap_or(0)
}

pub struct EmulatorTab {
    mode: Mode,
    template: usize,
    source: String,
    key_hex: String,
    pt_hex: String,

    // Assembly / cipher state
    prog: Option<Program>,
    asm_errors: Vec<AsmError>,
    cipher: Option<EmuCipher>,
    cipher_err: Option<String>,
    last_source: String,
    last_key: String,

    // Debugger
    entry: Entry,
    vm: Option<Vm>,
    last_step: Option<StepInfo>,
    trace: VecDeque<(usize, String)>,
    breakpoints: BTreeSet<usize>,
    animating: bool,
    speed: u32,
    mem_sym: usize,

    // Quick results
    quick_ct: Option<Result<(u128, Option<u128>), String>>,

    // Test bench
    samples: usize,
    bench_rx: Option<Receiver<BenchResult>>,
    bench: Option<BenchResult>,
    aes_cache: Option<AesRef>,
    bench_started: bool,

    // Attack ("Break it")
    attack: Option<Result<AttackReport, String>>,
    attack_ct_hex: String,
    show_inverse: bool,

    // AI attack (machine-learning distinguisher), run on a background thread.
    ml: Option<MlResult>,
    ml_rx: Option<Receiver<MlResult>>,
    ml_delta_bit: u32,
    ml_train: usize,

    // Open / Save .casm: (is_error, message)
    file_msg: Option<(bool, String)>,

    // Challenges: one result slot per challenge + the check running in the background.
    challenge_results: Vec<Option<CheckResult>>,
    challenge_rx: Option<(usize, Receiver<CheckResult>)>,

    // Which program + key each result was computed for (see `fingerprint`), so an exported
    // report never mixes in results that belong to an earlier version of the design.
    bench_fp: Option<u64>,
    ml_fp: Option<u64>,
    challenge_fp: Vec<Option<u64>>,
    /// Scroll the challenge list to this challenge (0-based) once its result is in (demo mode).
    scroll_to_challenge: Option<usize>,
}

impl Default for EmulatorTab {
    fn default() -> Self {
        let mode = match std::env::var("CRYPTOLAB_EMU_MODE").unwrap_or_default().as_str() {
            "bench" => Mode::Bench,
            "attack" => Mode::Attack,
            "ai" => Mode::Ai,
            "reference" => Mode::Reference,
            _ => Mode::Debugger,
        };
        // The attack demo starts on the cipher that the attack defeats.
        let template = if mode == Mode::Attack {
            template_index("Linear-only")
        } else {
            0
        };
        let (_, key, pt, src) = TEMPLATES[template];
        // The AI-attack demo uses a deliberately weakened (2-round) Toy Feistel so the model has something to find.
        let src = if mode == Mode::Ai {
            src.replace(".const ROUNDS 8", ".const ROUNDS 2")
        } else {
            src.to_string()
        };
        let mut t = Self {
            mode,
            template,
            source: src,
            key_hex: key.to_string(),
            pt_hex: pt.to_string(),
            prog: None,
            asm_errors: Vec::new(),
            cipher: None,
            cipher_err: None,
            last_source: String::new(),
            last_key: String::new(),
            entry: Entry::Encrypt,
            vm: None,
            last_step: None,
            trace: VecDeque::new(),
            breakpoints: BTreeSet::new(),
            animating: false,
            speed: 4,
            mem_sym: 0,
            quick_ct: None,
            samples: 64,
            bench_rx: None,
            bench: None,
            aes_cache: None,
            bench_started: false,
            attack: None,
            attack_ct_hex: String::new(),
            show_inverse: false,
            ml: None,
            ml_rx: None,
            ml_delta_bit: 0,
            ml_train: 20_000,
            file_msg: None,
            challenge_results: vec![None; CHALLENGES.len()],
            challenge_rx: None,
            bench_fp: None,
            ml_fp: None,
            challenge_fp: vec![None; CHALLENGES.len()],
            scroll_to_challenge: None,
        };
        t.rebuild();
        if mode == Mode::Attack {
            t.run_attack();
        }
        if mode == Mode::Ai {
            t.start_ml();
        }
        // The reference demo checks the newest challenge ("Beat the AI") and scrolls to its result.
        if mode == Mode::Reference {
            let last = CHALLENGES.len() - 1;
            t.start_check(last);
            t.scroll_to_challenge = Some(last);
        }
        // Demo: step a few instructions so the debugger shows live state on first open.
        if mode == Mode::Debugger {
            for _ in 0..9 {
                t.step_once();
            }
        }
        t
    }
}

// ---------------------------------------------------------------------------------------------
// Syntax highlighting
// ---------------------------------------------------------------------------------------------

/// Editor colours. Two palettes: the dark one is VS Code-like; the light one uses darker,
/// more saturated hues so every token stays readable on a white background.
#[derive(Clone, Copy)]
struct Palette {
    comment: Color32,
    directive: Color32,
    label: Color32,
    op: Color32,
    reg: Color32,
    num: Color32,
    text: Color32,
    /// Background of the line about to execute.
    bg_pc: Color32,
    /// Background of a line with an assembly error.
    bg_err: Color32,
    /// Line-number gutter background and text.
    gutter_bg: Color32,
    gutter_text: Color32,
    /// Background of the assembly-error box.
    err_box: Color32,
}

const DARK: Palette = Palette {
    comment: Color32::from_rgb(0x6a, 0x99, 0x55),
    directive: Color32::from_rgb(0xc5, 0x86, 0xc0),
    label: Color32::from_rgb(0xdc, 0xdc, 0xaa),
    op: Color32::from_rgb(0x56, 0x9c, 0xd6),
    reg: Color32::from_rgb(0xff, 0xb7, 0x4d),
    num: Color32::from_rgb(0xb5, 0xce, 0xa8),
    text: Color32::from_rgb(0xd4, 0xd4, 0xd4),
    bg_pc: Color32::from_rgb(0x1f, 0x3d, 0x5c),
    bg_err: Color32::from_rgb(0x5a, 0x1d, 0x1d),
    gutter_bg: Color32::from_gray(24),
    gutter_text: Color32::from_gray(110),
    err_box: Color32::from_rgb(0x3a, 0x14, 0x14),
};

const LIGHT: Palette = Palette {
    comment: Color32::from_rgb(0x2e, 0x7d, 0x32),
    directive: Color32::from_rgb(0x8e, 0x24, 0xaa),
    label: Color32::from_rgb(0x79, 0x5e, 0x26),
    op: Color32::from_rgb(0x0b, 0x5c, 0xad),
    reg: Color32::from_rgb(0xb3, 0x4d, 0x00),
    num: Color32::from_rgb(0x09, 0x86, 0x58),
    text: Color32::from_rgb(0x1e, 0x1e, 0x1e),
    bg_pc: Color32::from_rgb(0xcf, 0xe3, 0xff),
    bg_err: Color32::from_rgb(0xff, 0xd6, 0xd6),
    gutter_bg: Color32::from_gray(236),
    gutter_text: Color32::from_gray(130),
    err_box: Color32::from_rgb(0xff, 0xe8, 0xe8),
};

/// The palette that matches the current theme.
fn palette(ui: &Ui) -> &'static Palette {
    if ui.visuals().dark_mode { &DARK } else { &LIGHT }
}

fn highlight(
    src: &str,
    font: &FontId,
    pc_line: Option<usize>,
    err_lines: &BTreeSet<usize>,
    pal: &Palette,
) -> LayoutJob {
    let mut job = LayoutJob::default();
    for (i, line) in src.split_inclusive('\n').enumerate() {
        let ln = i + 1;
        let bg = if Some(ln) == pc_line {
            pal.bg_pc
        } else if err_lines.contains(&ln) {
            pal.bg_err
        } else {
            Color32::TRANSPARENT
        };
        let fmt = |c: Color32| TextFormat {
            font_id: font.clone(),
            color: c,
            background: bg,
            ..Default::default()
        };
        // Split off the comment.
        let cpos = line.find([';', '#']).unwrap_or(line.len());
        let (code, comment) = line.split_at(cpos);
        let trimmed = code.trim_start();
        let mut first_word = true;
        // Tokenise code: words, punctuation, whitespace.
        let mut tok = String::new();
        let flush = |tok: &mut String, job: &mut LayoutJob, first: &mut bool| {
            if tok.is_empty() {
                return;
            }
            let t = tok.as_str();
            let color = if trimmed.starts_with('.') && *first {
                pal.directive
            } else if t.ends_with(':') {
                pal.label
            } else if *first {
                pal.op
            } else if t.len() >= 2 && t.starts_with(['r', 'R']) && t[1..].parse::<u8>().map(|n| n < 16).unwrap_or(false)
            {
                pal.reg
            } else if t.starts_with(|c: char| c.is_ascii_digit() || c == '-') {
                pal.num
            } else {
                pal.text
            };
            if !t.ends_with(':') {
                *first = false;
            }
            job.append(t, 0.0, fmt(color));
            tok.clear();
        };
        for ch in code.chars() {
            if ch.is_alphanumeric() || ch == '_' || ch == '.' || ch == ':' || (ch == '-' && tok.is_empty()) {
                tok.push(ch);
            } else {
                flush(&mut tok, &mut job, &mut first_word);
                let mut b = [0u8; 4];
                job.append(ch.encode_utf8(&mut b), 0.0, fmt(pal.text));
            }
        }
        flush(&mut tok, &mut job, &mut first_word);
        if !comment.is_empty() {
            job.append(comment, 0.0, fmt(pal.comment));
        }
    }
    job
}

fn hex32(v: u32) -> String {
    format!("{v:08x}")
}

/// Turn a program name into a safe file-name stem (letters, digits, '-' and '_' only).
fn file_stem(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

impl EmulatorTab {
    /// (source, key hex, plaintext hex) to remember between runs.
    pub fn persisted(&self) -> (String, String, String) {
        (self.source.clone(), self.key_hex.clone(), self.pt_hex.clone())
    }

    /// Restore saved work; the program is re-assembled on the next frame.
    pub fn restore(&mut self, source: String, key_hex: String, pt_hex: String) {
        self.source = source;
        self.key_hex = key_hex;
        self.pt_hex = pt_hex;
        self.rebuild();
    }

    /// Re-assemble and rebuild the cipher (runs `setup`) when source or key changed.
    fn rebuild(&mut self) {
        if self.source == self.last_source
            && self.key_hex == self.last_key
            && (self.prog.is_some() || !self.asm_errors.is_empty())
        {
            return;
        }
        self.last_source = self.source.clone();
        self.last_key = self.key_hex.clone();
        self.cipher = None;
        self.cipher_err = None;
        self.attack = None; // the old attack result describes the old cipher
        self.vm = None;
        self.last_step = None;
        self.trace.clear();
        self.animating = false;
        match emu::assemble(&self.source) {
            Ok(p) => {
                self.asm_errors.clear();
                match emu::parse_key_hex(&self.key_hex, p.key_bits) {
                    Ok(k) => match EmuCipher::new(p.clone(), &k, emu::DEFAULT_MAX_STEPS) {
                        Ok(c) => self.cipher = Some(c),
                        Err(e) => self.cipher_err = Some(e),
                    },
                    Err(e) => self.cipher_err = Some(format!("key: {e}")),
                }
                if p.decrypt.is_none() && self.entry == Entry::Decrypt {
                    self.entry = Entry::Encrypt;
                }
                if p.setup.is_none() && self.entry == Entry::Setup {
                    self.entry = Entry::Encrypt;
                }
                self.prog = Some(p);
            }
            Err(errs) => {
                self.asm_errors = errs;
                self.prog = None;
            }
        }
        self.refresh_quick();
        self.reset_vm();
    }

    fn refresh_quick(&mut self) {
        self.quick_ct = match (&self.cipher, &self.prog) {
            (Some(c), Some(p)) => Some(emu::parse_block_hex(&self.pt_hex, p.block_bits).and_then(|pt| {
                let ct = c.encrypt(pt)?;
                let back = c.decrypt(ct)?;
                Ok((ct, back))
            })),
            _ => None,
        };
    }

    fn reset_vm(&mut self) {
        self.last_step = None;
        self.trace.clear();
        self.animating = false;
        let (Some(p), Some(c)) = (&self.prog, &self.cipher) else {
            self.vm = None;
            return;
        };
        let Some(pc) = p.entry(self.entry) else {
            self.vm = None;
            return;
        };
        let mut vm = if self.entry == Entry::Setup {
            // Setup starts from fresh memory with only the key loaded.
            let mut vm = Vm::new(p);
            if let Ok(k) = emu::parse_key_hex(&self.key_hex, p.key_bits) {
                vm.load_key(&k);
            }
            vm
        } else {
            c.vm()
        };
        let block = if self.entry == Entry::Setup {
            Vec::new()
        } else {
            let x = emu::parse_block_hex(&self.pt_hex, p.block_bits).unwrap_or(0);
            let x = if self.entry == Entry::Decrypt {
                c.encrypt(x).unwrap_or(x) // decrypt the ciphertext of the plaintext
            } else {
                x
            };
            emu::block_to_words(x, p.block_words())
        };
        vm.start(pc, &block);
        self.vm = Some(vm);
    }

    fn step_once(&mut self) -> bool {
        let (Some(p), Some(vm)) = (&self.prog, &mut self.vm) else {
            return false;
        };
        if vm.state != VmState::Running {
            return false;
        }
        if vm.steps >= emu::DEFAULT_MAX_STEPS * 10 {
            vm.state = VmState::Fault("step limit reached — infinite loop?".into());
            return false;
        }
        let info = vm.step(p);
        let mut desc = String::new();
        for (r, old, new) in [info.reg_changed, info.reg_changed2].into_iter().flatten() {
            desc.push_str(&format!("r{r}: {} → {}  ", hex32(old), hex32(new)));
        }
        if let Some((a, old, new)) = info.mem_write {
            desc.push_str(&format!("M[{a}]: {} → {}", hex32(old), hex32(new)));
        }
        self.trace.push_back((info.line, desc));
        while self.trace.len() > 200 {
            self.trace.pop_front();
        }
        self.last_step = Some(info);
        vm.state == VmState::Running
    }

    /// Run until halt, fault, or a breakpoint line (after at least one step).
    fn run_to_break(&mut self) {
        let mut first = true;
        for _ in 0..(emu::DEFAULT_MAX_STEPS * 10) {
            if !first
                && let (Some(p), Some(vm)) = (&self.prog, &self.vm)
                && let Some(l) = p.line_of(vm.pc)
                && self.breakpoints.contains(&l)
            {
                return;
            }
            first = false;
            if !self.step_once() {
                return;
            }
        }
    }

    fn current_line(&self) -> Option<usize> {
        let vm = self.vm.as_ref()?;
        if vm.state == VmState::Running || vm.state == VmState::Ready {
            self.prog.as_ref()?.line_of(vm.pc)
        } else {
            self.last_step.as_ref().map(|s| s.line)
        }
    }

    /// Replace the editor contents with template `i`.
    fn load_template(&mut self, i: usize) {
        let Some(&(_, k, pt, src)) = TEMPLATES.get(i) else {
            return;
        };
        self.template = i;
        self.source = src.to_string();
        self.key_hex = k.to_string();
        self.pt_hex = pt.to_string();
        self.breakpoints.clear();
        self.bench = None;
        self.attack = None;
    }

    /// "Open .casm…": read a file chosen by the user; errors are shown in the UI.
    fn open_casm(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("CryptoLab script", &["casm"])
            .add_filter("All files", &["*"])
            .pick_file()
        else {
            return; // cancelled
        };
        let shown = path.display().to_string();
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if size > MAX_CASM_BYTES {
            self.file_msg = Some((true, format!("{shown} is {size} bytes — too large for a .casm program")));
            return;
        }
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let (header, body) = emu::parse_casm(&text);
                self.source = body;
                if let Some(k) = header.key_hex {
                    self.key_hex = k;
                }
                if let Some(p) = header.plaintext_hex {
                    self.pt_hex = p;
                }
                self.breakpoints.clear();
                self.bench = None;
                self.attack = None;
                self.file_msg = Some((false, format!("opened {shown}")));
            }
            Err(e) => self.file_msg = Some((true, format!("could not open {shown}: {e}"))),
        }
    }

    /// "Save .casm…": write the source with `; @key` / `; @plaintext` header comments.
    fn save_casm(&mut self) {
        // Suggest a file name from the program's .name.
        let stem = file_stem(self.prog.as_ref().map(|p| p.name.as_str()).unwrap_or("cipher"));
        let Some(path) = rfd::FileDialog::new()
            .add_filter("CryptoLab script", &["casm"])
            .set_file_name(format!("{stem}.casm"))
            .save_file()
        else {
            return; // cancelled
        };
        let text = emu::write_casm(&self.source, &self.key_hex, &self.pt_hex);
        let shown = path.display().to_string();
        self.file_msg = Some(match std::fs::write(&path, text) {
            Ok(()) => (false, format!("saved {shown}")),
            Err(e) => (true, format!("could not save {shown}: {e}")),
        });
    }

    /// Identifies the current program + key: results are only reused in a report when the
    /// fingerprint they were computed for matches.
    fn fingerprint(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.source.hash(&mut h);
        self.key_hex.trim().hash(&mut h);
        h.finish()
    }

    /// Build the Markdown design report from the latest results for the CURRENT program and key.
    ///
    /// Results computed for an earlier version are left out ("not run"); their names are
    /// returned so the UI can say so. The Break-it attack is fast (n + 101 encryptions), so it
    /// is run here if needed; the test bench and AI attack are not (they take seconds).
    fn build_report(&mut self) -> Result<(String, Vec<&'static str>), String> {
        self.rebuild();
        let Some(prog) = self.prog.clone() else {
            return Err("fix the assembly errors first — the report needs a program that assembles".into());
        };
        if self.attack.is_none()
            && let Some(c) = &self.cipher
        {
            self.attack = Some(emu::break_affine(c, 2026));
        }
        let fp = Some(self.fingerprint());
        let mut stale = Vec::new();
        let bench = match &self.bench {
            Some(Ok((r, _))) if self.bench_fp == fp => Some(r),
            Some(Ok(_)) => {
                stale.push("test bench");
                None
            }
            _ => None,
        };
        let ai = match &self.ml {
            Some(Ok(r)) if self.ml_fp == fp => Some(r),
            Some(Ok(_)) => {
                stale.push("AI attack");
                None
            }
            _ => None,
        };
        let mut challenges = Vec::with_capacity(CHALLENGES.len());
        for (res, res_fp) in self.challenge_results.iter().zip(&self.challenge_fp) {
            if res.is_some() && *res_fp != fp {
                if !stale.contains(&"challenges") {
                    stale.push("challenges");
                }
                challenges.push(None);
            } else {
                challenges.push(res.clone());
            }
        }
        let attack = self.attack.as_ref().and_then(|a| a.as_ref().ok());
        let md = emu::design_report(&emu::DesignReportInput {
            prog: &prog,
            source: &self.source,
            key_hex: &self.key_hex,
            pt_hex: &self.pt_hex,
            bench,
            attack,
            ai,
            challenges: &challenges,
        });
        Ok((md, stale))
    }

    /// Text for the status line after exporting / copying: mentions left-out stale results.
    fn report_note(done: String, stale: &[&str]) -> String {
        if stale.is_empty() {
            done
        } else {
            format!(
                "{done} — {} left out (computed for an earlier version: re-run to include)",
                stale.join(", ")
            )
        }
    }

    /// "Export report…": save the Markdown design report as a .md file.
    fn export_report(&mut self) {
        let (md, stale) = match self.build_report() {
            Ok(r) => r,
            Err(e) => {
                self.file_msg = Some((true, e));
                return;
            }
        };
        let stem = file_stem(self.prog.as_ref().map(|p| p.name.as_str()).unwrap_or("cipher"));
        let Some(path) = rfd::FileDialog::new()
            .add_filter("Markdown", &["md"])
            .set_file_name(format!("{stem}-report.md"))
            .save_file()
        else {
            return; // cancelled
        };
        let shown = path.display().to_string();
        self.file_msg = Some(match std::fs::write(&path, md) {
            Ok(()) => (false, Self::report_note(format!("report saved to {shown}"), &stale)),
            Err(e) => (true, format!("could not save {shown}: {e}")),
        });
    }

    /// "Copy report": put the Markdown design report on the clipboard.
    fn copy_report(&mut self, ctx: &egui::Context) {
        match self.build_report() {
            Ok((md, stale)) => {
                ctx.copy_text(md);
                self.file_msg = Some((
                    false,
                    Self::report_note(
                        "report copied — paste it into GitHub Discussions → Show and tell".into(),
                        &stale,
                    ),
                ));
            }
            Err(e) => self.file_msg = Some((true, e)),
        }
    }

    /// Run the "Break it" attack against the current cipher (only its encrypt oracle is used).
    fn run_attack(&mut self) {
        self.rebuild();
        let Some(c) = &self.cipher else {
            self.attack = Some(Err("fix the program / key first (see the status line)".into()));
            return;
        };
        let res = emu::break_affine(c, 2026);
        // Pre-fill the "decrypt without the key" box with the ciphertext of the current plaintext.
        if let Some(Ok((ct, _))) = &self.quick_ct {
            self.attack_ct_hex = emu::format_block(*ct, c.bits());
        }
        self.attack = Some(res);
    }

    /// Start checking challenge `idx` (0-based) in a background thread.
    fn start_check(&mut self, idx: usize) {
        let (Some(p), Some(ch)) = (self.prog.clone(), CHALLENGES.get(idx)) else {
            return;
        };
        let key = match emu::parse_key_hex(&self.key_hex, p.key_bits) {
            Ok(k) => k,
            Err(e) => {
                self.challenge_results[idx] = Some(Err(format!("key: {e}")));
                return;
            }
        };
        let id = ch.id;
        self.challenge_fp[idx] = Some(self.fingerprint());
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let _ = tx.send(emu::check_challenge(id, &p, &key));
        });
        self.challenge_results[idx] = None;
        self.challenge_rx = Some((idx, rx));
    }

    fn start_bench(&mut self) {
        let Some(p) = self.prog.clone() else { return };
        let Ok(key) = emu::parse_key_hex(&self.key_hex, p.key_bits) else {
            return;
        };
        let cfg = TestConfig {
            samples: self.samples,
            ..TestConfig::default()
        };
        let aes_cached = self.aes_cache.clone();
        self.bench_fp = Some(self.fingerprint());
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let res = emu::analyze(&p, &key, cfg).map(|r| {
                let aes = aes_cached.or_else(|| {
                    let av = aes_block_avalanche(cfg.samples.min(64), cfg.seed).ok()?.0;
                    let ks = aes_gcm_keystream(cfg.keystream_bytes).ok()?;
                    Some(AesRef {
                        avalanche: av,
                        tests: randomness_suite(&ks),
                    })
                });
                (r, aes)
            });
            let _ = tx.send(res);
        });
        self.bench_rx = Some(rx);
    }

    // -----------------------------------------------------------------------------------------
    // UI
    // -----------------------------------------------------------------------------------------

    pub fn ui(&mut self, ui: &mut Ui) {
        widgets::header(
            ui,
            "Algorithm Emulator",
            "Invent new ciphers in a sandboxed CPU, then attack them — statistically, algebraically and with AI — before anyone trusts them.",
        );
        widgets::experimental_banner(ui);
        ui.add_space(4.0);

        // ---- toolbar ------------------------------------------------------------------------
        ui.horizontal_wrapped(|ui| {
            let prev = self.template;
            egui::ComboBox::from_label("template")
                .selected_text(TEMPLATES[self.template].0)
                .width(230.0)
                .show_ui(ui, |ui| {
                    for (i, (name, ..)) in TEMPLATES.iter().enumerate() {
                        ui.selectable_value(&mut self.template, i, *name);
                    }
                });
            if self.template != prev {
                self.load_template(self.template);
            }
            if ui
                .button("Open .casm…")
                .on_hover_text(
                    "load a CryptoLab assembly file (key/plaintext from its '; @key' / '; @plaintext' header)",
                )
                .clicked()
            {
                self.open_casm();
            }
            if ui
                .button("Save .casm…")
                .on_hover_text(
                    "save the source; the key and plaintext are stored as '; @key' / '; @plaintext' comments",
                )
                .clicked()
            {
                self.save_casm();
            }
            if ui
                .button("Export report…")
                .on_hover_text(
                    "save a Markdown report of this design (source, test bench, Break-it, AI attack, challenges) \
                     to share in GitHub Discussions → Show and tell",
                )
                .clicked()
            {
                self.export_report();
            }
            if ui
                .button("Copy report")
                .on_hover_text("copy the same Markdown report to the clipboard")
                .clicked()
            {
                let ctx = ui.ctx().clone();
                self.copy_report(&ctx);
            }
            ui.separator();
            let key_label = ui.label("key (hex)").id;
            ui.add(
                egui::TextEdit::singleline(&mut self.key_hex)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(270.0),
            )
            .labelled_by(key_label);
            let pt_label = ui.label("plaintext (hex)").id;
            if ui
                .add(
                    egui::TextEdit::singleline(&mut self.pt_hex)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(140.0),
                )
                .labelled_by(pt_label)
                .changed()
            {
                self.refresh_quick();
                self.reset_vm();
            }
            ui.separator();
            ui.selectable_value(&mut self.mode, Mode::Debugger, "Editor & debugger");
            ui.selectable_value(&mut self.mode, Mode::Bench, "Test bench");
            ui.selectable_value(&mut self.mode, Mode::Attack, "Attack");
            ui.selectable_value(&mut self.mode, Mode::Ai, "AI attack")
                .on_hover_text("can a machine-learning model tell your cipher apart from random?");
            ui.selectable_value(&mut self.mode, Mode::Reference, "Instruction set");
        });
        self.rebuild();
        if let Some((is_err, msg)) = self.file_msg.clone() {
            ui.horizontal(|ui| {
                if is_err {
                    widgets::error(ui, &msg);
                } else {
                    ui.label(RichText::new(format!("✔ {msg}")).color(OK));
                }
                if ui.small_button("✖").on_hover_text("dismiss").clicked() {
                    self.file_msg = None;
                }
            });
        }

        // ---- status line --------------------------------------------------------------------
        ui.horizontal_wrapped(|ui| {
            if !self.asm_errors.is_empty() {
                ui.label(
                    RichText::new(format!("✖ {} assembly error(s)", self.asm_errors.len()))
                        .color(DANGER)
                        .strong(),
                );
            } else if let Some(e) = &self.cipher_err {
                ui.label(RichText::new(format!("✖ {e}")).color(DANGER));
            } else if let Some(p) = &self.prog {
                ui.label(RichText::new(format!("✔ \"{}\" assembled", p.name)).color(OK));
                ui.label(
                    RichText::new(format!(
                        "{}-bit block · {}-bit key · {} instructions · entries: {}encrypt{}",
                        p.block_bits,
                        p.key_bits,
                        p.instrs.len(),
                        if p.setup.is_some() { "setup, " } else { "" },
                        if p.decrypt.is_some() { ", decrypt" } else { "" }
                    ))
                    .color(MUTED),
                );
                if let Some(q) = &self.quick_ct {
                    match q {
                        Ok((ct, back)) => {
                            ui.label(
                                RichText::new(format!("→ ciphertext {}", emu::format_block(*ct, p.block_bits)))
                                    .monospace()
                                    .color(ACCENT),
                            );
                            match back {
                                Some(b) if emu::parse_block_hex(&self.pt_hex, p.block_bits).ok() == Some(*b) => {
                                    ui.label(RichText::new("decrypts back ✔").color(OK));
                                }
                                Some(b) => {
                                    ui.label(
                                        RichText::new(format!("decrypts to {} ✖", emu::format_block(*b, p.block_bits)))
                                            .color(DANGER),
                                    );
                                }
                                None => {
                                    ui.label(RichText::new("(no decrypt)").color(MUTED));
                                }
                            }
                        }
                        Err(e) => {
                            ui.label(RichText::new(format!("✖ {e}")).color(DANGER));
                        }
                    }
                }
            }
        });
        ui.separator();

        match self.mode {
            Mode::Debugger => self.debugger_ui(ui),
            Mode::Bench => self.bench_ui(ui),
            Mode::Attack => self.attack_ui(ui),
            Mode::Ai => self.ai_ui(ui),
            Mode::Reference => self.reference_ui(ui),
        }
    }

    fn editor_ui(&mut self, ui: &mut Ui) {
        let font = FontId::monospace(13.0);
        let pal = *palette(ui);
        let row_h = ui.fonts_mut(|f| f.row_height(&font));
        let pc_line = self.current_line();
        let err_lines: BTreeSet<usize> = self.asm_errors.iter().map(|e| e.line).collect();
        let n_lines = self.source.lines().count().max(1) + 1;
        egui::ScrollArea::both()
            .id_salt("emu_editor")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    let margin_y = 4.0;
                    let (gutter, gresp) = ui.allocate_exact_size(
                        egui::vec2(46.0, n_lines as f32 * row_h + 2.0 * margin_y),
                        Sense::click(),
                    );
                    let mut layouter = |ui: &Ui, buf: &dyn egui::TextBuffer, _w: f32| {
                        let mut job = highlight(buf.as_str(), &font, pc_line, &err_lines, palette(ui));
                        job.wrap.max_width = f32::INFINITY;
                        ui.fonts_mut(|f| f.layout_job(job))
                    };
                    let out = egui::TextEdit::multiline(&mut self.source)
                        .code_editor()
                        .hint_text("CryptoLab assembly source")
                        .lock_focus(true)
                        .margin(egui::Margin::symmetric(6, margin_y as i8))
                        .desired_width(f32::INFINITY)
                        .desired_rows(n_lines)
                        .layouter(&mut layouter)
                        .show(ui);
                    // Gutter: line numbers + breakpoints (click to toggle).
                    let painter = ui.painter();
                    let top = out.galley_pos.y;
                    painter.rect_filled(gutter, 0.0, pal.gutter_bg);
                    for i in 0..n_lines - 1 {
                        let ln = i + 1;
                        let y = top + i as f32 * row_h + row_h / 2.0;
                        let color = if Some(ln) == pc_line {
                            ACCENT
                        } else if err_lines.contains(&ln) {
                            DANGER
                        } else {
                            pal.gutter_text
                        };
                        painter.text(
                            egui::pos2(gutter.right() - 6.0, y),
                            egui::Align2::RIGHT_CENTER,
                            ln.to_string(),
                            FontId::monospace(11.0),
                            color,
                        );
                        if self.breakpoints.contains(&ln) {
                            painter.circle_filled(egui::pos2(gutter.left() + 8.0, y), 4.5, DANGER);
                        }
                        if Some(ln) == pc_line {
                            painter.text(
                                egui::pos2(gutter.left() + 16.0, y),
                                egui::Align2::LEFT_CENTER,
                                "▶",
                                FontId::monospace(11.0),
                                ACCENT,
                            );
                        }
                    }
                    if gresp.clicked()
                        && let Some(pos) = gresp.interact_pointer_pos()
                    {
                        let ln = ((pos.y - top) / row_h).floor() as isize + 1;
                        if ln >= 1 {
                            let ln = ln as usize;
                            if !self.breakpoints.remove(&ln) {
                                self.breakpoints.insert(ln);
                            }
                        }
                    }
                    gresp.on_hover_text("click a line number to toggle a breakpoint");
                });
            });
    }

    fn debugger_ui(&mut self, ui: &mut Ui) {
        if self.animating {
            for _ in 0..self.speed {
                let at_bp = self
                    .vm
                    .as_ref()
                    .and_then(|vm| self.prog.as_ref().and_then(|p| p.line_of(vm.pc)))
                    .is_some_and(|l| self.breakpoints.contains(&l));
                if !self.step_once() || (at_bp && self.last_step.is_some()) {
                    self.animating = false;
                    break;
                }
            }
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(60));
        }

        egui::Panel::right("emu_dbg")
            .resizable(true)
            .default_size(470.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("emu_dbg_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        self.controls_ui(ui);
                        ui.separator();
                        self.registers_ui(ui);
                        ui.separator();
                        self.memory_ui(ui);
                        ui.separator();
                        self.trace_ui(ui);
                    });
            });
        egui::CentralPanel::default().show(ui, |ui| {
            if !self.asm_errors.is_empty() {
                egui::Frame::new()
                    .fill(palette(ui).err_box)
                    .corner_radius(6.0)
                    .inner_margin(6.0)
                    .show(ui, |ui| {
                        for e in self.asm_errors.iter().take(6) {
                            ui.label(RichText::new(e.to_string()).monospace().color(DANGER));
                        }
                    });
            }
            self.editor_ui(ui);
        });
    }

    fn controls_ui(&mut self, ui: &mut Ui) {
        ui.label(RichText::new("Debugger").strong().size(15.0));
        let Some(p) = self.prog.clone() else {
            widgets::note(ui, "Fix the assembly errors to start debugging.");
            return;
        };
        ui.horizontal(|ui| {
            ui.label("entry:");
            let before = self.entry;
            for e in [Entry::Setup, Entry::Encrypt, Entry::Decrypt] {
                ui.add_enabled_ui(p.entry(e).is_some(), |ui| {
                    ui.selectable_value(&mut self.entry, e, e.label());
                });
            }
            if self.entry != before {
                self.reset_vm();
            }
        });
        ui.horizontal(|ui| {
            if ui.button("⟲ Reset").clicked() {
                self.reset_vm();
            }
            if ui.button("Step").clicked() {
                self.step_once();
            }
            if ui.button("Step ×10").clicked() {
                for _ in 0..10 {
                    if !self.step_once() {
                        break;
                    }
                }
            }
            if ui.button("▶ Run to breakpoint/end").clicked() {
                self.run_to_break();
            }
            let label = if self.animating { "⏸ Pause" } else { "Animate" };
            if ui.button(label).clicked() {
                self.animating = !self.animating;
            }
        });
        ui.add(
            egui::Slider::new(&mut self.speed, 1..=200)
                .logarithmic(true)
                .text("steps / frame"),
        );
        if let Some(vm) = &self.vm {
            let (txt, col) = match &vm.state {
                VmState::Ready => ("ready".to_string(), MUTED),
                VmState::Running => (format!("running — next line {}", p.line_of(vm.pc).unwrap_or(0)), ACCENT),
                VmState::Halted => ("halted ✔".to_string(), OK),
                VmState::Fault(m) => (format!("FAULT: {m}"), DANGER),
            };
            ui.label(RichText::new(format!("{} · {} steps · call depth {}", txt, vm.steps, vm.stack.len())).color(col));
            if vm.state == VmState::Halted && self.entry != Entry::Setup {
                let out = emu::words_to_block(&vm.regs[..p.block_words()]);
                ui.label(
                    RichText::new(format!("output block = {}", emu::format_block(out, p.block_bits)))
                        .monospace()
                        .strong()
                        .color(OK),
                );
            }
        } else if self.cipher_err.is_some() {
            widgets::error(ui, "cipher could not be prepared (see status line)");
        }
    }

    fn registers_ui(&mut self, ui: &mut Ui) {
        ui.label(RichText::new("Registers").strong());
        let Some(vm) = &self.vm else { return };
        let bw = self.prog.as_ref().map(|p| p.block_words()).unwrap_or(0);
        let changed: Vec<u8> = self
            .last_step
            .as_ref()
            .map(|s| {
                [s.reg_changed, s.reg_changed2]
                    .into_iter()
                    .flatten()
                    .map(|c| c.0)
                    .collect()
            })
            .unwrap_or_default();
        egui::Grid::new("emu_regs")
            .num_columns(8)
            .spacing([6.0, 3.0])
            .show(ui, |ui| {
                for row in 0..4 {
                    for col in 0..4 {
                        let r = row * 4 + col;
                        let name = RichText::new(format!("r{r}")).monospace().color(if (r as usize) < bw {
                            WARN
                        } else {
                            MUTED
                        });
                        ui.label(name);
                        let mut v = RichText::new(hex32(vm.regs[r as usize])).monospace();
                        if changed.contains(&(r as u8)) {
                            v = v.color(Color32::BLACK).background_color(ACCENT);
                        }
                        ui.label(v);
                    }
                    ui.end_row();
                }
            });
        ui.label(
            RichText::new("orange = block registers (input/output)")
                .small()
                .color(MUTED),
        );
    }

    fn memory_ui(&mut self, ui: &mut Ui) {
        ui.label(RichText::new("Memory").strong());
        let Some(vm) = &self.vm else { return };
        let Some(p) = &self.prog else { return };
        let mut regions: Vec<(String, u32, u32)> = vec![("K (key)".into(), emu::KEY_BASE, (p.key_bits / 32) as u32)];
        regions.extend(p.symbols.iter().map(|s| (s.name.clone(), s.addr, s.len)));
        if self.mem_sym >= regions.len() {
            self.mem_sym = 0;
        }
        ui.horizontal_wrapped(|ui| {
            for (i, (n, a, l)) in regions.iter().enumerate() {
                ui.selectable_value(&mut self.mem_sym, i, format!("{n} @{a} [{l}]"));
            }
        });
        let (_, addr, len) = regions[self.mem_sym].clone();
        let write = self.last_step.as_ref().and_then(|s| s.mem_write).map(|w| w.0);
        egui::Grid::new("emu_mem").spacing([6.0, 2.0]).show(ui, |ui| {
            let shown = len.min(64);
            for row in 0..shown.div_ceil(4) {
                ui.label(RichText::new(format!("{:>4}", addr + row * 4)).monospace().color(MUTED));
                for c in 0..4 {
                    let a = addr + row * 4 + c;
                    if row * 4 + c >= shown || a as usize >= MEM_WORDS {
                        break;
                    }
                    let mut t = RichText::new(hex32(vm.mem[a as usize])).monospace();
                    if write == Some(a) {
                        t = t.color(Color32::BLACK).background_color(WARN);
                    }
                    ui.label(t);
                }
                ui.end_row();
            }
            if len > 64 {
                ui.label(RichText::new(format!("… {} more words", len - 64)).color(MUTED));
                ui.end_row();
            }
        });
    }

    fn trace_ui(&mut self, ui: &mut Ui) {
        ui.label(RichText::new("Execution trace (most recent last)").strong());
        egui::ScrollArea::vertical()
            .id_salt("emu_trace")
            .max_height(180.0)
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for (line, desc) in &self.trace {
                    let code = self.source.lines().nth(line.saturating_sub(1)).unwrap_or("").trim();
                    let code = code.split([';', '#']).next().unwrap_or("").trim();
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("{line:>3}")).monospace().color(MUTED));
                        ui.label(RichText::new(format!("{code:<24}")).monospace());
                        ui.label(RichText::new(desc).monospace().small().color(ACCENT));
                    });
                }
            });
    }

    fn bench_ui(&mut self, ui: &mut Ui) {
        // Poll the worker thread.
        if let Some(rx) = &self.bench_rx {
            match rx.try_recv() {
                Ok(res) => {
                    if let Ok((_, Some(a))) = &res {
                        self.aes_cache = Some(a.clone());
                    }
                    self.bench = Some(res);
                    self.bench_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => ui.ctx().request_repaint(),
                Err(_) => self.bench_rx = None,
            }
        }
        if !self.bench_started && self.prog.is_some() {
            self.bench_started = true;
            self.start_bench();
        }
        ui.horizontal(|ui| {
            let can = self.prog.is_some() && self.cipher.is_some() && self.bench_rx.is_none();
            if ui
                .add_enabled(can, egui::Button::new(RichText::new("▶ Run test bench").strong()))
                .clicked()
            {
                self.start_bench();
            }
            ui.add(
                egui::Slider::new(&mut self.samples, 8..=512)
                    .logarithmic(true)
                    .text("avalanche samples"),
            );
            if self.bench_rx.is_some() {
                ui.spinner();
                ui.label("running in the background…");
            }
        });
        let Some(res) = &self.bench else {
            widgets::note(
                ui,
                "The test bench encrypts thousands of blocks with your program: round trip, linearity, avalanche (plaintext and key), and NIST SP 800-22 style tests on a CTR-mode keystream.",
            );
            return;
        };
        let (r, aes) = match res {
            Ok((r, a)) => (r, a.clone()),
            Err(e) => return widgets::error(ui, e),
        };
        egui::ScrollArea::vertical().id_salt("emu_bench").auto_shrink([false, false]).show(ui, |ui| {
            ui.label(RichText::new(format!("Results for \"{}\" ({}-bit block, {}-bit key)", r.name, r.bits, r.key_bits)).strong().size(15.0));
            ui.columns(2, |cols| {
                let ui = &mut cols[0];
                for v in &r.verdicts {
                    ui.label(RichText::new(format!("{} {}", if v.good { "✔" } else { "✖" }, v.text)).color(if v.good { OK } else { DANGER }));
                }
                if let Some((p, c, b)) = r.roundtrip_example {
                    ui.label(
                        RichText::new(format!(
                            "example: {} → {} → {}",
                            emu::format_block(p, r.bits),
                            emu::format_block(c, r.bits),
                            emu::format_block(b, r.bits)
                        ))
                        .monospace()
                        .small()
                        .color(MUTED),
                    );
                }
                ui.label(RichText::new(format!("E(0) = {}", emu::format_block(r.zero_ct, r.bits))).monospace().small().color(MUTED));
                ui.add_space(6.0);
                widgets::note(
                    ui,
                    "Passing these tests is necessary but NOT sufficient: real ciphers must also resist differential, \
                     linear, algebraic, related-key and side-channel attacks, and survive years of public cryptanalysis.",
                );

                let ui = &mut cols[1];
                ui.label(RichText::new("Randomness of the CTR keystream (p ≥ 0.01 = pass)").strong());
                egui::Grid::new("emu_tests").striped(true).spacing([14.0, 4.0]).show(ui, |ui| {
                    ui.label(RichText::new("test").strong());
                    ui.label(RichText::new("your cipher").strong());
                    ui.label(RichText::new("AES-256 (vetted)").strong().color(OK));
                    ui.end_row();
                    for (i, t) in r.tests.iter().enumerate() {
                        ui.label(t.name);
                        ui.label(RichText::new(format!("p = {:.3} {}", t.p_value, if t.pass { "PASS" } else { "FAIL" })).color(if t.pass { OK } else { DANGER }));
                        match aes.as_ref().and_then(|a| a.tests.get(i)) {
                            Some(a) => ui.label(RichText::new(format!("p = {:.3} {}", a.p_value, if a.pass { "PASS" } else { "FAIL" })).color(MUTED)),
                            None => ui.label("—"),
                        };
                        ui.end_row();
                    }
                    ui.label("avalanche");
                    ui.label(format!("{:.1}%", r.avalanche_mean * 100.0));
                    ui.label(aes.as_ref().map(|a| format!("{:.1}%", a.avalanche * 100.0)).unwrap_or_else(|| "—".into()));
                    ui.end_row();
                    ui.label("keystream entropy");
                    ui.label(format!("{:.3} bits/byte", r.keystream_entropy));
                    ui.label("≈ 8.000");
                    ui.end_row();
                });
            });
            ui.add_space(8.0);
            ui.columns(2, |cols| {
                let ui = &mut cols[0];
                ui.label(RichText::new("Bits changed when one plaintext bit flips").strong());
                let total: u64 = r.hist.iter().sum::<u64>().max(1);
                let bars: Vec<Bar> = r.hist.iter().enumerate().map(|(w, &c)| Bar::new(w as f64, c as f64 / total as f64).width(0.8)).collect();
                let ideal: Vec<[f64; 2]> = r.ideal_hist.iter().enumerate().map(|(w, &p)| [w as f64, p]).collect();
                Plot::new("emu_hist").height(220.0).legend(Legend::default()).x_axis_label("bits changed").show(ui, |pl| {
                    pl.bar_chart(BarChart::new("your cipher", bars).color(ACCENT));
                    pl.line(Line::new("ideal Binomial(n, ½)", PlotPoints::from(ideal)).color(WARN).width(2.0));
                });

                let ui = &mut cols[1];
                ui.label(RichText::new("Avalanche matrix: P(output bit j flips | input bit i flips)").strong());
                heatmap(ui, &r.matrix);
                ui.label(RichText::new("green ≈ 0.5 (ideal) · red = biased (0 or 1). Rows = input bit, columns = output bit.").small().color(MUTED));
            });
            ui.label(RichText::new("Keystream byte frequencies").strong());
            let ks: Vec<Bar> = r.keystream_hist.iter().enumerate().map(|(b, &c)| Bar::new(b as f64, c as f64).width(1.0)).collect();
            let expected = r.keystream_hist.iter().sum::<u64>() as f64 / 256.0;
            Plot::new("emu_ks").height(150.0).legend(Legend::default()).x_axis_label("byte value").show(ui, |pl| {
                pl.bar_chart(BarChart::new("count", ks).color(ACCENT));
                pl.line(Line::new("uniform", PlotPoints::from(vec![[0.0, expected], [255.0, expected]])).color(WARN));
            });
        });
    }

    // -----------------------------------------------------------------------------------------
    // Attack view ("Break it")
    // -----------------------------------------------------------------------------------------

    /// Start the machine-learning distinguisher on a background thread.
    fn start_ml(&mut self) {
        let Some(c) = self.cipher.clone() else { return };
        let cfg = emu::MlConfig {
            train: self.ml_train,
            test: (self.ml_train / 3).max(1_000),
            delta_bit: self.ml_delta_bit.min(c.bits() as u32 - 1),
            ..emu::MlConfig::default()
        };
        self.ml_fp = Some(self.fingerprint());
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let _ = tx.send(emu::ml_distinguisher(&c, cfg));
        });
        self.ml = None;
        self.ml_rx = Some(rx);
    }

    /// "AI attack" view: can a (tiny) neural network tell this cipher's output differences from random?
    fn ai_ui(&mut self, ui: &mut Ui) {
        if let Some(rx) = &self.ml_rx {
            match rx.try_recv() {
                Ok(r) => {
                    self.ml = Some(r);
                    self.ml_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => ui.ctx().request_repaint(),
                Err(_) => self.ml_rx = None,
            }
        }
        let bits = self.prog.as_ref().map(|p| p.block_bits as u32).unwrap_or(64);
        ui.horizontal_wrapped(|ui| {
            let can = self.cipher.is_some() && self.ml_rx.is_none();
            if ui
                .add_enabled(can, egui::Button::new(RichText::new("▶ Run AI attack").strong()))
                .clicked()
            {
                self.start_ml();
            }
            ui.add(egui::Slider::new(&mut self.ml_delta_bit, 0..=bits - 1).text("input bit to flip (Δ)"));
            ui.add(
                egui::Slider::new(&mut self.ml_train, 2_000..=100_000)
                    .logarithmic(true)
                    .text("training pairs"),
            );
            if self.ml_rx.is_some() {
                ui.spinner();
                ui.label("training…");
            }
        });
        widgets::note(
            ui,
            "AI-assisted cryptanalysis is real: in 2019 Aron Gohr trained neural networks that beat the best classical \
             distinguishers on round-reduced Speck (CRYPTO 2019). Here a one-neuron network (logistic regression) sees \
             the bits of E(x) ⊕ E(x ⊕ Δ) and learns to answer \"was this pair made with difference Δ, or is it random?\". \
             Your goal as a designer: keep it at a coin flip. The key stays hidden — the model only uses the encryption oracle.",
        );
        let Some(res) = &self.ml else {
            if self.ml_rx.is_none() {
                widgets::note(
                    ui,
                    "Press \"Run AI attack\". Tip: try Toy Feistel with ROUNDS = 1, 2, 3, 8.",
                );
            }
            return;
        };
        let r = match res {
            Ok(r) => r.clone(),
            Err(e) => return widgets::error(ui, e),
        };
        ui.add_space(4.0);
        ui.label(
            RichText::new(r.verdict())
                .size(16.0)
                .strong()
                .color(if r.distinguishes { DANGER } else { OK }),
        );
        ui.columns(2, |cols| {
            let ui = &mut cols[0];
            egui::Grid::new("ml_grid")
                .striped(true)
                .spacing([18.0, 4.0])
                .show(ui, |ui| {
                    let row = |ui: &mut Ui, k: &str, v: String| {
                        ui.label(RichText::new(k).color(MUTED));
                        ui.label(RichText::new(v).monospace());
                        ui.end_row();
                    };
                    row(
                        ui,
                        "input difference Δ",
                        format!("bit {} ({:#x})", r.delta.trailing_zeros(), r.delta),
                    );
                    row(
                        ui,
                        "test accuracy (unseen pairs)",
                        format!("{:.2}%", r.test_accuracy * 100.0),
                    );
                    row(ui, "training accuracy", format!("{:.2}%", r.train_accuracy * 100.0));
                    row(ui, "chance level", "50.00%".into());
                    row(ui, "z-score (> 5 = real weakness)", format!("{:.1}", r.z_score));
                    row(ui, "encryptions used", r.queries.to_string());
                });
            let top = r
                .top_bits
                .iter()
                .take(5)
                .map(|(b, w)| format!("bit {b} ({w:+.2})"))
                .collect::<Vec<_>>()
                .join(", ");
            ui.add(
                egui::Label::new(
                    RichText::new(format!("most telling output bits: {top}"))
                        .small()
                        .color(MUTED),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            ui.label(RichText::new("Accuracy on unseen pairs after each training pass").strong());
            let pts: Vec<[f64; 2]> = r.learning_curve.iter().map(|(e, a)| [*e as f64, a * 100.0]).collect();
            let last = r.learning_curve.len().max(1) as f64;
            Plot::new("ml_curve")
                .height(170.0)
                .width(ui.available_width())
                .legend(Legend::default())
                .include_y(45.0)
                .include_y(100.0)
                .x_axis_label("epoch")
                .y_axis_label("% correct")
                .allow_scroll(false)
                .show(ui, |pl| {
                    pl.line(Line::new("AI model", PlotPoints::from(pts)).color(ACCENT).width(2.0));
                    pl.line(
                        Line::new("coin flip (50%)", PlotPoints::from(vec![[1.0, 50.0], [last, 50.0]])).color(WARN),
                    );
                });

            let ui = &mut cols[1];
            ui.label(RichText::new("What the model learned: weight per output-difference bit").strong());
            let bars: Vec<Bar> = r
                .weights
                .iter()
                .enumerate()
                .map(|(j, w)| {
                    Bar::new(j as f64, *w)
                        .width(0.8)
                        .fill(if *w >= 0.0 { ACCENT } else { WARN })
                })
                .collect();
            Plot::new("ml_weights")
                .height(250.0)
                .width(ui.available_width())
                .x_axis_label("output bit (0 = least significant)")
                .y_axis_label("weight")
                .allow_scroll(false)
                .show(ui, |pl| pl.bar_chart(BarChart::new("weights", bars)));
            ui.label(
                RichText::new(
                    "Tall bars = output-difference bits that are predictable from Δ. A strong cipher gives only small \
                     random bars. Real attackers use deeper networks and more data, so passing this simple test is \
                     necessary — never sufficient.",
                )
                .small()
                .color(MUTED),
            );
        });
        ui.add_space(6.0);
        widgets::vetted_badge(
            ui,
            "Standardised ciphers (AES, ChaCha20) keep a large security margin precisely so that new attacks — \
             AI-assisted ones included — still fall far short of the full-round cipher.",
        );
    }

    fn attack_ui(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            let can = self.cipher.is_some();
            if ui
                .add_enabled(can, egui::Button::new(RichText::new("▶ Run attack").strong()))
                .clicked()
            {
                self.run_attack();
            }
            ui.label(
                RichText::new(
                    "Chosen-plaintext attack on ciphers that are affine over GF(2): E(x) = A·x ⊕ c. \
                     The attacker only calls the encryption oracle — the key above stays hidden.",
                )
                .color(MUTED),
            );
        });
        let Some(res) = &self.attack else {
            widgets::note(
                ui,
                "Press \"Run attack\". Step 1 asks the oracle for E(0) = c. Step 2 asks for E(e_i) for every \
                 input bit i: E(e_i) ⊕ c is column i of A. Step 3 inverts A by Gaussian elimination over GF(2). \
                 Step 4 checks the model on 100 random blocks. Try it on 'Linear-only SPN', then on 'Toy Feistel'.",
            );
            return;
        };
        let a = match res {
            Ok(a) => a.clone(),
            Err(e) => return widgets::error(ui, &format!("the oracle faulted: {e}")),
        };
        egui::ScrollArea::vertical()
            .id_salt("emu_attack")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.columns(2, |cols| {
                    self.attack_log_ui(&mut cols[0], &a);
                    let ui = &mut cols[1];
                    let show_inv = self.show_inverse && a.inverse.is_some();
                    ui.horizontal(|ui| {
                        let what = if show_inv { "A⁻¹" } else { "A" };
                        ui.label(
                            RichText::new(format!("Recovered matrix {what} ({0}×{0}, black = 1)", a.bits)).strong(),
                        );
                        ui.add_enabled(
                            a.inverse.is_some(),
                            egui::Checkbox::new(&mut self.show_inverse, "show A⁻¹"),
                        );
                    });
                    let m = match (&a.inverse, show_inv) {
                        (Some(inv), true) => inv.as_slice(),
                        _ => a.matrix.as_slice(),
                    };
                    bit_matrix(ui, m, a.bits);
                    ui.label(
                        RichText::new(
                            "Row i = output bit i, column j = input bit j. A real cipher has no such matrix: \
                             its output bits are non-linear functions of the input.",
                        )
                        .small()
                        .color(MUTED),
                    );
                });
            });
    }

    /// Left column of the attack view: step log, summary and the key-free decryption box.
    fn attack_log_ui(&mut self, ui: &mut Ui, a: &AttackReport) {
        let n = a.bits;
        let (headline, col) = if a.broken() {
            (
                "✖ BROKEN — this cipher is affine; decryption no longer needs the key",
                DANGER,
            )
        } else if a.affine {
            (
                "⚠ affine but A is singular — the model predicts E, yet can't invert it",
                WARN,
            )
        } else {
            ("✔ attack failed — the cipher is not affine over GF(2)", OK)
        };
        ui.label(RichText::new(headline).strong().size(15.0).color(col));
        ui.add_space(4.0);
        ui.label(RichText::new("Attack steps").strong());
        for st in &a.steps {
            let (mark, c) = match st.ok {
                Some(true) => ("✔", OK),
                Some(false) => ("✖", DANGER),
                None => ("•", ACCENT),
            };
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(format!("{mark} {}", st.title)).strong().color(c));
                ui.label(RichText::new(&st.detail).monospace().size(11.5));
            });
        }
        ui.add_space(6.0);
        egui::Grid::new("emu_attack_sum")
            .striped(true)
            .spacing([14.0, 4.0])
            .show(ui, |ui| {
                ui.label("oracle queries");
                ui.label(format!(
                    "{} to recover A and c (n + 1) + {} to verify",
                    a.recovery_queries, a.verify_queries
                ));
                ui.end_row();
                ui.label("rank(A)");
                ui.label(format!("{} / {n}", a.rank));
                ui.end_row();
                ui.label("A invertible");
                ui.label(if a.inverse.is_some() { "yes" } else { "no" });
                ui.end_row();
                ui.label("model matches E");
                ui.label(
                    RichText::new(format!("{}/{} random blocks", a.verified, a.verify_queries)).color(if a.affine {
                        DANGER
                    } else {
                        OK
                    }),
                );
                ui.end_row();
                ui.label("c = E(0)");
                ui.label(RichText::new(emu::format_block(a.c, n)).monospace());
                ui.end_row();
                if let Some(k) = a.recovered_key {
                    ui.label("recovered key");
                    ui.label(
                        RichText::new(emu::format_block(k, n))
                            .monospace()
                            .strong()
                            .color(DANGER),
                    );
                    ui.end_row();
                }
            });
        if a.recovered_key.is_some() {
            widgets::note(
                ui,
                "A is the identity, so E(x) = x ⊕ c: c is literally the key material (XOR-only).",
            );
        }
        if !a.affine {
            widgets::note(
                ui,
                "Not breaking it here does NOT make the cipher secure: this attack only catches affine ciphers. \
                 Real cryptanalysis (differential, linear, algebraic, related-key attacks) is far harder — \
                 that is why only vetted, publicly analysed designs like AES are trusted.",
            );
            return;
        }

        ui.add_space(8.0);
        ui.label(RichText::new("Decrypt any ciphertext without the key").strong());
        ui.horizontal(|ui| {
            ui.label("ciphertext (hex)");
            ui.add(
                egui::TextEdit::singleline(&mut self.attack_ct_hex)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(260.0),
            );
        });
        match emu::parse_block_hex(&self.attack_ct_hex, n) {
            Err(e) => widgets::error(ui, &e),
            Ok(y) => match a.decrypt(y) {
                None => widgets::error(ui, "A is singular: some ciphertexts have no or several preimages"),
                Some(x) => {
                    ui.label(
                        RichText::new(format!("x = A⁻¹·(y ⊕ c) = {}", emu::format_block(x, n)))
                            .monospace()
                            .strong()
                            .color(DANGER),
                    );
                    // Cross-check with the real cipher (which DOES use the key).
                    if let Some(c) = &self.cipher {
                        match c.encrypt(x) {
                            Ok(back) if back == y => {
                                ui.label(RichText::new("✔ check: E(x) = y with the real key").color(OK));
                            }
                            Ok(back) => {
                                ui.label(
                                    RichText::new(format!("✖ E(x) = {} ≠ y", emu::format_block(back, n))).color(DANGER),
                                );
                            }
                            Err(e) => widgets::error(ui, &e),
                        }
                    }
                }
            },
        }
    }

    // -----------------------------------------------------------------------------------------
    // Instruction set + challenges
    // -----------------------------------------------------------------------------------------

    fn reference_ui(&mut self, ui: &mut Ui) {
        // Poll a running challenge check.
        if let Some((idx, rx)) = &self.challenge_rx {
            match rx.try_recv() {
                Ok(r) => {
                    self.challenge_results[*idx] = Some(r);
                    self.challenge_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => ui.ctx().request_repaint(),
                Err(_) => self.challenge_rx = None,
            }
        }
        egui::Panel::right("emu_challenges")
            .resizable(true)
            .default_size(430.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("emu_ch_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| self.challenges_ui(ui));
            });
        egui::CentralPanel::default().show(ui, isa_ui);
    }

    fn challenges_ui(&mut self, ui: &mut Ui) {
        widgets::section(ui, "Challenges");
        ui.label(
            RichText::new("Each check runs on the program and key currently in the editor.")
                .small()
                .color(MUTED),
        );
        let running = self.challenge_rx.as_ref().map(|r| r.0);
        let template_for = ["Toy Feistel", "Toy SPN", "Linear-only", "Blank", "Toy Feistel"];
        for (idx, ch) in CHALLENGES.iter().enumerate() {
            ui.add_space(6.0);
            let frame = egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new(format!("{}. {}", ch.id, ch.title)).strong());
                ui.label(RichText::new(ch.goal).size(12.0));
                ui.horizontal(|ui| {
                    let can = self.prog.is_some() && running.is_none();
                    if ui.add_enabled(can, egui::Button::new("Check")).clicked() {
                        self.start_check(idx);
                    }
                    if let Some(t) = template_for.get(idx)
                        && ui.small_button("load template").clicked()
                    {
                        self.load_template(template_index(t));
                        self.challenge_results[idx] = None;
                    }
                    if running == Some(idx) {
                        ui.spinner();
                    }
                });
                match &self.challenge_results[idx] {
                    Some(Ok((true, msg))) => {
                        ui.label(RichText::new(format!("✔ {msg}")).color(OK));
                    }
                    Some(Ok((false, msg))) => {
                        ui.label(RichText::new(format!("✖ {msg}")).color(DANGER));
                    }
                    Some(Err(e)) => widgets::error(ui, e),
                    None => {}
                }
            });
            if self.scroll_to_challenge == Some(idx) && self.challenge_results[idx].is_some() {
                ui.scroll_to_rect(frame.response.rect, Some(egui::Align::BOTTOM));
                self.scroll_to_challenge = None;
            }
        }
        if self.prog.is_none() {
            widgets::note(ui, "Fix the assembly errors to enable the checks.");
        }
    }
}

/// Paint an n×n GF(2) bit matrix (bit-packed rows): black = 1, white = 0, in both themes.
fn bit_matrix(ui: &mut Ui, rows: &[u128], n: usize) {
    let n = n.clamp(1, 128);
    let size = ui.available_width().clamp(120.0, 420.0);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(size, size), Sense::hover());
    let cell = size / n as f32;
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 0.0, Color32::WHITE);
    for (i, row) in rows.iter().take(n).enumerate() {
        for j in 0..n {
            if (row >> j) & 1 == 1 {
                let r = egui::Rect::from_min_size(
                    egui::pos2(rect.left() + j as f32 * cell, rect.top() + i as f32 * cell),
                    egui::vec2(cell.max(1.0), cell.max(1.0)),
                );
                painter.rect_filled(r, 0.0, Color32::BLACK);
            }
        }
    }
    painter.rect_stroke(
        rect,
        0.0,
        ui.visuals().widgets.noninteractive.bg_stroke,
        egui::StrokeKind::Outside,
    );
    if let Some(pos) = resp.hover_pos() {
        let j = ((pos.x - rect.left()) / cell) as usize;
        let i = ((pos.y - rect.top()) / cell) as usize;
        if let Some(row) = rows.get(i)
            && j < n
        {
            resp.on_hover_text(format!(
                "A[{i}][{j}] = {} (output bit {i} ← input bit {j})",
                (row >> j) & 1
            ));
        }
    }
}

/// Paint an n×n heat-map of avalanche probabilities.
fn heatmap(ui: &mut Ui, m: &[Vec<f64>]) {
    let n = m.len().max(1);
    let size = ui.available_width().min(240.0);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(size, size), Sense::hover());
    let cell = size / n as f32;
    let painter = ui.painter_at(rect);
    for (i, row) in m.iter().enumerate() {
        for (j, &v) in row.iter().enumerate() {
            let dev = ((v - 0.5).abs() * 2.0).clamp(0.0, 1.0) as f32;
            let c = Color32::from_rgb((40.0 + 200.0 * dev) as u8, (180.0 * (1.0 - dev) + 30.0) as u8, 60);
            let r = egui::Rect::from_min_size(
                egui::pos2(rect.left() + j as f32 * cell, rect.top() + i as f32 * cell),
                egui::vec2(cell.max(1.0), cell.max(1.0)),
            );
            painter.rect_filled(r, 0.0, c);
        }
    }
    if let Some(pos) = resp.hover_pos() {
        let j = ((pos.x - rect.left()) / cell) as usize;
        let i = ((pos.y - rect.top()) / cell) as usize;
        if let Some(v) = m.get(i).and_then(|r| r.get(j)) {
            resp.on_hover_text(format!("input bit {i} → output bit {j}: {v:.2}"));
        }
    }
}

/// The instruction-set reference (machine model, instructions, directives, ideas).
fn isa_ui(ui: &mut Ui) {
    let pal = *palette(ui);
    egui::ScrollArea::vertical().id_salt("emu_ref").auto_shrink([false, false]).show(ui, |ui| {
        widgets::section(ui, "The machine");
        widgets::mono(
            ui,
            "• 16 registers r0–r15, 32-bit, all arithmetic wraps mod 2^32\n\
             • 1024 words of memory; the key is at K (addresses 0–7, big-endian words)\n\
             • the plaintext block arrives in r0 (and r1–r3 for 64/128-bit blocks), r0 = most significant word\n\
             • leave the ciphertext in the same registers and 'halt'\n\
             • entry labels: encrypt: (required), decrypt: (optional), setup: (optional, runs once per key)\n\
             • sandbox: bounds-checked memory, 64-deep call stack, 200,000-step budget per block — bugs fault, never crash",
        );
        widgets::section(ui, "Instructions");
        egui::Grid::new("isa").striped(true).spacing([24.0, 4.0]).show(ui, |ui| {
            for (syn, what) in [
                ("mov rd, src", "rd = src   (src = register, number, .const or symbol address)"),
                ("add / sub / mul rd, src", "wrapping arithmetic"),
                ("xor / and / or rd, src", "bitwise"),
                ("not rd", "bitwise complement"),
                ("shl / shr rd, src", "logical shift (≥ 32 gives 0)"),
                ("rol / ror rd, src", "rotate (amount mod 32) — the 'R' in ARX"),
                ("swap ra, rb", "exchange two registers (handy for Feistel)"),
                ("ld rd, [addr]", "load word; addr = sum of terms, e.g. [K + r2], [RK + r3 + 1]"),
                ("st [addr], src", "store word"),
                ("sbox8 rd, TABLE", "replace each byte of rd with TABLE[byte] (table ≥ 256 entries)"),
                ("sbox4 rd, TABLE", "replace each nibble of rd with TABLE[nibble] (table ≥ 16 entries)"),
                ("jmp L", "jump"),
                ("jz / jnz rs, L", "jump if rs is zero / non-zero"),
                ("jeq / jlt ra, src, L", "jump if equal / unsigned less-than"),
                ("loop rc, L", "rc -= 1; jump to L if rc ≠ 0"),
                ("call L / ret", "subroutines"),
                ("halt / nop", "stop / do nothing"),
            ] {
                ui.label(RichText::new(syn).monospace().color(pal.op));
                ui.label(what);
                ui.end_row();
            }
        });
        widgets::section(ui, "Directives");
        egui::Grid::new("dirs").striped(true).spacing([24.0, 4.0]).show(ui, |ui| {
            for (syn, what) in [
                (".name \"My cipher\"", "display name"),
                (".block 32|64|128", "block size (default 64)"),
                (".key 32…256", "key size, multiple of 32 (default 128)"),
                (".const NAME value", "named constant, e.g. .const ROUNDS 16"),
                (".table NAME v v v …", "S-box / lookup table in memory"),
                (".data NAME w w w …", "initialised words in memory"),
                (".space NAME count", "zeroed words (e.g. round keys written by setup)"),
                ("; or #", "comment"),
            ] {
                ui.label(RichText::new(syn).monospace().color(pal.directive));
                ui.label(what);
                ui.end_row();
            }
        });
        widgets::section(ui, "More things to try");
        widgets::mono(
            ui,
            "• Load 'XOR-only' and run the test bench — why is it AFFINE? Recover the key from one plaintext/ciphertext pair.\n\
             • Replace 'mul' in the Feistel F with 'xor' — does it become affine? Try the Attack view on it.\n\
             • Load Speck64/128 and check the published test vector: 3b7265747475432d → 8c6fa548454e028b.\n\
             • Make a 128-bit-block cipher (.block 128) and compare its avalanche matrix with AES.",
        );
        ui.add_space(6.0);
        widgets::vetted_badge(ui, "For real data: AES-256-GCM (or ChaCha20-Poly1305), ML-KEM, ML-DSA — never a home-made design.");
    });
}
