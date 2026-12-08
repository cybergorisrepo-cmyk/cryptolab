//! Algorithm Emulator tab: write a block cipher in CryptoLab assembly, single-step it in a
//! sandboxed virtual CPU, then run the full test bench (round trip, linearity, avalanche,
//! NIST-style randomness) and compare against AES.
//!
//! ⚠ EXPERIMENTAL — educational only, not for production.

use crate::widgets::{self, ACCENT, DANGER, MUTED, OK, WARN};
use cryptolab_core::cipher::{TestResult, aes_block_avalanche, aes_gcm_keystream, randomness_suite};
use cryptolab_core::emu::{
    self, AsmError, EmuCipher, EmuReport, Entry, MEM_WORDS, Program, StepInfo, TEMPLATES, TestConfig, Vm, VmState,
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
    Reference,
}

/// AES reference numbers, computed once.
#[derive(Clone)]
struct AesRef {
    avalanche: f64,
    tests: Vec<TestResult>,
}

type BenchResult = Result<(EmuReport, Option<AesRef>), String>;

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
}

impl Default for EmulatorTab {
    fn default() -> Self {
        let (_, key, pt, src) = TEMPLATES[0];
        let mode = match std::env::var("CRYPTOLAB_EMU_MODE").unwrap_or_default().as_str() {
            "bench" => Mode::Bench,
            "reference" => Mode::Reference,
            _ => Mode::Debugger,
        };
        let mut t = Self {
            mode,
            template: 0,
            source: src.to_string(),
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
        };
        t.rebuild();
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

const C_COMMENT: Color32 = Color32::from_rgb(0x6a, 0x99, 0x55);
const C_DIRECTIVE: Color32 = Color32::from_rgb(0xc5, 0x86, 0xc0);
const C_LABEL: Color32 = Color32::from_rgb(0xdc, 0xdc, 0xaa);
const C_OP: Color32 = Color32::from_rgb(0x56, 0x9c, 0xd6);
const C_REG: Color32 = Color32::from_rgb(0xff, 0xb7, 0x4d);
const C_NUM: Color32 = Color32::from_rgb(0xb5, 0xce, 0xa8);
const C_TEXT: Color32 = Color32::from_rgb(0xd4, 0xd4, 0xd4);
const BG_PC: Color32 = Color32::from_rgb(0x1f, 0x3d, 0x5c);
const BG_ERR: Color32 = Color32::from_rgb(0x5a, 0x1d, 0x1d);

fn highlight(src: &str, font: &FontId, pc_line: Option<usize>, err_lines: &BTreeSet<usize>) -> LayoutJob {
    let mut job = LayoutJob::default();
    for (i, line) in src.split_inclusive('\n').enumerate() {
        let ln = i + 1;
        let bg = if Some(ln) == pc_line {
            BG_PC
        } else if err_lines.contains(&ln) {
            BG_ERR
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
                C_DIRECTIVE
            } else if t.ends_with(':') {
                C_LABEL
            } else if *first {
                C_OP
            } else if t.len() >= 2 && t.starts_with(['r', 'R']) && t[1..].parse::<u8>().map(|n| n < 16).unwrap_or(false)
            {
                C_REG
            } else if t.starts_with(|c: char| c.is_ascii_digit() || c == '-') {
                C_NUM
            } else {
                C_TEXT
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
                job.append(ch.encode_utf8(&mut b), 0.0, fmt(C_TEXT));
            }
        }
        flush(&mut tok, &mut job, &mut first_word);
        if !comment.is_empty() {
            job.append(comment, 0.0, fmt(C_COMMENT));
        }
    }
    job
}

fn hex32(v: u32) -> String {
    format!("{v:08x}")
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
            "Design your own block cipher in a sandboxed virtual CPU, step through it, then put it on the test bench.",
        );
        widgets::experimental_banner(ui);
        ui.add_space(4.0);

        // ---- toolbar ------------------------------------------------------------------------
        ui.horizontal_wrapped(|ui| {
            ui.label("Template:");
            let prev = self.template;
            egui::ComboBox::from_id_salt("emu_tpl")
                .selected_text(TEMPLATES[self.template].0)
                .width(230.0)
                .show_ui(ui, |ui| {
                    for (i, (name, ..)) in TEMPLATES.iter().enumerate() {
                        ui.selectable_value(&mut self.template, i, *name);
                    }
                });
            if self.template != prev {
                let (_, k, pt, src) = TEMPLATES[self.template];
                self.source = src.to_string();
                self.key_hex = k.to_string();
                self.pt_hex = pt.to_string();
                self.breakpoints.clear();
                self.bench = None;
            }
            ui.separator();
            ui.label("key (hex)");
            ui.add(
                egui::TextEdit::singleline(&mut self.key_hex)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(270.0),
            );
            ui.label("plaintext (hex)");
            if ui
                .add(
                    egui::TextEdit::singleline(&mut self.pt_hex)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(140.0),
                )
                .changed()
            {
                self.refresh_quick();
                self.reset_vm();
            }
            ui.separator();
            ui.selectable_value(&mut self.mode, Mode::Debugger, "Editor & debugger");
            ui.selectable_value(&mut self.mode, Mode::Bench, "Test bench");
            ui.selectable_value(&mut self.mode, Mode::Reference, "Instruction set");
        });
        self.rebuild();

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
            Mode::Reference => reference_ui(ui),
        }
    }

    fn editor_ui(&mut self, ui: &mut Ui) {
        let font = FontId::monospace(13.0);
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
                        let mut job = highlight(buf.as_str(), &font, pc_line, &err_lines);
                        job.wrap.max_width = f32::INFINITY;
                        ui.fonts_mut(|f| f.layout_job(job))
                    };
                    let out = egui::TextEdit::multiline(&mut self.source)
                        .code_editor()
                        .lock_focus(true)
                        .margin(egui::Margin::symmetric(6, margin_y as i8))
                        .desired_width(f32::INFINITY)
                        .desired_rows(n_lines)
                        .layouter(&mut layouter)
                        .show(ui);
                    // Gutter: line numbers + breakpoints (click to toggle).
                    let painter = ui.painter();
                    let top = out.galley_pos.y;
                    painter.rect_filled(gutter, 0.0, Color32::from_gray(24));
                    for i in 0..n_lines - 1 {
                        let ln = i + 1;
                        let y = top + i as f32 * row_h + row_h / 2.0;
                        let color = if Some(ln) == pc_line {
                            ACCENT
                        } else if err_lines.contains(&ln) {
                            DANGER
                        } else {
                            Color32::from_gray(110)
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
                    .fill(Color32::from_rgb(0x3a, 0x14, 0x14))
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

fn reference_ui(ui: &mut Ui) {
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
                ui.label(RichText::new(syn).monospace().color(C_OP));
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
                ui.label(RichText::new(syn).monospace().color(C_DIRECTIVE));
                ui.label(what);
                ui.end_row();
            }
        });
        widgets::section(ui, "Design challenges");
        widgets::mono(
            ui,
            "1. Load 'XOR-only' and run the test bench — why is it AFFINE? Recover the key from one plaintext/ciphertext pair.\n\
             2. In 'Toy Feistel', set ROUNDS to 1, 2, 3 … — how many rounds until avalanche reaches ~50%?\n\
             3. Replace 'mul' in the Feistel F with 'xor' — does it become affine? Why does that matter?\n\
             4. Write the decrypt routine for 'Toy SPN' (invert the linear layer, then use SINV).\n\
             5. Load Speck64/128 and check the published test vector: 3b7265747475432d → 8c6fa548454e028b.\n\
             6. Make a 128-bit-block cipher (.block 128) and compare its avalanche matrix with AES.",
        );
        ui.add_space(6.0);
        widgets::vetted_badge(ui, "For real data: AES-256-GCM (or ChaCha20-Poly1305), ML-KEM, ML-DSA — never a home-made design.");
    });
}
