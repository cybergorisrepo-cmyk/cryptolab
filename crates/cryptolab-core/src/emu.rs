//! Algorithm Emulator: a sandboxed virtual CPU for designing and testing your own block ciphers.
//!
//! ⚠ EXPERIMENTAL — educational only, not for production. A cipher you design here is a learning
//! exercise: passing every test in this module does NOT make it secure. Real protection uses
//! vetted standards (AES-256-GCM, ML-KEM, ML-DSA, …).
//!
//! # The machine
//! * 16 registers `r0`–`r15`, 32 bits each; all arithmetic wraps (like real CPUs).
//! * 1024 words of memory. The key is loaded at symbol `K` (addresses 0–7, big-endian words);
//!   `.data`, `.table` and `.space` directives allocate memory from address 16 upward.
//! * The plaintext block arrives in `r0..` (1, 2 or 4 words for 32/64/128-bit blocks, `r0` is the
//!   most significant word) and the result is read back from the same registers at `halt`.
//! * Entry points: `encrypt:` (required), `decrypt:` (optional, enables round-trip tests) and
//!   `setup:` (optional, runs once per key — use it for a key schedule that writes round keys
//!   to memory; encrypt/decrypt then start from that memory snapshot).
//!
//! # Sandbox
//! Programs cannot do I/O, touch the host, or allocate: every memory access is bounds-checked,
//! the call stack is limited, and every run has a step budget. A bug becomes a "fault" with a
//! line number, never a crash.
//!
//! # Instructions (`dst, src` order; `src` = register or immediate)
//! ```text
//! mov rd, src        add/sub/mul rd, src     xor/and/or rd, src     not rd
//! shl/shr rd, src    rol/ror rd, src         swap ra, rb
//! ld rd, [addr]      st [addr], src          addr = sum of terms: [K + r2], [RK + r3 + 1]
//! sbox8 rd, TABLE    (each byte  of rd → TABLE[byte],   table ≥ 256 entries)
//! sbox4 rd, TABLE    (each nibble of rd → TABLE[nibble], table ≥ 16 entries)
//! jmp L   jz rs, L   jnz rs, L   jeq ra, src, L   jlt ra, src, L (unsigned)   loop rc, L
//! call L   ret   halt   nop
//! .name "My cipher"   .block 32|64|128   .key 32..256   .const NAME value
//! .data NAME w w ...  .table NAME b b ...  .space NAME count
//! ```

use crate::cipher::{TestResult, binomial_half, byte_histogram, randomness_suite, shannon_entropy, splitmix64};
use std::collections::BTreeMap;

/// Size of VM memory in 32-bit words.
pub const MEM_WORDS: usize = 1024;
/// Address of the key (symbol `K`): 8 words, enough for a 256-bit key.
pub const KEY_BASE: u32 = 0;
/// First address handed out to `.data`, `.table` and `.space` symbols.
pub const DATA_BASE: u32 = 16;
/// Deepest allowed `call` nesting before the VM faults.
pub const MAX_CALL_DEPTH: usize = 64;
/// Default step budget for one block (setup gets 10×).
pub const DEFAULT_MAX_STEPS: u64 = 200_000;

// ---------------------------------------------------------------------------------------------
// Program representation
// ---------------------------------------------------------------------------------------------

/// A source operand: a register or an immediate (constant) value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Src {
    /// Register number `0..16`.
    Reg(u8),
    /// Constant value (numbers, `.const` names and symbol addresses all resolve to this).
    Imm(u32),
}

/// A memory address: constant part + sum of up to two registers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Addr {
    /// Constant offset (sum of all numeric, constant and symbol terms; wraps).
    pub imm: u32,
    /// Registers whose values are added to `imm` at run time (at most two).
    pub regs: Vec<u8>,
}

/// A two-operand ALU operation `rd = rd <op> src`. All arithmetic wraps modulo 2³².
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alu {
    /// Wrapping addition.
    Add,
    /// Wrapping subtraction.
    Sub,
    /// Wrapping multiplication (low 32 bits of the product).
    Mul,
    /// Bitwise exclusive or.
    Xor,
    /// Bitwise and.
    And,
    /// Bitwise or.
    Or,
    /// Logical shift left; a shift of 32 or more gives 0.
    Shl,
    /// Logical shift right; a shift of 32 or more gives 0.
    Shr,
    /// Rotate left by `src mod 32`.
    Rol,
    /// Rotate right by `src mod 32`.
    Ror,
}

/// One decoded instruction. Register operands are `u8` register numbers; jump targets are
/// instruction indices (`pc` values), already resolved from labels by the assembler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// `mov rd, src`: `rd = src`.
    Mov(u8, Src),
    /// `add`/`sub`/…/`ror rd, src`: `rd = rd <op> src`.
    Alu(Alu, u8, Src),
    /// `not rd`: bitwise complement.
    Not(u8),
    /// `swap ra, rb`: exchange two registers.
    Swap(u8, u8),
    /// `ld rd, [addr]`: load a memory word.
    Ld(u8, Addr),
    /// `st [addr], src`: store a word to memory.
    St(Addr, Src),
    /// `sbox8 rd, TABLE`: replace each byte of `rd` with `TABLE[byte]` (table base address).
    Sbox8(u8, u32),
    /// `sbox4 rd, TABLE`: replace each nibble of `rd` with `TABLE[nibble]` (table base address).
    Sbox4(u8, u32),
    /// `jmp L`: unconditional jump.
    Jmp(usize),
    /// `jz rs, L`: jump if `rs == 0`.
    Jz(u8, usize),
    /// `jnz rs, L`: jump if `rs != 0`.
    Jnz(u8, usize),
    /// `jeq ra, src, L`: jump if `ra == src`.
    Jeq(u8, Src, usize),
    /// `jlt ra, src, L`: jump if `ra < src` (unsigned).
    Jlt(u8, Src, usize),
    /// `loop rc, L`: decrement `rc` and jump while it is non-zero.
    Loop(u8, usize),
    /// `call L`: push the return address and jump.
    Call(usize),
    /// `ret`: pop the return address and jump back.
    Ret,
    /// `halt`: stop; the result is read from the block registers.
    Halt,
    /// `nop`: do nothing.
    Nop,
}

/// An instruction together with the source line it came from (for faults and the debugger).
#[derive(Clone, Debug)]
pub struct Instr {
    /// The decoded operation.
    pub op: Op,
    /// 1-based source line.
    pub line: usize,
}

/// A named region of memory created by `.data`, `.table` or `.space`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    /// Symbol name as written in the source.
    pub name: String,
    /// First memory address of the region.
    pub addr: u32,
    /// Length of the region in words.
    pub len: u32,
}

/// One of the program's entry points (labels the test bench and debugger start from).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// `setup:` — optional key schedule, run once per key.
    Setup,
    /// `encrypt:` — required.
    Encrypt,
    /// `decrypt:` — optional; enables round-trip tests.
    Decrypt,
}

impl Entry {
    /// The label name in the source, e.g. `"encrypt"`.
    pub fn label(self) -> &'static str {
        match self {
            Entry::Setup => "setup",
            Entry::Encrypt => "encrypt",
            Entry::Decrypt => "decrypt",
        }
    }
}

/// An assembly error with its source line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsmError {
    /// 1-based source line.
    pub line: usize,
    /// What is wrong, in plain English.
    pub msg: String,
}

impl AsmError {
    fn new(line: usize, msg: impl Into<String>) -> Self {
        Self { line, msg: msg.into() }
    }
}

impl std::fmt::Display for AsmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.msg)
    }
}

/// An assembled program, ready to run.
#[derive(Clone, Debug)]
pub struct Program {
    /// Display name from `.name` (default `"Untitled cipher"`).
    pub name: String,
    /// Block size from `.block`: 32, 64 or 128.
    pub block_bits: usize,
    /// Key size from `.key`: a multiple of 32 in `32..=256`.
    pub key_bits: usize,
    /// The instructions, indexed by `pc`.
    pub instrs: Vec<Instr>,
    /// Label name → instruction index.
    pub labels: BTreeMap<String, usize>,
    /// Memory regions from `.data`, `.table` and `.space`, in definition order.
    pub symbols: Vec<Symbol>,
    /// Named constants from `.const`.
    pub consts: BTreeMap<String, u32>,
    /// Initial memory image ([`MEM_WORDS`] words; the key area is filled in later).
    pub mem_init: Vec<u32>,
    /// Instruction index of `setup:`, if present.
    pub setup: Option<usize>,
    /// Instruction index of `encrypt:`.
    pub encrypt: usize,
    /// Instruction index of `decrypt:`, if present.
    pub decrypt: Option<usize>,
}

impl Program {
    /// Number of 32-bit words in one block (1, 2 or 4).
    pub fn block_words(&self) -> usize {
        self.block_bits / 32
    }

    /// Number of 32-bit words in the key.
    pub fn key_words(&self) -> usize {
        self.key_bits / 32
    }

    /// Instruction index of entry point `e`, or `None` if the program does not define it.
    pub fn entry(&self, e: Entry) -> Option<usize> {
        match e {
            Entry::Setup => self.setup,
            Entry::Encrypt => Some(self.encrypt),
            Entry::Decrypt => self.decrypt,
        }
    }

    /// Source line of instruction `pc` (if any).
    pub fn line_of(&self, pc: usize) -> Option<usize> {
        self.instrs.get(pc).map(|i| i.line)
    }

    /// Mask with the low `block_bits` bits set.
    pub fn block_mask(&self) -> u128 {
        if self.block_bits >= 128 {
            u128::MAX
        } else {
            (1u128 << self.block_bits) - 1
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Assembler
// ---------------------------------------------------------------------------------------------

fn strip_comment(line: &str) -> &str {
    // Comments start with ';' or '#', but not inside a "quoted" name.
    let mut in_q = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => in_q = !in_q,
            ';' | '#' if !in_q => return &line[..i],
            _ => {}
        }
    }
    line
}

fn parse_number(tok: &str) -> Option<u32> {
    let t = tok.replace('_', "");
    let (neg, t) = match t.strip_prefix('-') {
        Some(r) => (true, r.to_string()),
        None => (false, t),
    };
    let v: u64 = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()?
    } else if let Some(b) = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B")) {
        u64::from_str_radix(b, 2).ok()?
    } else {
        t.parse::<u64>().ok()?
    };
    if v > u32::MAX as u64 {
        return None;
    }
    let v = v as u32;
    Some(if neg { v.wrapping_neg() } else { v })
}

fn parse_reg(tok: &str) -> Option<u8> {
    let t = tok.trim().to_ascii_lowercase();
    let n: u8 = t.strip_prefix('r')?.parse().ok()?;
    (n < 16).then_some(n)
}

struct Ctx<'a> {
    consts: &'a BTreeMap<String, u32>,
    symbols: &'a [Symbol],
    labels: &'a BTreeMap<String, usize>,
}

impl<'a> Ctx<'a> {
    fn new(consts: &'a BTreeMap<String, u32>, symbols: &'a [Symbol], labels: &'a BTreeMap<String, usize>) -> Self {
        Self {
            consts,
            symbols,
            labels,
        }
    }

    fn imm(&self, tok: &str) -> Result<u32, String> {
        let t = tok.trim();
        if let Some(v) = parse_number(t) {
            return Ok(v);
        }
        if let Some(v) = self.consts.get(t) {
            return Ok(*v);
        }
        if let Some(s) = self.symbols.iter().find(|s| s.name == t) {
            return Ok(s.addr);
        }
        if t == "K" {
            return Ok(KEY_BASE);
        }
        Err(format!("'{t}' is not a number, register, constant or symbol"))
    }
    fn src(&self, tok: &str) -> Result<Src, String> {
        match parse_reg(tok) {
            Some(r) => Ok(Src::Reg(r)),
            None => self.imm(tok).map(Src::Imm),
        }
    }
    fn reg(&self, tok: &str) -> Result<u8, String> {
        parse_reg(tok).ok_or_else(|| format!("expected a register r0–r15, got '{}'", tok.trim()))
    }
    fn label(&self, tok: &str) -> Result<usize, String> {
        self.labels
            .get(tok.trim())
            .copied()
            .ok_or_else(|| format!("unknown label '{}'", tok.trim()))
    }
    fn table(&self, tok: &str, min_len: u32) -> Result<u32, String> {
        let t = tok.trim();
        let s = self
            .symbols
            .iter()
            .find(|s| s.name == t)
            .ok_or_else(|| format!("unknown table '{t}' (define it with .table)"))?;
        if s.len < min_len {
            return Err(format!(
                "table '{t}' has {} entries; this instruction needs at least {min_len}",
                s.len
            ));
        }
        Ok(s.addr)
    }
    fn addr(&self, tok: &str) -> Result<Addr, String> {
        let t = tok.trim();
        let inner = t
            .strip_prefix('[')
            .and_then(|x| x.strip_suffix(']'))
            .ok_or_else(|| format!("memory operand must look like [K + r1], got '{t}'"))?;
        let mut a = Addr {
            imm: 0,
            regs: Vec::new(),
        };
        // Split on '+' and '-' (minus only applies to constants).
        let mut terms: Vec<(bool, String)> = Vec::new();
        let mut cur = String::new();
        let mut neg = false;
        for c in inner.chars() {
            if c == '+' || c == '-' {
                if !cur.trim().is_empty() {
                    terms.push((neg, cur.trim().to_string()));
                }
                cur.clear();
                neg = c == '-';
            } else {
                cur.push(c);
            }
        }
        if !cur.trim().is_empty() {
            terms.push((neg, cur.trim().to_string()));
        }
        if terms.is_empty() {
            return Err("empty memory operand []".into());
        }
        for (neg, term) in terms {
            if let Some(r) = parse_reg(&term) {
                if neg {
                    return Err("registers can only be added in an address, not subtracted".into());
                }
                if a.regs.len() == 2 {
                    return Err("at most two registers in an address".into());
                }
                a.regs.push(r);
            } else {
                let v = self.imm(&term)?;
                a.imm = if neg {
                    a.imm.wrapping_sub(v)
                } else {
                    a.imm.wrapping_add(v)
                };
            }
        }
        Ok(a)
    }
}

/// Split "op a, b, [x + y]" into ("op", ["a", "b", "[x + y]"]).
fn split_instr(s: &str) -> (String, Vec<String>) {
    let s = s.trim();
    let (op, rest) = match s.find(char::is_whitespace) {
        Some(i) => (&s[..i], s[i..].trim()),
        None => (s, ""),
    };
    let mut args = Vec::new();
    let mut depth = 0;
    let mut cur = String::new();
    for c in rest.chars() {
        match c {
            '[' => {
                depth += 1;
                cur.push(c);
            }
            ']' => {
                depth -= 1;
                cur.push(c);
            }
            ',' if depth == 0 => {
                args.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        args.push(cur.trim().to_string());
    }
    (op.to_ascii_lowercase(), args)
}

fn is_ident(s: &str) -> bool {
    let mut c = s.chars();
    matches!(c.next(), Some(ch) if ch.is_ascii_alphabetic() || ch == '_')
        && c.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

/// Assemble source text into a [`Program`].
///
/// # Errors
///
/// Returns every error found (not just the first), sorted by line: unknown instructions or
/// directives, bad operands, undefined or duplicate labels and symbols, data that does not fit
/// in memory, a missing `encrypt:` label, or a program with no instructions.
pub fn assemble(src: &str) -> Result<Program, Vec<AsmError>> {
    let mut errors = Vec::new();
    let mut name = String::from("Untitled cipher");
    let mut block_bits = 64usize;
    let mut key_bits = 128usize;
    let mut consts: BTreeMap<String, u32> = BTreeMap::new();
    let mut symbols: Vec<Symbol> = Vec::new();
    let mut mem_init = vec![0u32; MEM_WORDS];
    let mut next_addr = DATA_BASE;
    let mut labels: BTreeMap<String, usize> = BTreeMap::new();
    // (line, text) for instruction lines, resolved in pass 2.
    let mut pending: Vec<(usize, String)> = Vec::new();

    let reserved = |n: &str| parse_reg(n).is_some() || n == "K";

    // ---- Pass 1: directives, labels, data layout --------------------------------------
    for (idx, raw) in src.lines().enumerate() {
        let line_no = idx + 1;
        let mut text = strip_comment(raw).trim().to_string();
        if text.is_empty() {
            continue;
        }
        // Leading labels "name:" (possibly several, possibly followed by an instruction).
        while let Some(colon) = text.find(':') {
            let lbl = text[..colon].trim();
            if !is_ident(lbl) {
                break;
            }
            if reserved(lbl) {
                errors.push(AsmError::new(
                    line_no,
                    format!("'{lbl}' is reserved and can't be a label"),
                ));
            } else if labels.insert(lbl.to_string(), pending.len()).is_some() {
                errors.push(AsmError::new(line_no, format!("label '{lbl}' defined twice")));
            }
            text = text[colon + 1..].trim().to_string();
        }
        if text.is_empty() {
            continue;
        }
        if let Some(dir) = text.strip_prefix('.') {
            let mut parts = dir.split_whitespace();
            let d = parts.next().unwrap_or("").to_ascii_lowercase();
            let rest: Vec<&str> = parts.collect();
            let err = |m: String| AsmError::new(line_no, m);
            match d.as_str() {
                "name" => name = dir[4..].trim().trim_matches('"').to_string(),
                "block" => match rest.first().and_then(|v| v.parse::<usize>().ok()) {
                    Some(b @ (32 | 64 | 128)) => block_bits = b,
                    _ => errors.push(err(".block must be 32, 64 or 128".into())),
                },
                "key" => match rest.first().and_then(|v| v.parse::<usize>().ok()) {
                    Some(k) if (32..=256).contains(&k) && k % 32 == 0 => key_bits = k,
                    _ => errors.push(err(".key must be a multiple of 32 between 32 and 256".into())),
                },
                "const" => {
                    if rest.len() != 2 || !is_ident(rest[0]) || reserved(rest[0]) {
                        errors.push(err("usage: .const NAME value".into()));
                    } else {
                        match Ctx::new(&consts, &symbols, &labels).imm(rest[1]) {
                            Ok(v) => {
                                consts.insert(rest[0].to_string(), v);
                            }
                            Err(e) => errors.push(err(e)),
                        }
                    }
                }
                "data" | "table" | "space" => {
                    let Some(sym) = rest.first().filter(|s| is_ident(s) && !reserved(s)) else {
                        errors.push(err(format!("usage: .{d} NAME values…")));
                        continue;
                    };
                    if symbols.iter().any(|s| s.name == *sym) || consts.contains_key(*sym) {
                        errors.push(err(format!("'{sym}' already defined")));
                        continue;
                    }
                    let values: Vec<u32> = if d == "space" {
                        let n = rest.get(1).and_then(|v| parse_number(v)).unwrap_or(0);
                        if n == 0 {
                            errors.push(err("usage: .space NAME count".into()));
                            continue;
                        }
                        vec![0; n as usize]
                    } else {
                        let ctx = Ctx::new(&consts, &symbols, &labels);
                        let mut vals = Vec::new();
                        for v in rest[1..].iter().flat_map(|v| v.split(',')).filter(|v| !v.is_empty()) {
                            match ctx.imm(v) {
                                Ok(x) => vals.push(x),
                                Err(e) => errors.push(err(e)),
                            }
                        }
                        vals
                    };
                    let len = values.len() as u32;
                    if next_addr as usize + len as usize > MEM_WORDS {
                        errors.push(err(format!("out of memory: only {MEM_WORDS} words available")));
                        continue;
                    }
                    for (i, v) in values.iter().enumerate() {
                        mem_init[next_addr as usize + i] = *v;
                    }
                    symbols.push(Symbol {
                        name: sym.to_string(),
                        addr: next_addr,
                        len,
                    });
                    next_addr += len;
                }
                _ => errors.push(err(format!("unknown directive '.{d}'"))),
            }
            continue;
        }
        pending.push((line_no, text));
    }

    // ---- Pass 2: instructions ------------------------------------------------------------
    let ctx = Ctx::new(&consts, &symbols, &labels);
    let mut instrs = Vec::new();
    for (line, text) in &pending {
        let (op, a) = split_instr(text);
        let need = |n: usize| -> Result<(), String> {
            if a.len() == n {
                Ok(())
            } else {
                Err(format!("'{op}' takes {n} operand(s), got {}", a.len()))
            }
        };
        let alu = |k: Alu| -> Result<Op, String> {
            need(2)?;
            Ok(Op::Alu(k, ctx.reg(&a[0])?, ctx.src(&a[1])?))
        };
        let res: Result<Op, String> = match op.as_str() {
            "mov" => need(2).and_then(|_| Ok(Op::Mov(ctx.reg(&a[0])?, ctx.src(&a[1])?))),
            "add" => alu(Alu::Add),
            "sub" => alu(Alu::Sub),
            "mul" => alu(Alu::Mul),
            "xor" => alu(Alu::Xor),
            "and" => alu(Alu::And),
            "or" => alu(Alu::Or),
            "shl" => alu(Alu::Shl),
            "shr" => alu(Alu::Shr),
            "rol" => alu(Alu::Rol),
            "ror" => alu(Alu::Ror),
            "not" => need(1).and_then(|_| Ok(Op::Not(ctx.reg(&a[0])?))),
            "swap" => need(2).and_then(|_| Ok(Op::Swap(ctx.reg(&a[0])?, ctx.reg(&a[1])?))),
            "ld" => need(2).and_then(|_| Ok(Op::Ld(ctx.reg(&a[0])?, ctx.addr(&a[1])?))),
            "st" => need(2).and_then(|_| Ok(Op::St(ctx.addr(&a[0])?, ctx.src(&a[1])?))),
            "sbox8" => need(2).and_then(|_| Ok(Op::Sbox8(ctx.reg(&a[0])?, ctx.table(&a[1], 256)?))),
            "sbox4" => need(2).and_then(|_| Ok(Op::Sbox4(ctx.reg(&a[0])?, ctx.table(&a[1], 16)?))),
            "jmp" => need(1).and_then(|_| Ok(Op::Jmp(ctx.label(&a[0])?))),
            "jz" => need(2).and_then(|_| Ok(Op::Jz(ctx.reg(&a[0])?, ctx.label(&a[1])?))),
            "jnz" => need(2).and_then(|_| Ok(Op::Jnz(ctx.reg(&a[0])?, ctx.label(&a[1])?))),
            "jeq" => need(3).and_then(|_| Ok(Op::Jeq(ctx.reg(&a[0])?, ctx.src(&a[1])?, ctx.label(&a[2])?))),
            "jlt" => need(3).and_then(|_| Ok(Op::Jlt(ctx.reg(&a[0])?, ctx.src(&a[1])?, ctx.label(&a[2])?))),
            "loop" => need(2).and_then(|_| Ok(Op::Loop(ctx.reg(&a[0])?, ctx.label(&a[1])?))),
            "call" => need(1).and_then(|_| Ok(Op::Call(ctx.label(&a[0])?))),
            "ret" => need(0).map(|_| Op::Ret),
            "halt" => need(0).map(|_| Op::Halt),
            "nop" => need(0).map(|_| Op::Nop),
            _ => Err(format!("unknown instruction '{op}'")),
        };
        match res {
            Ok(op) => instrs.push(Instr { op, line: *line }),
            Err(msg) => {
                errors.push(AsmError::new(*line, msg));
                instrs.push(Instr {
                    op: Op::Nop,
                    line: *line,
                }); // keep label indices aligned
            }
        }
    }

    let encrypt = labels.get("encrypt").copied();
    if encrypt.is_none() {
        errors.push(AsmError::new(1, "missing required 'encrypt:' label"));
    }
    if errors.is_empty() && instrs.is_empty() {
        errors.push(AsmError::new(1, "program has no instructions"));
    }
    if !errors.is_empty() {
        errors.sort_by_key(|e| e.line);
        return Err(errors);
    }
    Ok(Program {
        name,
        block_bits,
        key_bits,
        setup: labels.get("setup").copied(),
        encrypt: encrypt.unwrap_or(0),
        decrypt: labels.get("decrypt").copied(),
        instrs,
        labels,
        symbols,
        consts,
        mem_init,
    })
}

// ---------------------------------------------------------------------------------------------
// Virtual machine
// ---------------------------------------------------------------------------------------------

/// Fault message for a memory access outside `0..MEM_WORDS`.
fn out_of_memory(what: &str, addr: u32) -> String {
    format!("{what} address {addr} is outside memory (0–{})", MEM_WORDS - 1)
}

/// Execution state of a [`Vm`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VmState {
    /// Created but not started.
    Ready,
    /// Started with [`Vm::start`]; [`Vm::step`] executes instructions.
    Running,
    /// Reached `halt`; the result is in the block registers.
    Halted,
    /// Stopped by a sandbox fault; the message starts with `line N:`.
    Fault(String),
}

/// What one step changed — used by the debugger to highlight registers/memory.
#[derive(Clone, Debug, Default)]
pub struct StepInfo {
    /// Instruction index that was executed.
    pub pc: usize,
    /// Its source line (0 if unknown).
    pub line: usize,
    /// Register written, as `(register, old, new)`; `None` if no register value changed.
    pub reg_changed: Option<(u8, u32, u32)>,
    /// Second register written (only `swap` writes two).
    pub reg_changed2: Option<(u8, u32, u32)>,
    /// Memory written, as `(address, old, new)`.
    pub mem_write: Option<(u32, u32, u32)>,
}

/// The sandboxed virtual CPU: registers, memory, program counter and call stack.
#[derive(Clone, Debug)]
pub struct Vm {
    /// Registers `r0`–`r15`.
    pub regs: [u32; 16],
    /// Memory ([`MEM_WORDS`] words).
    pub mem: Vec<u32>,
    /// Index of the next instruction to execute.
    pub pc: usize,
    /// Instructions executed since the last [`Vm::start`].
    pub steps: u64,
    /// Return addresses pushed by `call`.
    pub stack: Vec<usize>,
    /// Current execution state.
    pub state: VmState,
}

impl Vm {
    /// A fresh VM with the program's initial memory image, in the [`VmState::Ready`] state.
    pub fn new(prog: &Program) -> Self {
        Self {
            regs: [0; 16],
            mem: prog.mem_init.clone(),
            pc: 0,
            steps: 0,
            stack: Vec::new(),
            state: VmState::Ready,
        }
    }

    /// Write key words to `K` (big-endian words; missing words are zero, extra words ignored).
    ///
    /// # Panics
    ///
    /// Panics if `mem` is shorter than eight words (a VM from [`Vm::new`] never is).
    pub fn load_key(&mut self, key_words: &[u32]) {
        for i in 0..8 {
            self.mem[KEY_BASE as usize + i] = key_words.get(i).copied().unwrap_or(0);
        }
    }

    /// Prepare to run from `pc` with the block words in r0.. (other registers cleared).
    pub fn start(&mut self, pc: usize, block: &[u32]) {
        self.regs = [0; 16];
        for (i, w) in block.iter().enumerate().take(4) {
            self.regs[i] = *w;
        }
        self.pc = pc;
        self.steps = 0;
        self.stack.clear();
        self.state = VmState::Running;
    }

    fn fault(&mut self, prog: &Program, msg: &str) -> StepInfo {
        // If pc ran past the end there is no instruction at pc: blame the last one executed.
        let line = prog
            .line_of(self.pc)
            .or_else(|| self.pc.checked_sub(1).and_then(|p| prog.line_of(p)))
            .unwrap_or(0);
        self.state = VmState::Fault(format!("line {line}: {msg}"));
        StepInfo {
            pc: self.pc,
            line,
            ..Default::default()
        }
    }

    fn src(&self, s: Src) -> u32 {
        match s {
            Src::Reg(r) => self.regs[r as usize],
            Src::Imm(v) => v,
        }
    }

    fn addr(&self, a: &Addr) -> u32 {
        a.regs
            .iter()
            .fold(a.imm, |acc, r| acc.wrapping_add(self.regs[*r as usize]))
    }

    /// Substitute every `width`-bit chunk (8 or 4) of `x` through the table at `base`.
    /// Returns the offending address if a lookup falls outside memory (the assembler checks
    /// table sizes, so only a hand-built [`Program`] can hit this).
    fn sbox(&self, base: u32, x: u32, width: u32) -> Result<u32, u32> {
        let mask = (1u32 << width) - 1;
        let mut out = 0u32;
        for shift in (0..32).step_by(width as usize) {
            let ad = base.wrapping_add((x >> shift) & mask);
            let v = self.mem.get(ad as usize).ok_or(ad)?;
            out |= (v & mask) << shift;
        }
        Ok(out)
    }

    fn set(&mut self, r: u8, v: u32) -> Option<(u8, u32, u32)> {
        let old = self.regs[r as usize];
        self.regs[r as usize] = v;
        (old != v).then_some((r, old, v))
    }

    /// Execute one instruction. Does nothing unless the VM is [`VmState::Running`]; a sandbox
    /// violation (bad address, stack overflow, running off the end, …) moves it to
    /// [`VmState::Fault`] instead of panicking.
    pub fn step(&mut self, prog: &Program) -> StepInfo {
        if self.state != VmState::Running {
            return StepInfo {
                pc: self.pc,
                ..Default::default()
            };
        }
        let Some(ins) = prog.instrs.get(self.pc) else {
            let msg = format!("ran off the end of the program (pc = {}) — missing 'halt'?", self.pc);
            return self.fault(prog, &msg);
        };
        let mut info = StepInfo {
            pc: self.pc,
            line: ins.line,
            ..Default::default()
        };
        let mut next = self.pc + 1;
        self.steps += 1;
        match &ins.op {
            Op::Mov(d, s) => info.reg_changed = self.set(*d, self.src(*s)),
            Op::Alu(k, d, s) => {
                let a = self.regs[*d as usize];
                let b = self.src(*s);
                let v = match k {
                    Alu::Add => a.wrapping_add(b),
                    Alu::Sub => a.wrapping_sub(b),
                    Alu::Mul => a.wrapping_mul(b),
                    Alu::Xor => a ^ b,
                    Alu::And => a & b,
                    Alu::Or => a | b,
                    Alu::Shl => a.checked_shl(b).unwrap_or(0),
                    Alu::Shr => a.checked_shr(b).unwrap_or(0),
                    Alu::Rol => a.rotate_left(b & 31),
                    Alu::Ror => a.rotate_right(b & 31),
                };
                info.reg_changed = self.set(*d, v);
            }
            Op::Not(d) => info.reg_changed = self.set(*d, !self.regs[*d as usize]),
            Op::Swap(a, b) => {
                let (va, vb) = (self.regs[*a as usize], self.regs[*b as usize]);
                info.reg_changed = self.set(*a, vb);
                info.reg_changed2 = self.set(*b, va);
            }
            Op::Ld(d, a) => {
                let ad = self.addr(a);
                match self.mem.get(ad as usize) {
                    Some(v) => info.reg_changed = self.set(*d, *v),
                    None => {
                        return self.fault(prog, &out_of_memory("load from", ad));
                    }
                }
            }
            Op::St(a, s) => {
                let ad = self.addr(a);
                let v = self.src(*s);
                match self.mem.get_mut(ad as usize) {
                    Some(slot) => {
                        info.mem_write = Some((ad, *slot, v));
                        *slot = v;
                    }
                    None => {
                        return self.fault(prog, &out_of_memory("store to", ad));
                    }
                }
            }
            Op::Sbox8(d, base) => match self.sbox(*base, self.regs[*d as usize], 8) {
                Ok(out) => info.reg_changed = self.set(*d, out),
                Err(ad) => return self.fault(prog, &out_of_memory("S-box lookup at", ad)),
            },
            Op::Sbox4(d, base) => match self.sbox(*base, self.regs[*d as usize], 4) {
                Ok(out) => info.reg_changed = self.set(*d, out),
                Err(ad) => return self.fault(prog, &out_of_memory("S-box lookup at", ad)),
            },
            Op::Jmp(t) => next = *t,
            Op::Jz(r, t) => {
                if self.regs[*r as usize] == 0 {
                    next = *t;
                }
            }
            Op::Jnz(r, t) => {
                if self.regs[*r as usize] != 0 {
                    next = *t;
                }
            }
            Op::Jeq(r, s, t) => {
                if self.regs[*r as usize] == self.src(*s) {
                    next = *t;
                }
            }
            Op::Jlt(r, s, t) => {
                if self.regs[*r as usize] < self.src(*s) {
                    next = *t;
                }
            }
            Op::Loop(r, t) => {
                let v = self.regs[*r as usize].wrapping_sub(1);
                info.reg_changed = self.set(*r, v);
                if v != 0 {
                    next = *t;
                }
            }
            Op::Call(t) => {
                if self.stack.len() >= MAX_CALL_DEPTH {
                    let msg = format!("call stack overflow (depth {MAX_CALL_DEPTH}) — runaway recursion?");
                    return self.fault(prog, &msg);
                }
                self.stack.push(next);
                next = *t;
            }
            Op::Ret => match self.stack.pop() {
                Some(r) => next = r,
                None => return self.fault(prog, "'ret' with an empty call stack"),
            },
            Op::Halt => {
                self.state = VmState::Halted;
                return info;
            }
            Op::Nop => {}
        }
        self.pc = next;
        info
    }

    /// Run until halt/fault or until `max_steps` total steps.
    ///
    /// # Errors
    ///
    /// Returns the fault message (prefixed with `line N:`) if the program faults or exceeds
    /// `max_steps`; the VM is left in [`VmState::Fault`].
    pub fn run(&mut self, prog: &Program, max_steps: u64) -> Result<(), String> {
        while self.state == VmState::Running {
            if self.steps >= max_steps {
                let line = prog.line_of(self.pc).unwrap_or(0);
                let msg = format!("line {line}: step limit of {max_steps} reached — infinite loop?");
                self.state = VmState::Fault(msg.clone());
                return Err(msg);
            }
            self.step(prog);
        }
        match &self.state {
            VmState::Fault(m) => Err(m.clone()),
            _ => Ok(()),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Block-cipher wrapper
// ---------------------------------------------------------------------------------------------

/// Split a block value into `n` 32-bit words, most significant first.
pub fn block_to_words(x: u128, n: usize) -> Vec<u32> {
    (0..n).map(|i| (x >> (32 * (n - 1 - i))) as u32).collect()
}

/// Join 32-bit words (most significant first) into a block value; inverse of [`block_to_words`].
pub fn words_to_block(w: &[u32]) -> u128 {
    w.iter().fold(0u128, |acc, v| (acc << 32) | *v as u128)
}

/// Normalise user-typed hex: drop whitespace and `_`, then a leading `0x`/`0X`.
fn strip_hex_input(s: &str) -> String {
    let h: String = s.chars().filter(|c| !c.is_whitespace() && *c != '_').collect();
    match h.strip_prefix("0x").or_else(|| h.strip_prefix("0X")) {
        Some(rest) => rest.to_string(),
        None => h,
    }
}

/// Parse a hex key into words for a key of `bits` bits (shorter input is left-padded with zeros).
///
/// Whitespace, `_` and a leading `0x`/`0X` are ignored.
///
/// # Errors
///
/// Fails if the input contains non-hex characters or more than `bits / 4` digits.
pub fn parse_key_hex(s: &str, bits: usize) -> Result<Vec<u32>, String> {
    let h = strip_hex_input(s);
    if !h.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("key must be hexadecimal".into());
    }
    let digits = bits / 4;
    if h.len() > digits {
        return Err(format!(
            "key has {} hex digits but .key is {bits} bits ({digits} digits)",
            h.len()
        ));
    }
    let padded = format!("{h:0>digits$}");
    (0..bits / 32)
        .map(|i| u32::from_str_radix(&padded[i * 8..i * 8 + 8], 16).map_err(|e| e.to_string()))
        .collect()
}

/// Parse a hex block (left-padded) for a block of `bits` bits.
///
/// Whitespace, `_` and a leading `0x`/`0X` are ignored.
///
/// # Errors
///
/// Fails if the input is empty, has more than `bits / 4` digits, or is not hexadecimal.
pub fn parse_block_hex(s: &str, bits: usize) -> Result<u128, String> {
    let h = strip_hex_input(s);
    if h.is_empty() || h.len() > bits / 4 {
        return Err(format!("block must be 1–{} hex digits", bits / 4));
    }
    if !h.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("block must be hexadecimal".into());
    }
    u128::from_str_radix(&h, 16).map_err(|_| "block must be hexadecimal".into())
}

/// Format a block as zero-padded lower-case hex (`bits / 4` digits).
pub fn format_block(x: u128, bits: usize) -> String {
    let w = bits / 4;
    format!("{x:0w$x}")
}

/// A user program + key, usable as a block cipher.
#[derive(Clone, Debug)]
pub struct EmuCipher {
    /// The assembled program.
    pub prog: Program,
    /// Memory after loading the key and running `setup`.
    pub base_mem: Vec<u32>,
    /// Step budget for one block.
    pub max_steps: u64,
    /// Instructions `setup` took (0 without a `setup:` entry).
    pub setup_steps: u64,
}

impl EmuCipher {
    /// Load `key` and run `setup` (if any) with a budget of `10 × max_steps`.
    ///
    /// # Errors
    ///
    /// Returns the fault message, prefixed with `setup:`, if the key schedule faults or
    /// runs out of steps.
    pub fn new(prog: Program, key: &[u32], max_steps: u64) -> Result<Self, String> {
        let mut vm = Vm::new(&prog);
        vm.load_key(key);
        let mut setup_steps = 0;
        if let Some(s) = prog.setup {
            vm.start(s, &[]);
            vm.run(&prog, max_steps.saturating_mul(10))
                .map_err(|e| format!("setup: {e}"))?;
            setup_steps = vm.steps;
        }
        Ok(Self {
            base_mem: vm.mem,
            prog,
            max_steps,
            setup_steps,
        })
    }

    /// Block size in bits.
    pub fn bits(&self) -> usize {
        self.prog.block_bits
    }

    /// A VM primed with the post-setup memory (reuse it across calls to avoid allocation).
    pub fn vm(&self) -> Vm {
        let mut vm = Vm::new(&self.prog);
        vm.mem.copy_from_slice(&self.base_mem);
        vm
    }

    fn run_entry(&self, vm: &mut Vm, entry: usize, block: u128) -> Result<(u128, u64), String> {
        vm.mem.copy_from_slice(&self.base_mem);
        let n = self.prog.block_words();
        vm.start(entry, &block_to_words(block & self.prog.block_mask(), n));
        vm.run(&self.prog, self.max_steps)?;
        Ok((words_to_block(&vm.regs[..n]), vm.steps))
    }

    /// Encrypt one block on a reusable VM; returns `(ciphertext, steps)`.
    ///
    /// # Errors
    ///
    /// Returns the fault message if the program faults or exceeds the step budget.
    pub fn encrypt_with(&self, vm: &mut Vm, block: u128) -> Result<(u128, u64), String> {
        self.run_entry(vm, self.prog.encrypt, block)
    }

    /// Decrypt one block on a reusable VM; returns `Ok(None)` when the program has no
    /// `decrypt:` entry, otherwise `(plaintext, steps)`.
    ///
    /// # Errors
    ///
    /// Returns the fault message if the program faults or exceeds the step budget.
    pub fn decrypt_with(&self, vm: &mut Vm, block: u128) -> Result<Option<(u128, u64)>, String> {
        match self.prog.decrypt {
            Some(d) => self.run_entry(vm, d, block).map(Some),
            None => Ok(None),
        }
    }

    /// Encrypt one block on a fresh VM.
    ///
    /// # Errors
    ///
    /// Returns the fault message if the program faults or exceeds the step budget.
    pub fn encrypt(&self, block: u128) -> Result<u128, String> {
        self.encrypt_with(&mut self.vm(), block).map(|r| r.0)
    }

    /// Decrypt one block on a fresh VM (`Ok(None)` without a `decrypt:` entry).
    ///
    /// # Errors
    ///
    /// Returns the fault message if the program faults or exceeds the step budget.
    pub fn decrypt(&self, block: u128) -> Result<Option<u128>, String> {
        Ok(self.decrypt_with(&mut self.vm(), block)?.map(|r| r.0))
    }
}

// ---------------------------------------------------------------------------------------------
// Test bench
// ---------------------------------------------------------------------------------------------

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(1);
        splitmix64(self.0)
    }
    fn block(&mut self, mask: u128) -> u128 {
        (((self.next() as u128) << 64) | self.next() as u128) & mask
    }
}

/// How much work the test bench ([`analyze`]) does.
#[derive(Clone, Copy, Debug)]
pub struct TestConfig {
    /// Random plaintexts for avalanche (each costs `bits + 1` encryptions).
    pub samples: usize,
    /// Bytes of CTR-mode keystream for the randomness tests.
    pub keystream_bytes: usize,
    /// Seed for the random plaintexts (runs are deterministic).
    pub seed: u64,
}

impl Default for TestConfig {
    fn default() -> Self {
        Self {
            samples: 64,
            keystream_bytes: 32 * 1024,
            seed: 2026,
        }
    }
}

impl TestConfig {
    /// A much smaller configuration for fast previews and tests.
    pub fn quick() -> Self {
        Self {
            samples: 8,
            keystream_bytes: 4096,
            seed: 7,
        }
    }
}

/// A one-line verdict for the summary list.
#[derive(Clone, Debug)]
pub struct Verdict {
    /// `true` = the design passes this check.
    pub good: bool,
    /// The verdict text.
    pub text: String,
}

/// Everything the test bench ([`analyze`]) measured.
#[derive(Clone, Debug)]
pub struct EmuReport {
    /// Program name.
    pub name: String,
    /// Block size in bits.
    pub bits: usize,
    /// Key size in bits.
    pub key_bits: usize,
    /// `(passed, total)` — `None` when the program has no `decrypt:`.
    pub roundtrip: Option<(usize, usize)>,
    /// First round-trip sample as `(plaintext, ciphertext, decrypted)`.
    pub roundtrip_example: Option<(u128, u128, u128)>,
    /// `E(a)⊕E(b)⊕E(c) == E(a⊕b⊕c)` for every random triple → the cipher is affine (linear) over GF(2).
    pub affine: bool,
    /// Mean fraction of output bits flipped by a one-bit plaintext change (ideal 0.5).
    pub avalanche_mean: f64,
    /// Histogram of output-bit flips per one-bit input change (index = number of flipped bits).
    pub hist: Vec<u64>,
    /// The ideal Binomial(n, ½) distribution for `hist`, as probabilities.
    pub ideal_hist: Vec<f64>,
    /// Strict-avalanche matrix: `matrix[i][j]` = P(output bit j flips | input bit i flips).
    pub matrix: Vec<Vec<f64>>,
    /// Largest `|matrix[i][j] − 0.5|` (ideal ≈ 0).
    pub sac_max_dev: f64,
    /// Mean fraction of output bits flipped by a one-bit key change (ideal 0.5).
    pub key_avalanche_mean: f64,
    /// NIST-style randomness tests on the CTR-mode keystream.
    pub tests: Vec<TestResult>,
    /// Byte histogram of the keystream (256 bins).
    pub keystream_hist: Vec<u64>,
    /// Shannon entropy of the keystream in bits per byte (ideal 8).
    pub keystream_entropy: f64,
    /// Mean instructions executed per encrypted block.
    pub avg_steps: f64,
    /// Instructions the `setup` key schedule took.
    pub setup_steps: u64,
    /// `E(0)`, the encryption of the all-zero block.
    pub zero_ct: u128,
    /// One-line pass/fail summary of every check.
    pub verdicts: Vec<Verdict>,
}

/// Run the whole test bench on `prog` with `key`.
///
/// # Errors
///
/// Returns the fault message if `setup` or any encryption/decryption faults or runs out of
/// steps (with the original key or any of the one-bit-flipped keys).
pub fn analyze(prog: &Program, key: &[u32], cfg: TestConfig) -> Result<EmuReport, String> {
    let c = EmuCipher::new(prog.clone(), key, DEFAULT_MAX_STEPS)?;
    let n = c.bits();
    let mask = prog.block_mask();
    let mut vm = c.vm();
    let mut rng = Rng(cfg.seed);
    let mut total_steps = 0u64;
    let mut calls = 0u64;
    let mut enc = |vm: &mut Vm, x: u128| -> Result<u128, String> {
        let (y, s) = c.encrypt_with(vm, x)?;
        total_steps += s;
        calls += 1;
        Ok(y)
    };

    // 1. Round trip.
    let mut roundtrip = None;
    let mut roundtrip_example = None;
    if prog.decrypt.is_some() {
        let total = 256;
        let mut ok = 0;
        for i in 0..total {
            let p = rng.block(mask);
            let ct = enc(&mut vm, p)?;
            let back = c.decrypt_with(&mut vm, ct)?.map(|r| r.0).unwrap_or(0);
            if back == p {
                ok += 1;
            }
            if i == 0 {
                roundtrip_example = Some((p, ct, back));
            }
        }
        roundtrip = Some((ok, total));
    }

    // 2. Affine (linearity) detector.
    let mut affine = true;
    for _ in 0..32 {
        let (a, b, d) = (rng.block(mask), rng.block(mask), rng.block(mask));
        let lhs = enc(&mut vm, a)? ^ enc(&mut vm, b)? ^ enc(&mut vm, d)?;
        if lhs != enc(&mut vm, a ^ b ^ d)? {
            affine = false;
            break;
        }
    }

    // 3. Plaintext avalanche.
    let samples = cfg.samples.max(1);
    let mut flips = vec![vec![0u64; n]; n];
    let mut hist = vec![0u64; n + 1];
    let mut changed_total = 0u64;
    for _ in 0..samples {
        let p = rng.block(mask);
        let c0 = enc(&mut vm, p)?;
        for (i, row) in flips.iter_mut().enumerate() {
            let d = c0 ^ enc(&mut vm, p ^ (1u128 << i))?;
            let w = d.count_ones() as usize;
            hist[w] += 1;
            changed_total += w as u64;
            for (j, cell) in row.iter_mut().enumerate() {
                if (d >> j) & 1 == 1 {
                    *cell += 1;
                }
            }
        }
    }
    let avalanche_mean = changed_total as f64 / (samples * n * n) as f64;
    let matrix: Vec<Vec<f64>> = flips
        .iter()
        .map(|row| row.iter().map(|&v| v as f64 / samples as f64).collect())
        .collect();
    let sac_max_dev = matrix.iter().flatten().fold(0.0f64, |m, &v| m.max((v - 0.5).abs()));

    // 4. Key avalanche: flip each key bit, re-run setup, compare.
    let kb = prog.key_bits;
    let key_samples = 4;
    let pts: Vec<u128> = (0..key_samples).map(|_| rng.block(mask)).collect();
    let base_cts: Vec<u128> = pts.iter().map(|&p| enc(&mut vm, p)).collect::<Result<_, _>>()?;
    let mut key_changed = 0u64;
    for bit in 0..kb {
        let mut k2: Vec<u32> = key.to_vec();
        k2.resize(kb / 32, 0);
        let w = bit / 32;
        k2[w] ^= 1u32 << (31 - bit % 32);
        let c2 = EmuCipher::new(prog.clone(), &k2, DEFAULT_MAX_STEPS)?;
        let mut vm2 = c2.vm();
        for (p, c0) in pts.iter().zip(&base_cts) {
            key_changed += (c2.encrypt_with(&mut vm2, *p)?.0 ^ c0).count_ones() as u64;
        }
    }
    let key_avalanche_mean = key_changed as f64 / (kb * key_samples * n) as f64;

    // 5. Randomness of the CTR-mode keystream E(0), E(1), E(2), …
    let bytes_per_block = n / 8;
    let blocks = cfg.keystream_bytes.div_ceil(bytes_per_block).max(1);
    let mut ks = Vec::with_capacity(blocks * bytes_per_block);
    for ctr in 0..blocks as u128 {
        let y = enc(&mut vm, ctr & mask)?;
        ks.extend_from_slice(&y.to_be_bytes()[16 - bytes_per_block..]);
    }
    let tests = randomness_suite(&ks);
    let keystream_hist = byte_histogram(&ks);
    let keystream_entropy = shannon_entropy(&ks);
    let zero_ct = enc(&mut vm, 0)?;

    // 6. Verdicts.
    let mut v = Vec::new();
    let mut add = |good: bool, text: String| v.push(Verdict { good, text });
    match roundtrip {
        Some((ok, t)) if ok == t => add(true, format!("decrypt(encrypt(x)) = x for all {t} random blocks")),
        Some((ok, t)) => add(
            false,
            format!("ROUND TRIP FAILS: only {ok}/{t} blocks decrypt correctly"),
        ),
        None => add(
            false,
            "no 'decrypt:' entry — can't check that encryption is reversible".into(),
        ),
    }
    if affine {
        add(
            false,
            "AFFINE: E(a)⊕E(b)⊕E(c) = E(a⊕b⊕c) — a few known plaintexts break it with linear algebra".into(),
        );
    } else {
        add(true, "not affine over GF(2) (passes the linearity check)".into());
    }
    add(
        (avalanche_mean - 0.5).abs() < 0.02,
        format!("plaintext avalanche {:.1}% (ideal 50%)", avalanche_mean * 100.0),
    );
    add(
        sac_max_dev < 0.25,
        format!("worst single-bit bias {sac_max_dev:.2} (strict avalanche: ideal ≈ 0)"),
    );
    add(
        (key_avalanche_mean - 0.5).abs() < 0.03,
        format!("key avalanche {:.1}% (ideal 50%)", key_avalanche_mean * 100.0),
    );
    let passed = tests.iter().filter(|t| t.pass).count();
    add(
        passed == tests.len(),
        format!(
            "{passed}/{} NIST-style randomness tests pass on the CTR keystream",
            tests.len()
        ),
    );
    let mean_steps = total_steps as f64 / calls.max(1) as f64;
    add(
        true,
        format!(
            "cost: {mean_steps:.0} instructions per block ({:.1} per byte)",
            mean_steps / bytes_per_block as f64
        ),
    );

    Ok(EmuReport {
        name: prog.name.clone(),
        bits: n,
        key_bits: kb,
        roundtrip,
        roundtrip_example,
        affine,
        avalanche_mean,
        hist,
        ideal_hist: binomial_half(n),
        matrix,
        sac_max_dev,
        key_avalanche_mean,
        tests,
        keystream_hist,
        keystream_entropy,
        avg_steps: mean_steps,
        setup_steps: c.setup_steps,
        zero_ct,
        verdicts: v,
    })
}

// ---------------------------------------------------------------------------------------------
// GF(2) linear algebra (bit matrices with up to 128 columns, one u128 per row)
// ---------------------------------------------------------------------------------------------
//
// Convention: a matrix is a list of rows; bit `j` of `rows[i]` is the entry A[i][j].
// Multiplying by a vector x (also a bit-packed u128) gives y with bit i = parity(rows[i] & x),
// i.e. y_i = Σ_j A[i][j]·x_j where "+" is XOR (addition modulo 2).

/// Multiply a GF(2) matrix (bit-packed rows) by a bit vector: `y_i = parity(rows[i] & x)`.
pub fn gf2_mul_vec(rows: &[u128], x: u128) -> u128 {
    rows.iter()
        .enumerate()
        .fold(0u128, |y, (i, r)| y | (((r & x).count_ones() as u128 & 1) << i))
}

/// Multiply two n×n GF(2) matrices: returns `A·B` (bit-packed rows).
pub fn gf2_mul_mat(a: &[u128], b: &[u128]) -> Vec<u128> {
    // Row i of A·B = XOR of the rows of B selected by the set bits of row i of A.
    a.iter()
        .map(|&ra| {
            b.iter()
                .enumerate()
                .filter(|(j, _)| (ra >> j) & 1 == 1)
                .fold(0u128, |acc, (_, rb)| acc ^ rb)
        })
        .collect()
}

/// The n×n identity matrix over GF(2) (`n ≤ 128`).
pub fn gf2_identity(n: usize) -> Vec<u128> {
    (0..n.min(128)).map(|i| 1u128 << i).collect()
}

/// Invert an n×n GF(2) matrix with Gauss–Jordan elimination (`n ≤ 128`).
///
/// Returns `(rank, Some(inverse))` when the matrix is invertible (rank = n), otherwise
/// `(rank, None)`. Only the low `n` bits of each row are used.
pub fn gf2_inverse(rows: &[u128], n: usize) -> (usize, Option<Vec<u128>>) {
    let n = n.min(128).min(rows.len());
    let mask = if n >= 128 { u128::MAX } else { (1u128 << n) - 1 };
    // Work on [A | I]; row operations that turn A into I turn I into A⁻¹.
    let mut a: Vec<u128> = rows[..n].iter().map(|r| r & mask).collect();
    let mut inv = gf2_identity(n);
    let mut rank = 0;
    for col in 0..n {
        // Find a pivot row (at or below `rank`) with a 1 in this column.
        let Some(p) = (rank..n).find(|&r| (a[r] >> col) & 1 == 1) else {
            continue; // no pivot: the matrix is singular, keep going to count the rank
        };
        a.swap(rank, p);
        inv.swap(rank, p);
        // Clear this column in every other row (XOR = subtraction in GF(2)).
        for r in 0..n {
            if r != rank && (a[r] >> col) & 1 == 1 {
                a[r] ^= a[rank];
                inv[r] ^= inv[rank];
            }
        }
        rank += 1;
    }
    if rank == n { (rank, Some(inv)) } else { (rank, None) }
}

// ---------------------------------------------------------------------------------------------
// "Break it": a real chosen-plaintext attack on ciphers that are affine over GF(2)
// ---------------------------------------------------------------------------------------------

/// One line of the attack log shown to the user.
#[derive(Clone, Debug)]
pub struct AttackStep {
    /// What was done, e.g. `"query E(e_5)"`.
    pub title: String,
    /// The result / explanation.
    pub detail: String,
    /// `Some(true)` = success, `Some(false)` = failure, `None` = neutral information.
    pub ok: Option<bool>,
}

/// Everything the affine-recovery attack learned about the cipher.
#[derive(Clone, Debug)]
pub struct AttackReport {
    /// Block size n in bits.
    pub bits: usize,
    /// Oracle queries used to recover A and c (n + 1).
    pub recovery_queries: usize,
    /// Extra oracle queries used to verify the recovered map on random blocks.
    pub verify_queries: usize,
    /// c = E(0).
    pub c: u128,
    /// The recovered matrix A as bit-packed rows (row i, bit j = `A[i][j]`).
    pub matrix: Vec<u128>,
    /// Rank of A over GF(2).
    pub rank: usize,
    /// A⁻¹ when A is invertible.
    pub inverse: Option<Vec<u128>>,
    /// How many of the random verification blocks satisfied E(x) = A·x ⊕ c.
    pub verified: usize,
    /// True when every verification block matched: the cipher really is affine.
    pub affine: bool,
    /// When A is the identity (E(x) = x ⊕ c, e.g. the XOR-only template), c IS the key stream.
    pub recovered_key: Option<u128>,
    /// Human-readable log of the attack.
    pub steps: Vec<AttackStep>,
}

impl AttackReport {
    /// True when the attack fully broke the cipher: affine and invertible, so any ciphertext
    /// decrypts without the key.
    pub fn broken(&self) -> bool {
        self.affine && self.inverse.is_some()
    }

    /// What the recovered model predicts for E(x): A·x ⊕ c.
    pub fn predict(&self, x: u128) -> u128 {
        gf2_mul_vec(&self.matrix, x) ^ self.c
    }

    /// Decrypt WITHOUT the key: x = A⁻¹·(y ⊕ c). `None` if the attack did not break the cipher.
    pub fn decrypt(&self, y: u128) -> Option<u128> {
        if !self.broken() {
            return None;
        }
        let inv = self.inverse.as_ref()?;
        Some(gf2_mul_vec(inv, y ^ self.c))
    }
}

/// Number of random blocks used to verify the recovered affine model.
pub const ATTACK_VERIFY_BLOCKS: usize = 100;

/// Attack a block cipher using ONLY its encryption oracle (the key stays hidden inside `cipher`).
///
/// If E is affine over GF(2), i.e. `E(x) = A·x ⊕ c`, then `c = E(0)` and column i of A is
/// `E(e_i) ⊕ c` (`e_i` = the block with only bit i set): n + 1 chosen plaintexts reveal the
/// whole cipher. Gaussian elimination then inverts A, giving decryption without the key.
/// The model is checked on [`ATTACK_VERIFY_BLOCKS`] random blocks; if the cipher is not affine
/// the check fails and the report says so honestly.
///
/// # Errors
///
/// Returns the fault message if an oracle query faults or runs out of steps.
pub fn break_affine(cipher: &EmuCipher, seed: u64) -> Result<AttackReport, String> {
    let n = cipher.bits();
    let mask = cipher.prog.block_mask();
    let mut vm = cipher.vm();
    let mut oracle = |x: u128| cipher.encrypt_with(&mut vm, x).map(|r| r.0);
    let mut steps = Vec::new();
    let mut log = |title: String, detail: String, ok: Option<bool>| steps.push(AttackStep { title, detail, ok });

    // Step 1: c = E(0).
    let c = oracle(0)?;
    log(
        "query E(0)".into(),
        format!(
            "c = E(0) = {}  (the constant part of the affine map)",
            format_block(c, n)
        ),
        None,
    );

    // Step 2: column i of A = E(e_i) ⊕ c. We store A by rows, so scatter each column's bits.
    let mut rows = vec![0u128; n];
    for i in 0..n {
        let col = oracle(1u128 << i)? ^ c;
        for (r, row) in rows.iter_mut().enumerate() {
            if (col >> r) & 1 == 1 {
                *row |= 1u128 << i;
            }
        }
        if i < 3 || i == n - 1 {
            log(
                format!("query E(e_{i})"),
                format!("column {i} of A = E(e_{i}) ⊕ c = {}", format_block(col, n)),
                None,
            );
        } else if i == 3 {
            log(
                format!("query E(e_3) … E(e_{})", n - 2),
                format!("{} more chosen plaintexts, one per input bit", n - 4),
                None,
            );
        }
    }
    let recovery_queries = n + 1;

    // Step 3: Gaussian elimination over GF(2).
    let (rank, inverse) = gf2_inverse(&rows, n);
    log(
        "Gaussian elimination over GF(2)".into(),
        match &inverse {
            Some(_) => format!("rank(A) = {rank} = n → A is invertible, A⁻¹ computed"),
            None => format!("rank(A) = {rank} < {n} → A is singular, no inverse"),
        },
        Some(inverse.is_some()),
    );

    // Step 4: verify the model E(x) = A·x ⊕ c on random blocks.
    let mut rng = Rng(seed);
    let mut verified = 0;
    for _ in 0..ATTACK_VERIFY_BLOCKS {
        let x = rng.block(mask);
        if oracle(x)? == gf2_mul_vec(&rows, x) ^ c {
            verified += 1;
        }
    }
    let affine = verified == ATTACK_VERIFY_BLOCKS;
    log(
        format!("verify on {ATTACK_VERIFY_BLOCKS} random blocks"),
        if affine {
            format!("{verified}/{ATTACK_VERIFY_BLOCKS} match E(x) = A·x ⊕ c → the cipher IS affine")
        } else {
            format!(
                "only {verified}/{ATTACK_VERIFY_BLOCKS} match → the cipher is NOT affine; this simple attack fails. \
                 Real cryptanalysis (differential, linear, algebraic attacks) is much harder and needs \
                 far more data and cleverness."
            )
        },
        Some(affine),
    );

    // XOR-only special case: A = I means E(x) = x ⊕ c, so c is the key material itself.
    let recovered_key = (affine && rows == gf2_identity(n)).then_some(c);
    if let Some(k) = recovered_key {
        log(
            "A = identity".into(),
            format!(
                "E(x) = x ⊕ c, so the recovered key material is c = {}",
                format_block(k, n)
            ),
            Some(true),
        );
    }
    if affine && inverse.is_some() {
        log(
            "BROKEN".into(),
            "any ciphertext y now decrypts without the key: x = A⁻¹·(y ⊕ c)".into(),
            Some(true),
        );
    }

    Ok(AttackReport {
        bits: n,
        recovery_queries,
        verify_queries: ATTACK_VERIFY_BLOCKS,
        c,
        matrix: rows,
        rank,
        inverse,
        verified,
        affine,
        recovered_key,
        steps,
    })
}

// ---------------------------------------------------------------------------------------------
// .casm files: source + optional header comments `; @key <hex>` and `; @plaintext <hex>`
// ---------------------------------------------------------------------------------------------

/// Key and plaintext stored in a `.casm` file's header comments.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasmHeader {
    /// From `; @key <hex>`.
    pub key_hex: Option<String>,
    /// From `; @plaintext <hex>`.
    pub plaintext_hex: Option<String>,
}

/// If `line` is a header comment `; @tag value`, return (tag, value).
fn header_line(line: &str) -> Option<(&str, &str)> {
    let rest = line.trim().strip_prefix(';')?.trim_start().strip_prefix('@')?;
    let (tag, value) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
    matches!(tag, "key" | "plaintext").then_some((tag, value.trim()))
}

/// Keep only hex digits (drops "0x", spaces, underscores, and anything that could break a line).
fn clean_hex(s: &str) -> String {
    let s = s.trim();
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    s.chars().filter(char::is_ascii_hexdigit).collect()
}

/// Split a `.casm` file into its header (key / plaintext) and the program body
/// (the source with the header lines removed). Non-hex header values are ignored.
pub fn parse_casm(text: &str) -> (CasmHeader, String) {
    let mut h = CasmHeader::default();
    let mut body = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        match header_line(line) {
            Some((tag, value)) => {
                let v = value.strip_prefix("0x").unwrap_or(value);
                if !v.is_empty() && v.chars().all(|c| c.is_ascii_hexdigit() || c == '_') {
                    let v = v.replace('_', "");
                    if tag == "key" {
                        h.key_hex = Some(v);
                    } else {
                        h.plaintext_hex = Some(v);
                    }
                }
            }
            None => body.push_str(line),
        }
    }
    (h, body)
}

/// Build the text of a `.casm` file: header comments with the key and plaintext, then the
/// source (any old header lines in `source` are replaced).
pub fn write_casm(source: &str, key_hex: &str, plaintext_hex: &str) -> String {
    let (_, body) = parse_casm(source);
    let mut out = String::new();
    let key = clean_hex(key_hex);
    let pt = clean_hex(plaintext_hex);
    if !key.is_empty() {
        out.push_str(&format!("; @key {key}\n"));
    }
    if !pt.is_empty() {
        out.push_str(&format!("; @plaintext {pt}\n"));
    }
    out.push_str(&body);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

// ---------------------------------------------------------------------------------------------
// AI attack: a machine-learning distinguisher
// ---------------------------------------------------------------------------------------------
//
// Real-world background: in 2019 Aron Gohr ("Improving Attacks on Round-Reduced Speck32/64 Using
// Deep Learning", CRYPTO 2019) trained a neural network to tell ciphertext pairs with a chosen input
// difference apart from random pairs — and beat the best classical distinguishers for reduced-round
// Speck. AI-assisted cryptanalysis is real. This is the simplest version of that idea: a logistic
// regression (a one-neuron network) looks at the bits of E(x) ⊕ E(x ⊕ Δ) and learns to answer
// "was this pair made with difference Δ, or is it random?". If it does better than a coin flip on
// pairs it has never seen, the cipher leaks a statistical pattern an AI-assisted attacker can use.
// If it can't, that is NOT proof of security — a deeper network, more data or a smarter Δ may win.

/// Settings for [`ml_distinguisher`].
#[derive(Clone, Copy, Debug)]
pub struct MlConfig {
    /// Training pairs (half "real" with difference Δ, half random).
    pub train: usize,
    /// Fresh test pairs the model never saw (accuracy is measured on these).
    pub test: usize,
    /// Passes over the training data.
    pub epochs: usize,
    /// Input bit that is flipped: Δ = 1 << `delta_bit` (bit 0 = least significant bit of the block).
    pub delta_bit: u32,
    /// Seed for the random plaintexts (runs are deterministic).
    pub seed: u64,
}

impl Default for MlConfig {
    fn default() -> Self {
        Self {
            train: 20_000,
            test: 6_000,
            epochs: 10,
            delta_bit: 0,
            seed: 2019,
        }
    }
}

/// What the AI attack learned.
#[derive(Clone, Debug)]
pub struct MlReport {
    /// Block size in bits.
    pub bits: usize,
    /// The input difference Δ (a single bit).
    pub delta: u128,
    /// Accuracy on the training pairs.
    pub train_accuracy: f64,
    /// Accuracy on unseen pairs: 0.5 = coin flip (the cipher hides the pattern), 1.0 = perfect.
    pub test_accuracy: f64,
    /// How many standard deviations above chance the test accuracy is.
    pub z_score: f64,
    /// `z_score` > 5: a real statistical weakness, not luck (≈ 1 in 3.5 million by chance).
    pub distinguishes: bool,
    /// Learned weight per output-difference bit (index = bit, 0 = least significant).
    pub weights: Vec<f64>,
    /// Learned bias term.
    pub bias: f64,
    /// Test accuracy after each epoch: (epoch, accuracy).
    pub learning_curve: Vec<(usize, f64)>,
    /// The output bits the model relies on most: (bit, weight), strongest first.
    pub top_bits: Vec<(usize, f64)>,
    /// Encryptions used.
    pub queries: usize,
}

impl MlReport {
    /// One-line verdict for the UI.
    pub fn verdict(&self) -> String {
        if self.distinguishes {
            format!(
                "AI WINS: tells your cipher from random {:.1}% of the time (z = {:.1}) — a learnable statistical weakness",
                self.test_accuracy * 100.0,
                self.z_score
            )
        } else {
            format!(
                "AI fails: {:.1}% ≈ coin flip (z = {:.1}) — no pattern this model can learn (not a proof of security)",
                self.test_accuracy * 100.0,
                self.z_score
            )
        }
    }
}

fn sigmoid(z: f64) -> f64 {
    1.0 / (1.0 + (-z).exp())
}

/// Build one labelled sample: label 1 = E(x) ⊕ E(x ⊕ Δ), label 0 = E(x) ⊕ E(random).
fn ml_sample(
    cipher: &EmuCipher,
    vm: &mut Vm,
    rng: &mut Rng,
    mask: u128,
    delta: u128,
    real: bool,
) -> Result<u128, String> {
    let x = rng.block(mask);
    let other = if real { x ^ delta } else { rng.block(mask) };
    let a = cipher.encrypt_with(vm, x)?.0;
    let b = cipher.encrypt_with(vm, other)?.0;
    Ok(a ^ b)
}

/// Train a logistic-regression distinguisher on the user's cipher and test it on fresh pairs.
///
/// Features are the output-difference bits mapped to ±1; training is plain stochastic gradient
/// descent on the log-loss. Uses only the encryption oracle (the key stays hidden).
///
/// # Errors
///
/// Fails if `cfg.delta_bit` is outside the block, if fewer than 100 training or test pairs
/// are requested, or if an encryption faults.
pub fn ml_distinguisher(cipher: &EmuCipher, cfg: MlConfig) -> Result<MlReport, String> {
    let n = cipher.bits();
    if cfg.delta_bit as usize >= n {
        return Err(format!(
            "input-difference bit {} is outside the {n}-bit block",
            cfg.delta_bit
        ));
    }
    if cfg.train < 100 || cfg.test < 100 {
        return Err("need at least 100 training and 100 test pairs".into());
    }
    let mask = cipher.prog.block_mask();
    let delta = 1u128 << cfg.delta_bit;
    let mut rng = Rng(cfg.seed);
    let mut vm = cipher.vm();
    // Alternate real / random so both classes are balanced.
    let mut make = |count: usize| -> Result<Vec<(u128, bool)>, String> {
        (0..count)
            .map(|i| {
                let real = i % 2 == 0;
                ml_sample(cipher, &mut vm, &mut rng, mask, delta, real).map(|d| (d, real))
            })
            .collect()
    };
    let train = make(cfg.train)?;
    let test = make(cfg.test)?;

    let features = |d: u128, j: usize| if (d >> j) & 1 == 1 { 1.0 } else { -1.0 };
    let predict =
        |w: &[f64], b: f64, d: u128| -> f64 { sigmoid(b + (0..n).map(|j| w[j] * features(d, j)).sum::<f64>()) };
    let accuracy = |w: &[f64], b: f64, data: &[(u128, bool)]| -> f64 {
        let ok = data.iter().filter(|(d, y)| (predict(w, b, *d) >= 0.5) == *y).count();
        ok as f64 / data.len() as f64
    };

    let mut w = vec![0.0f64; n];
    let mut b = 0.0f64;
    let mut curve = Vec::with_capacity(cfg.epochs);
    let epochs = cfg.epochs.max(1);
    for epoch in 0..epochs {
        let lr = 0.05 / (1.0 + epoch as f64 * 0.5); // slowly decaying learning rate
        for &(d, y) in &train {
            let err = predict(&w, b, d) - if y { 1.0 } else { 0.0 };
            for (j, wj) in w.iter_mut().enumerate() {
                *wj -= lr * err * features(d, j);
            }
            b -= lr * err;
        }
        curve.push((epoch + 1, accuracy(&w, b, &test)));
    }
    let train_accuracy = accuracy(&w, b, &train);
    let test_accuracy = accuracy(&w, b, &test);
    // Under "no pattern" the test accuracy is Binomial(test, ½)/test: standard deviation ½/√test.
    let z_score = (test_accuracy - 0.5) / (0.5 / (test.len() as f64).sqrt());
    let mut top: Vec<(usize, f64)> = w.iter().copied().enumerate().collect();
    top.sort_by(|a, b| b.1.abs().total_cmp(&a.1.abs()));
    top.truncate(8);
    Ok(MlReport {
        bits: n,
        delta,
        train_accuracy,
        test_accuracy,
        z_score,
        distinguishes: z_score > 5.0,
        weights: w,
        bias: b,
        learning_curve: curve,
        top_bits: top,
        queries: 2 * (train.len() + test.len()),
    })
}

// ---------------------------------------------------------------------------------------------
// Challenges
// ---------------------------------------------------------------------------------------------

/// A design challenge with an automatic checker ([`check_challenge`]).
#[derive(Clone, Copy, Debug)]
pub struct Challenge {
    /// 1-based id passed to [`check_challenge`].
    pub id: usize,
    /// Short title.
    pub title: &'static str,
    /// What the check requires.
    pub goal: &'static str,
}

/// The built-in challenges.
pub const CHALLENGES: &[Challenge] = &[
    Challenge {
        id: 1,
        title: "Fewest-round Feistel",
        goal: "Load 'Toy Feistel' and lower ROUNDS (or improve F) until plaintext avalanche is still ≥ 49% \
               and decrypt still works. Passes when ROUNDS is at most the minimum the stock F needs.",
    },
    Challenge {
        id: 2,
        title: "Decrypt the Toy SPN",
        goal: "Load 'Toy SPN' and write its decrypt: routine (invert the mixing layer, then use SINV). \
               Passes when encrypt is unchanged and decrypt(encrypt(x)) = x for all test blocks.",
    },
    Challenge {
        id: 3,
        title: "Break the Linear-only SPN",
        goal: "Load 'Linear-only SPN' (or any affine cipher that is not plain XOR) and show the attack \
               recovers A and c and decrypts every verification block without the key.",
    },
    Challenge {
        id: 4,
        title: "Unbreakable (by this attack)",
        goal: "Write your OWN cipher (not the stock Speck/XTEA templates) that the Break-it attack can't \
               break AND that passes every test-bench verdict (round trip, non-affine, avalanche, SAC, key \
               avalanche, randomness). Still not 'secure'!",
    },
    Challenge {
        id: 5,
        title: "Beat the AI",
        goal: "Design your OWN cipher (not the stock Speck/XTEA templates) that decrypts (256/256 round \
               trips), is not affine (Break-it fails) and keeps the AI attack at a coin flip (z ≤ 5) for \
               Δ = bit 0, bit n/2 and bit n−1. The instruction cost per block is reported: compete on \
               efficiency, not on piling up rounds.",
    },
];

/// The stock real-world ciphers that challenges 4 and 5 refuse ("designs must be your own").
const STOCK_DESIGNS: &[(&str, &str)] = &[("Speck64/128", SPECK64), ("XTEA", XTEA)];

/// If `prog` is (instruction for instruction) one of the stock real-world templates, return its name.
///
/// Only the assembled instruction list is compared — comments, labels, spacing and `.name` do not
/// matter, so renaming the template doesn't make it "your own". Changing any instruction or
/// constant (e.g. the round count) does.
pub fn stock_design(prog: &Program) -> Option<&'static str> {
    STOCK_DESIGNS.iter().find_map(|&(name, src)| {
        let stock = assemble(src).ok()?;
        let same =
            stock.instrs.len() == prog.instrs.len() && stock.instrs.iter().zip(&prog.instrs).all(|(a, b)| a.op == b.op);
        same.then_some(name)
    })
}

/// Average number of VM instructions executed to encrypt one block, over `blocks` random blocks.
///
/// This is the emulator's "cost" metric (the test bench reports the same number): fewer
/// instructions for the same security tests = a more efficient design. Setup (key schedule)
/// is not counted.
///
/// # Errors
///
/// Fails if `blocks` is 0 or an encryption faults.
pub fn instruction_cost(cipher: &EmuCipher, blocks: usize, seed: u64) -> Result<f64, String> {
    if blocks == 0 {
        return Err("need at least one block to measure the cost".into());
    }
    let mut vm = cipher.vm();
    let mut rng = Rng(seed);
    let mut steps = 0u64;
    for _ in 0..blocks {
        steps += cipher.encrypt_with(&mut vm, rng.block(cipher.prog.block_mask()))?.1;
    }
    Ok(steps as f64 / blocks as f64)
}

/// The three input-difference bits challenge 5 attacks: bit 0, bit n/2 and bit n−1 of an n-bit block.
pub fn beat_the_ai_deltas(block_bits: usize) -> [u32; 3] {
    let n = block_bits.max(1) as u32;
    [0, n / 2, n - 1]
}

/// AI-attack settings used by challenge 5 (one run per Δ in [`beat_the_ai_deltas`]).
///
/// 8,000 training / 3,000 test pairs and 6 epochs: z's noise is about ±1 under "no pattern",
/// so z > 5 by luck is negligible, and three runs on a 64-bit Feistel take a few seconds even
/// in a debug build. The seed is fixed so a check is reproducible.
pub const BEAT_THE_AI_CONFIG: MlConfig = MlConfig {
    train: 8_000,
    test: 3_000,
    epochs: 6,
    delta_bit: 0,
    seed: 5_005,
};

/// Fraction of output bits that flip when one plaintext bit flips (averaged).
fn plaintext_avalanche(c: &EmuCipher, samples: usize, seed: u64) -> Result<f64, String> {
    let n = c.bits();
    let mask = c.prog.block_mask();
    let mut vm = c.vm();
    let mut rng = Rng(seed);
    let mut flipped = 0u64;
    for _ in 0..samples {
        let p = rng.block(mask);
        let c0 = c.encrypt_with(&mut vm, p)?.0;
        for i in 0..n {
            flipped += (c0 ^ c.encrypt_with(&mut vm, p ^ (1u128 << i))?.0).count_ones() as u64;
        }
    }
    Ok(flipped as f64 / (samples * n * n) as f64)
}

/// Count how many of `total` random blocks satisfy decrypt(encrypt(x)) = x (None = no decrypt).
fn roundtrip_count(c: &EmuCipher, total: usize, seed: u64) -> Result<Option<usize>, String> {
    if c.prog.decrypt.is_none() {
        return Ok(None);
    }
    let mut vm = c.vm();
    let mut rng = Rng(seed);
    let mut ok = 0;
    for _ in 0..total {
        let x = rng.block(c.prog.block_mask());
        let y = c.encrypt_with(&mut vm, x)?.0;
        if c.decrypt_with(&mut vm, y)?.map(|r| r.0) == Some(x) {
            ok += 1;
        }
    }
    Ok(Some(ok))
}

/// Replace (or add) `.const ROUNDS n` in a source text.
fn with_rounds(src: &str, rounds: u32) -> String {
    src.lines()
        .map(|l| {
            if strip_comment(l).trim().starts_with(".const ROUNDS") {
                format!(".const ROUNDS {rounds}")
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Assemble a built-in template; an error here is a bug in the template, not the user's program.
fn assemble_builtin(src: &str) -> Result<Program, String> {
    assemble(src).map_err(|e| format!("internal: {e:?}"))
}

/// Challenge verdict when the Break-it attack recovers the user's (affine) cipher.
const AFFINE_RECOVERED: &str = "the Break-it attack recovers your cipher (it is affine) — add non-linearity";

/// Avalanche threshold for challenge 1.
const CH1_AVALANCHE: f64 = 0.49;

/// Run challenge `id` (1-based, see [`CHALLENGES`]) against the user's program and key.
///
/// Returns `Ok((passed, explanation))`.
///
/// # Errors
///
/// Returns `Err` when the program can't even run (e.g. a sandbox fault) or the id is unknown.
pub fn check_challenge(id: usize, prog: &Program, key: &[u32]) -> Result<(bool, String), String> {
    let c = EmuCipher::new(prog.clone(), key, DEFAULT_MAX_STEPS)?;
    match id {
        1 => {
            let Some(&rounds) = prog.consts.get("ROUNDS") else {
                return Ok((
                    false,
                    "define the round count with '.const ROUNDS n' (as in Toy Feistel)".into(),
                ));
            };
            // "Par": the fewest rounds with which the stock Toy Feistel reaches the threshold.
            let mut par = None;
            for r in 1..=16u32 {
                let p = assemble_builtin(&with_rounds(TOY_FEISTEL, r))?;
                let stock = EmuCipher::new(p, key, DEFAULT_MAX_STEPS)?;
                if plaintext_avalanche(&stock, 16, 11)? >= CH1_AVALANCHE {
                    par = Some(r);
                    break;
                }
            }
            let par = par.unwrap_or(16);
            let av = plaintext_avalanche(&c, 32, 11)?;
            let rt = roundtrip_count(&c, 64, 5)?;
            let rt_ok = rt == Some(64);
            let pass = av >= CH1_AVALANCHE && rt_ok && rounds <= par;
            let msg = format!(
                "ROUNDS = {rounds} (par for the stock F: {par}) · avalanche {:.1}% (need ≥ {:.0}%) · round trip {}",
                av * 100.0,
                CH1_AVALANCHE * 100.0,
                match rt {
                    Some(k) => format!("{k}/64"),
                    None => "missing decrypt:".into(),
                }
            );
            Ok((pass, msg))
        }
        2 => {
            let reference = assemble_builtin(TOY_SPN)?;
            if prog.block_bits != reference.block_bits {
                return Ok((
                    false,
                    "the Toy SPN uses .block 32 — load the 'Toy SPN' template first".into(),
                ));
            }
            let r = EmuCipher::new(reference, key, DEFAULT_MAX_STEPS)?;
            let (mut vm_u, mut vm_r) = (c.vm(), r.vm());
            let mut rng = Rng(99);
            for _ in 0..32 {
                let x = rng.block(prog.block_mask());
                if c.encrypt_with(&mut vm_u, x)?.0 != r.encrypt_with(&mut vm_r, x)?.0 {
                    return Ok((
                        false,
                        "encrypt differs from the Toy SPN template — keep encrypt unchanged".into(),
                    ));
                }
            }
            match roundtrip_count(&c, 256, 3)? {
                None => Ok((false, "no 'decrypt:' label yet — write the decrypt routine".into())),
                Some(256) => Ok((
                    true,
                    "decrypt(encrypt(x)) = x for 256/256 random blocks — well done!".into(),
                )),
                Some(k) => Ok((false, format!("decrypt is wrong: only {k}/256 blocks round-trip"))),
            }
        }
        3 => {
            let a = break_affine(&c, 17)?;
            let n = a.bits;
            if !a.affine {
                return Ok((
                    false,
                    "the program is not affine — the attack can't break it (load 'Linear-only SPN')".into(),
                ));
            }
            if a.recovered_key.is_some() {
                return Ok((
                    false,
                    "that's just XOR with a key (A = identity) — try the Linear-only SPN".into(),
                ));
            }
            let Some(_) = a.inverse else {
                return Ok((
                    false,
                    format!("affine but A is singular (rank {}/{n}) — not decryptable", a.rank),
                ));
            };
            // Decrypt fresh random ciphertexts with the recovered model and compare.
            let mut vm = c.vm();
            let mut rng = Rng(4242);
            for _ in 0..ATTACK_VERIFY_BLOCKS {
                let x = rng.block(prog.block_mask());
                let y = c.encrypt_with(&mut vm, x)?.0;
                if a.decrypt(y) != Some(x) {
                    return Ok((false, "key-free decryption failed on a random block".into()));
                }
            }
            Ok((
                true,
                format!(
                    "broken with {} chosen plaintexts: rank {n}/{n}, {}/{} random ciphertexts decrypted without the key",
                    a.recovery_queries, ATTACK_VERIFY_BLOCKS, ATTACK_VERIFY_BLOCKS
                ),
            ))
        }
        4 => {
            if let Some(name) = stock_design(prog) {
                return Ok((false, not_your_own(name)));
            }
            let a = break_affine(&c, 23)?;
            if a.broken() || a.affine {
                return Ok((false, AFFINE_RECOVERED.into()));
            }
            let r = analyze(prog, key, TestConfig::default())?;
            let failed: Vec<&str> = r.verdicts.iter().filter(|v| !v.good).map(|v| v.text.as_str()).collect();
            if failed.is_empty() {
                Ok((
                    true,
                    "attack fails and every test-bench verdict passes. (Still EXPERIMENTAL — passing tests \
                     is not security.)"
                        .into(),
                ))
            } else {
                Ok((
                    false,
                    format!("attack fails ✔ but the test bench flags: {}", failed.join("; ")),
                ))
            }
        }
        5 => check_beat_the_ai(prog, &c),
        _ => Err(format!("unknown challenge {id}")),
    }
}

/// Explanation shown when a challenge is attempted with a stock template.
fn not_your_own(name: &str) -> String {
    format!(
        "this is the stock {name} template — not your own design. Change the algorithm (round function, \
         key schedule, round count…) and check again"
    )
}

/// Challenge 5, "Beat the AI": round trip + not affine + the AI attack fails for three input differences.
fn check_beat_the_ai(prog: &Program, c: &EmuCipher) -> Result<(bool, String), String> {
    if let Some(name) = stock_design(prog) {
        return Ok((false, not_your_own(name)));
    }
    let cost = instruction_cost(c, 64, 55)?;
    let cost_note = format!("cost {cost:.0} instructions per block (lower is better)");
    // (a) It must be a cipher: decryptable.
    match roundtrip_count(c, 256, 5)? {
        None => {
            return Ok((
                false,
                "no 'decrypt:' entry — a cipher you can't decrypt doesn't count".into(),
            ));
        }
        Some(256) => {}
        Some(k) => {
            return Ok((
                false,
                format!("round trip fails: only {k}/256 blocks decrypt correctly"),
            ));
        }
    }
    // (b) Not affine — otherwise Break-it already wins with n + 1 queries.
    if break_affine(c, 29)?.affine {
        return Ok((false, AFFINE_RECOVERED.into()));
    }
    // (c) The AI attack, once per input difference.
    let mut parts = Vec::new();
    let mut all_fail = true;
    for bit in beat_the_ai_deltas(c.bits()) {
        let r = ml_distinguisher(
            c,
            MlConfig {
                delta_bit: bit,
                ..BEAT_THE_AI_CONFIG
            },
        )?;
        all_fail &= !r.distinguishes;
        parts.push(format!(
            "Δ = bit {bit}: {:.1}%, z = {:.1} {}",
            r.test_accuracy * 100.0,
            r.z_score,
            if r.distinguishes { "✖" } else { "✔" }
        ));
    }
    let ai = parts.join("; ");
    if all_fail {
        Ok((
            true,
            format!(
                "round trip 256/256 ✔ · not affine ✔ · AI fails on every Δ ({ai}) · {cost_note}. \
                 Still EXPERIMENTAL — a stronger model or more data may win."
            ),
        ))
    } else {
        Ok((
            false,
            format!("round trip ✔ · not affine ✔ · but the AI wins ({ai}) — add rounds or diffusion · {cost_note}"),
        ))
    }
}

// ---------------------------------------------------------------------------------------------
// Design report: a Markdown write-up for sharing a design (e.g. GitHub Discussions → Show and tell)
// ---------------------------------------------------------------------------------------------

/// Everything [`design_report`] puts into the Markdown write-up. Sections whose result is `None`
/// are reported as "not run".
#[derive(Clone, Copy, Debug)]
pub struct DesignReportInput<'a> {
    /// The assembled program.
    pub prog: &'a Program,
    /// The source text as typed in the editor (any old `; @key` header is replaced).
    pub source: &'a str,
    /// Key as hex (written into the `; @key` header and used to measure the cost).
    pub key_hex: &'a str,
    /// Plaintext as hex (written into the `; @plaintext` header).
    pub pt_hex: &'a str,
    /// Latest test-bench report, if the bench was run.
    pub bench: Option<&'a EmuReport>,
    /// Latest Break-it result, if the attack was run.
    pub attack: Option<&'a AttackReport>,
    /// Latest AI-attack result, if it was run.
    pub ai: Option<&'a MlReport>,
    /// One slot per entry of [`CHALLENGES`] (same order): `None` = not checked,
    /// `Some(Ok((passed, explanation)))` or `Some(Err(error))`. Shorter slices are fine.
    pub challenges: &'a [Option<Result<(bool, String), String>>],
}

/// A Markdown code fence longer than any run of backticks in `text`, so the text can't close it early.
fn code_fence(text: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for ch in text.chars() {
        run = if ch == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    "`".repeat((longest + 1).max(3))
}

/// Make a one-line string safe inside a Markdown table cell.
fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

/// Build a Markdown report about a design, ready to paste into GitHub Discussions (Show and tell).
///
/// Pure function: it only formats what it is given, except that the instruction cost per block
/// is measured on 64 random blocks when no test-bench report is supplied (deterministic).
/// Contains: title, EXPERIMENTAL disclaimer, block/key size, instruction cost, the full source
/// (with `; @key` / `; @plaintext` header), test-bench verdicts and NIST table, Break-it result,
/// AI-attack result, challenge results, and an invitation to attack the design.
pub fn design_report(inp: &DesignReportInput) -> String {
    use std::fmt::Write as _;
    let p = inp.prog;
    let mut md = String::new();
    // `write!` into a String cannot fail; the results are ignored on purpose.
    let _ = writeln!(md, "# {} — a CryptoLab cipher design\n", p.name.trim());
    md.push_str(
        "> [!WARNING]\n> **EXPERIMENTAL — educational only, not for production.** This is a homemade cipher \
         designed in CryptoLab's Algorithm Emulator. Passing these tests does not make it secure. To protect real \
         data use vetted standards (AES-256-GCM, ML-KEM, ML-DSA).\n\n",
    );

    // ---- summary ----
    let cost = match inp.bench {
        Some(b) => format!("{:.0}", b.avg_steps),
        None => match parse_key_hex(inp.key_hex, p.key_bits)
            .and_then(|k| EmuCipher::new(p.clone(), &k, DEFAULT_MAX_STEPS))
            .and_then(|c| instruction_cost(&c, 64, 55))
        {
            Ok(v) => format!("{v:.0}"),
            Err(e) => format!("n/a ({})", md_cell(&e)),
        },
    };
    md.push_str("## Summary\n\n| Property | Value |\n|---|---|\n");
    let _ = writeln!(md, "| Block size | {} bits |", p.block_bits);
    let _ = writeln!(md, "| Key size | {} bits |", p.key_bits);
    let _ = writeln!(md, "| Instruction cost per block | {cost} (lower is better) |");
    let _ = writeln!(md, "| Program size | {} instructions |", p.instrs.len());
    let _ = writeln!(
        md,
        "| Entry points | {}encrypt{} |\n",
        if p.setup.is_some() { "setup, " } else { "" },
        if p.decrypt.is_some() { ", decrypt" } else { "" }
    );

    // ---- source ----
    let casm = write_casm(inp.source, inp.key_hex, inp.pt_hex);
    let fence = code_fence(&casm);
    let _ = writeln!(
        md,
        "## Source\n\nSave as a `.casm` file and open it in CryptoLab (**Algorithm Emulator → Open .casm…**).\n\n\
         {fence}asm\n{casm}{fence}\n"
    );

    // ---- test bench ----
    md.push_str("## Test bench\n\n");
    match inp.bench {
        None => md.push_str("Not run.\n\n"),
        Some(b) => {
            for v in &b.verdicts {
                let _ = writeln!(md, "- {} {}", if v.good { "✔" } else { "✖" }, v.text);
            }
            md.push_str("\nNIST SP 800-22 style tests on the CTR-mode keystream (p ≥ 0.01 = pass):\n\n");
            md.push_str("| Test | p-value | Result |\n|---|---|---|\n");
            for t in &b.tests {
                let _ = writeln!(
                    md,
                    "| {} | {:.3} | {} |",
                    md_cell(t.name),
                    t.p_value,
                    if t.pass { "PASS" } else { "FAIL" }
                );
            }
            let _ = writeln!(
                md,
                "\nPlaintext avalanche {:.1}% · key avalanche {:.1}% · keystream entropy {:.3} bits/byte.\n",
                b.avalanche_mean * 100.0,
                b.key_avalanche_mean * 100.0,
                b.keystream_entropy
            );
        }
    }

    // ---- Break-it ----
    md.push_str("## Break-it (affine-recovery attack)\n\n");
    match inp.attack {
        None => md.push_str("Not run.\n\n"),
        Some(a) if a.broken() => {
            let _ = writeln!(
                md,
                "✖ **BROKEN** — the cipher is affine over GF(2): {} chosen plaintexts recover A and c, and any \
                 ciphertext decrypts without the key.\n",
                a.recovery_queries
            );
        }
        Some(a) if a.affine => {
            let _ = writeln!(
                md,
                "⚠ Affine (the model predicts every output) but A is singular (rank {}/{}).\n",
                a.rank, a.bits
            );
        }
        Some(a) => {
            let _ = writeln!(
                md,
                "✔ Attack failed — not affine over GF(2) (the linear model matched {}/{} random blocks).\n",
                a.verified, a.verify_queries
            );
        }
    }

    // ---- AI attack ----
    md.push_str("## AI attack (machine-learning distinguisher)\n\n");
    match inp.ai {
        None => md.push_str("Not run.\n\n"),
        Some(r) => {
            let top = r
                .top_bits
                .iter()
                .take(5)
                .map(|(b, w)| format!("bit {b} ({w:+.2})"))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(md, "{}\n", r.verdict());
            md.push_str("| Metric | Value |\n|---|---|\n");
            let _ = writeln!(
                md,
                "| Input difference Δ | bit {} ({:#x}) |",
                r.delta.trailing_zeros(),
                r.delta
            );
            let _ = writeln!(md, "| Test accuracy (unseen pairs) | {:.2}% |", r.test_accuracy * 100.0);
            let _ = writeln!(md, "| z-score (> 5 = real weakness) | {:.1} |", r.z_score);
            let _ = writeln!(md, "| Encryptions used | {} |", r.queries);
            let _ = writeln!(md, "| Top output bits | {top} |\n");
        }
    }

    // ---- challenges ----
    md.push_str("## Challenges\n\n| # | Challenge | Result |\n|---|---|---|\n");
    for (i, ch) in CHALLENGES.iter().enumerate() {
        let result = match inp.challenges.get(i).and_then(|r| r.as_ref()) {
            None => "not run".to_string(),
            Some(Ok((true, msg))) => format!("✔ passed — {msg}"),
            Some(Ok((false, msg))) => format!("✖ not passed — {msg}"),
            Some(Err(e)) => format!("error — {e}"),
        };
        let _ = writeln!(md, "| {} | {} | {} |", ch.id, md_cell(ch.title), md_cell(&result));
    }

    // ---- invitation ----
    md.push_str(
        "\n## Can you break it?\n\n**Can you break it? Reply with your attack.** Distinguishers, key recovery, \
         a better Δ for the AI attack, a cheaper design with the same results — all welcome. Every attack \
         found in the open is one an AI-accelerated attacker can't surprise us with.\n\n",
    );
    let _ = writeln!(
        md,
        "<sub>Generated by CryptoLab {} — an open workbench where people learn, design and attack \
         cryptography, so we can defend our infrastructure against AI-accelerated attacks.</sub>",
        env!("CARGO_PKG_VERSION")
    );
    md
}

// ---------------------------------------------------------------------------------------------
// Templates
// ---------------------------------------------------------------------------------------------

/// Built-in templates as `(name, default key hex, default plaintext hex, source)`.
pub const TEMPLATES: &[(&str, &str, &str, &str)] = &[
    (
        "Toy Feistel (start here)",
        "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
        "0123456789abcdef",
        TOY_FEISTEL,
    ),
    (
        "XOR-only (broken on purpose)",
        "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
        "0123456789abcdef",
        XOR_ONLY,
    ),
    (
        "Toy SPN with PRESENT S-box",
        "00112233445566778899aabbccddeeff",
        "00000000",
        TOY_SPN,
    ),
    (
        "Linear-only SPN (breakable)",
        "00112233445566778899aabbccddeeff",
        "0123456789abcdef",
        LINEAR_SPN,
    ),
    (
        "Speck64/128 (real ARX design)",
        "1b1a1918131211100b0a090803020100",
        "3b7265747475432d",
        SPECK64,
    ),
    (
        "XTEA (real legacy cipher)",
        "000102030405060708090a0b0c0d0e0f",
        "4142434445464748",
        XTEA,
    ),
    ("Blank", "00000000000000000000000000000000", "0000000000000000", BLANK),
];

/// Template: a 64-bit, 8-round toy Feistel network (the starting point).
pub const TOY_FEISTEL: &str = r#".name "Toy Feistel"
; EXPERIMENTAL — educational only. A 64-bit Feistel network with 8 rounds.
; Block: r0 = left half, r1 = right half.  Key: K[0..3] (128 bits).
; Try: change ROUNDS to 1 or 2, run the Test Bench, and watch avalanche collapse.
.block 64
.key 128
.const ROUNDS 8

; Round function F(x, k): mix x with a key word, then rotate and multiply.
; It does NOT need to be invertible — the Feistel structure makes the cipher invertible anyway.
F:                      ; in: r2 = x, r3 = round index → out: r2
    mov r4, r3
    and r4, 3
    ld r5, [K + r4]     ; key word K[i mod 4]
    add r2, r5
    xor r2, r3          ; round constant
    mul r2, 0x9E3779B1  ; odd multiplier spreads low bits upward
    rol r2, 11
    ret

encrypt:
    mov r3, 0
e_round:
    mov r2, r1
    call F
    xor r0, r2          ; L ^= F(R)
    swap r0, r1
    add r3, 1
    jlt r3, ROUNDS, e_round
    swap r0, r1         ; undo the last swap
    halt

decrypt:
    mov r3, ROUNDS
d_round:
    sub r3, 1
    mov r2, r1
    call F
    xor r0, r2
    swap r0, r1
    jnz r3, d_round
    swap r0, r1
    halt
"#;

/// Template: `C = P ⊕ K`, deliberately broken (affine, no avalanche).
pub const XOR_ONLY: &str = r#".name "XOR-only"
; EXPERIMENTAL — a deliberately terrible cipher: C = P xor K.
; The Test Bench should flag it as AFFINE with 1-bit avalanche (1.6%).
.block 64
.key 128

encrypt:
    ld r2, [K]
    xor r0, r2
    ld r2, [K + 1]
    xor r1, r2
    halt

decrypt:
    jmp encrypt         ; XOR is its own inverse
"#;

/// Template: a 32-bit substitution–permutation network with the PRESENT S-box (no `decrypt:`).
pub const TOY_SPN: &str = r#".name "Toy SPN (32-bit)"
; EXPERIMENTAL — substitution-permutation network on a 32-bit block.
; S-box = PRESENT's 4-bit S-box; "permutation" = rotations mixed with XOR.
.block 32
.key 128
.const ROUNDS 10
.table S    0xC 0x5 0x6 0xB 0x9 0x0 0xA 0xD 0x3 0xE 0xF 0x8 0x4 0x7 0x1 0x2
.table SINV 0x5 0xE 0xF 0x8 0xC 0x1 0x2 0xD 0xB 0x4 0x6 0x3 0x0 0x7 0x9 0xA

encrypt:
    mov r1, 0
e_round:
    mov r2, r1
    and r2, 3
    ld r3, [K + r2]
    xor r3, r1          ; round key = K[i mod 4] ^ i
    xor r0, r3          ; add round key
    sbox4 r0, S         ; substitution (8 nibbles in parallel)
    mov r4, r0          ; linear mixing: x ^= rol(x,7) ^ rol(x,19)
    rol r4, 7
    mov r5, r0
    rol r5, 19
    xor r0, r4
    xor r0, r5
    add r1, 1
    jlt r1, ROUNDS, e_round
    ld r3, [K]
    xor r0, r3          ; final whitening
    halt

; Inverting x ^ rol(x,7) ^ rol(x,19) is harder — try writing decrypt yourself!
; (Hint: the map is linear; it is invertible because the polynomial 1 + z^7 + z^19
;  is coprime with z^32 + 1 over GF(2).)
"#;

/// A 64-bit SPN that *looks* serious (key schedule, S-boxes, mixing layer, 12 rounds) but where
/// every component is affine over GF(2) — so the "Break it" attack recovers it completely.
/// Template: a 64-bit SPN in which every step (even the S-box) is affine over GF(2), so the
/// Break-it attack recovers it.
pub const LINEAR_SPN: &str = r#".name "Linear-only SPN"
; EXPERIMENTAL — educational only. A 12-round, 64-bit SPN with a key schedule,
; 4-bit S-boxes and a mixing layer. It looks complex... but EVERY step is affine
; over GF(2) (xor, rotate, not, and an affine S-box), so the whole cipher is
;     E(x) = A·x xor c      for one fixed 64×64 bit matrix A and constant c.
; Open the "Attack" view and press "Run attack": 65 chosen plaintexts recover A
; and c, and then ANY ciphertext decrypts without knowing the key.
.block 64
.key 128
.const ROUNDS 12
; S(x) = M·x xor 0xB — a bijection, but an affine one (zero non-linearity!)
.table S    0xB 0x4 0x8 0x7 0x9 0x6 0xA 0x5 0xC 0x3 0xF 0x0 0xE 0x1 0xD 0x2
.table SINV 0xB 0xD 0xF 0x9 0x1 0x7 0x5 0x3 0x2 0x4 0x6 0x0 0x8 0xE 0xC 0xA
.space RK 26            ; 2 round-key words per round + 2 whitening words

setup:                  ; rk[0..3] = K;  rk[i] = rol(rk[i-4], 3) ^ rk[i-1] ^ i
    mov r2, 0
copy:
    ld r0, [K + r2]
    st [RK + r2], r0
    add r2, 1
    jlt r2, 4, copy
    mov r2, 0           ; r2 = i - 4
ks:
    ld r0, [RK + r2]
    rol r0, 3
    ld r1, [RK + r2 + 3]
    xor r0, r1
    mov r3, r2
    add r3, 4
    xor r0, r3          ; round constant i
    st [RK + r2 + 4], r0
    add r2, 1
    jlt r2, 22, ks
    halt

encrypt:                ; r0 = left word, r1 = right word, r6 = round counter
    mov r6, 0
e_round:
    mov r7, r6
    shl r7, 1           ; r7 = 2 * round
    ld r2, [RK + r7]
    xor r0, r2          ; add round key
    ld r2, [RK + r7 + 1]
    xor r1, r2
    sbox4 r0, S         ; "substitution" (affine!)
    sbox4 r1, S
    mov r2, r0          ; mixing: R ^= rol(L, 7);  L ^= rol(R, 13)
    rol r2, 7
    xor r1, r2
    mov r2, r1
    rol r2, 13
    xor r0, r2
    rol r0, 3
    not r1
    add r6, 1
    jlt r6, ROUNDS, e_round
    ld r2, [RK + 24]    ; final whitening
    xor r0, r2
    ld r2, [RK + 25]
    xor r1, r2
    halt

decrypt:
    ld r2, [RK + 24]
    xor r0, r2
    ld r2, [RK + 25]
    xor r1, r2
    mov r6, ROUNDS
d_round:
    sub r6, 1
    not r1
    ror r0, 3
    mov r2, r1
    rol r2, 13
    xor r0, r2
    mov r2, r0
    rol r2, 7
    xor r1, r2
    sbox4 r0, SINV
    sbox4 r1, SINV
    mov r7, r6
    shl r7, 1
    ld r2, [RK + r7]
    xor r0, r2
    ld r2, [RK + r7 + 1]
    xor r1, r2
    jnz r6, d_round
    halt
"#;

/// Template: Speck64/128, a real ARX block cipher (matches the published test vector).
pub const SPECK64: &str = r#".name "Speck64/128"
; Speck (NSA, 2013): a real lightweight ARX block cipher (add-rotate-xor).
; Re-implemented here for LEARNING — run it in the emulator and compare the
; published test vector: key 1b1a1918 13121110 0b0a0908 03020100,
; plaintext 3b726574 7475432d → ciphertext 8c6fa548 454e028b.
; For real systems use AES-256-GCM (or ChaCha20-Poly1305), not this.
.block 64
.key 128
.const ROUNDS 27
.space RK 27            ; round keys
.space L 30             ; key-schedule helper words

setup:                  ; key words (l2, l1, l0, k0) = K[0..3]
    ld r0, [K + 3]
    st [RK], r0
    ld r1, [K + 2]
    st [L], r1
    ld r1, [K + 1]
    st [L + 1], r1
    ld r1, [K]
    st [L + 2], r1
    mov r2, 0
ks:                     ; l[i+3] = (k[i] + ror(l[i],8)) ^ i ;  k[i+1] = rol(k[i],3) ^ l[i+3]
    ld r1, [L + r2]
    ror r1, 8
    ld r0, [RK + r2]
    add r1, r0
    xor r1, r2
    st [L + r2 + 3], r1
    rol r0, 3
    xor r0, r1
    st [RK + r2 + 1], r0
    add r2, 1
    jlt r2, 26, ks
    halt

encrypt:                ; r0 = x, r1 = y
    mov r2, 0
e_round:
    ld r3, [RK + r2]
    ror r0, 8
    add r0, r1
    xor r0, r3
    rol r1, 3
    xor r1, r0
    add r2, 1
    jlt r2, ROUNDS, e_round
    halt

decrypt:
    mov r2, ROUNDS
d_round:
    sub r2, 1
    ld r3, [RK + r2]
    xor r1, r0
    ror r1, 3
    xor r0, r3
    sub r0, r1
    rol r0, 8
    jnz r2, d_round
    halt
"#;

/// Template: XTEA, a real legacy 64-bit block cipher.
pub const XTEA: &str = r#".name "XTEA"
; XTEA (Needham & Wheeler, 1997): a real but LEGACY 64-bit block cipher.
; Re-implemented for learning. 64-bit blocks are too small for modern use
; (birthday bound) — use AES-256-GCM instead.
.block 64
.key 128
.const DELTA 0x9E3779B9
.const SUM_END 0xC6EF3720     ; DELTA * 32 (mod 2^32)

encrypt:                ; r0 = v0, r1 = v1, r2 = sum, r3 = cycle counter
    mov r2, 0
    mov r3, 32
e_cycle:
    mov r4, r1          ; v0 += (((v1<<4) ^ (v1>>5)) + v1) ^ (sum + K[sum & 3])
    shl r4, 4
    mov r5, r1
    shr r5, 5
    xor r4, r5
    add r4, r1
    mov r5, r2
    and r5, 3
    ld r6, [K + r5]
    add r6, r2
    xor r4, r6
    add r0, r4
    add r2, DELTA
    mov r4, r0          ; v1 += (((v0<<4) ^ (v0>>5)) + v0) ^ (sum + K[(sum>>11) & 3])
    shl r4, 4
    mov r5, r0
    shr r5, 5
    xor r4, r5
    add r4, r0
    mov r5, r2
    shr r5, 11
    and r5, 3
    ld r6, [K + r5]
    add r6, r2
    xor r4, r6
    add r1, r4
    loop r3, e_cycle
    halt

decrypt:
    mov r2, SUM_END
    mov r3, 32
d_cycle:
    mov r4, r0
    shl r4, 4
    mov r5, r0
    shr r5, 5
    xor r4, r5
    add r4, r0
    mov r5, r2
    shr r5, 11
    and r5, 3
    ld r6, [K + r5]
    add r6, r2
    xor r4, r6
    sub r1, r4
    sub r2, DELTA
    mov r4, r1
    shl r4, 4
    mov r5, r1
    shr r5, 5
    xor r4, r5
    add r4, r1
    mov r5, r2
    and r5, 3
    ld r6, [K + r5]
    add r6, r2
    xor r4, r6
    sub r0, r4
    loop r3, d_cycle
    halt
"#;

/// Template: an empty skeleton to design your own cipher.
pub const BLANK: &str = r#".name "My cipher"
; EXPERIMENTAL — design your own! The block arrives in r0 (and r1, r2, r3 for
; bigger blocks); leave the ciphertext there and 'halt'. The key is at [K], [K+1], …
.block 64
.key 128

encrypt:
    halt

decrypt:
    halt
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn cipher(src: &str, key_hex: &str) -> EmuCipher {
        let p = assemble(src).unwrap_or_else(|e| panic!("assemble failed: {e:?}"));
        let k = parse_key_hex(key_hex, p.key_bits).unwrap();
        EmuCipher::new(p, &k, DEFAULT_MAX_STEPS).unwrap()
    }

    /// Reference Speck64/128 in plain Rust.
    fn speck_ref(key: [u32; 4], mut x: u32, mut y: u32) -> (u32, u32) {
        let (mut l, mut k) = (vec![key[2], key[1], key[0]], key[3]);
        for i in 0..27u32 {
            x = x.rotate_right(8).wrapping_add(y) ^ k;
            y = y.rotate_left(3) ^ x;
            let nl = k.wrapping_add(l[i as usize].rotate_right(8)) ^ i;
            l.push(nl);
            k = k.rotate_left(3) ^ nl;
        }
        (x, y)
    }

    fn xtea_ref(key: [u32; 4], mut v0: u32, mut v1: u32) -> (u32, u32) {
        let delta = 0x9E37_79B9u32;
        let mut sum = 0u32;
        for _ in 0..32 {
            v0 = v0.wrapping_add(((v1 << 4) ^ (v1 >> 5)).wrapping_add(v1) ^ sum.wrapping_add(key[(sum & 3) as usize]));
            sum = sum.wrapping_add(delta);
            v1 = v1.wrapping_add(
                ((v0 << 4) ^ (v0 >> 5)).wrapping_add(v0) ^ sum.wrapping_add(key[((sum >> 11) & 3) as usize]),
            );
        }
        (v0, v1)
    }

    #[test]
    fn speck_matches_published_vector() {
        let c = cipher(SPECK64, "1b1a1918131211100b0a090803020100");
        let ct = c.encrypt(0x3b72_6574_7475_432d).unwrap();
        assert_eq!(ct, 0x8c6f_a548_454e_028b);
        assert_eq!(c.decrypt(ct).unwrap(), Some(0x3b72_6574_7475_432d));
        let k = [0x1b1a_1918, 0x1312_1110, 0x0b0a_0908, 0x0302_0100];
        assert_eq!(speck_ref(k, 0x3b72_6574, 0x7475_432d), (0x8c6f_a548, 0x454e_028b));
    }

    #[test]
    fn xtea_matches_reference() {
        let c = cipher(XTEA, "000102030405060708090a0b0c0d0e0f");
        let k = [0x0001_0203, 0x0405_0607, 0x0809_0a0b, 0x0c0d_0e0f];
        for pt in [
            0x4142_4344_4546_4748u128,
            0,
            0xffff_ffff_ffff_ffff,
            0x0123_4567_89ab_cdef,
        ] {
            let ct = c.encrypt(pt).unwrap();
            let (a, b) = xtea_ref(k, (pt >> 32) as u32, pt as u32);
            assert_eq!(ct, ((a as u128) << 32) | b as u128);
            assert_eq!(c.decrypt(ct).unwrap(), Some(pt));
        }
    }

    #[test]
    fn all_templates_assemble_and_run() {
        for (name, key, pt, src) in TEMPLATES {
            let p = assemble(src).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            let k = parse_key_hex(key, p.key_bits).unwrap();
            let c = EmuCipher::new(p.clone(), &k, DEFAULT_MAX_STEPS).unwrap();
            let x = parse_block_hex(pt, p.block_bits).unwrap();
            let y = c.encrypt(x).unwrap();
            if let Some(back) = c.decrypt(y).unwrap() {
                assert_eq!(back, x, "{name} round trip");
            }
        }
    }

    #[test]
    fn feistel_roundtrip_and_quality() {
        let p = assemble(TOY_FEISTEL).unwrap();
        let k = parse_key_hex("0f1e2d3c4b5a69788796a5b4c3d2e1f0", 128).unwrap();
        let r = analyze(&p, &k, TestConfig::quick()).unwrap();
        assert_eq!(r.roundtrip, Some((256, 256)));
        assert!(!r.affine);
        assert!((r.avalanche_mean - 0.5).abs() < 0.05, "avalanche {}", r.avalanche_mean);
    }

    #[test]
    fn xor_cipher_is_flagged() {
        let p = assemble(XOR_ONLY).unwrap();
        let k = parse_key_hex("0f1e2d3c4b5a69788796a5b4c3d2e1f0", 128).unwrap();
        let r = analyze(&p, &k, TestConfig::quick()).unwrap();
        assert!(r.affine);
        assert!((r.avalanche_mean - 1.0 / 64.0).abs() < 1e-9);
        assert!(r.verdicts.iter().any(|v| !v.good && v.text.starts_with("AFFINE")));
    }

    #[test]
    fn spn_has_no_decrypt_but_is_nonlinear() {
        let p = assemble(TOY_SPN).unwrap();
        let k = parse_key_hex("00112233445566778899aabbccddeeff", 128).unwrap();
        let r = analyze(&p, &k, TestConfig::quick()).unwrap();
        assert_eq!(r.roundtrip, None);
        assert!(!r.affine);
        assert_eq!(r.hist.len(), 33);
    }

    #[test]
    fn assembler_reports_errors_with_lines() {
        let e = assemble("encrypt:\n  mov r0, 1\n  frob r1\n  add r99, 2\n  jmp nowhere\n").unwrap_err();
        let lines: Vec<usize> = e.iter().map(|x| x.line).collect();
        assert_eq!(lines, vec![3, 4, 5]);
        assert!(e[0].msg.contains("unknown instruction"));
        let e = assemble("mov r0, 1\nhalt").unwrap_err();
        assert!(e.iter().any(|x| x.msg.contains("encrypt")));
        let e = assemble(".block 48\nencrypt: halt").unwrap_err();
        assert!(e[0].msg.contains(".block"));
        let e = assemble(".table T 1 2 3\nencrypt: sbox8 r0, T\nhalt").unwrap_err();
        assert!(e[0].msg.contains("at least 256"));
    }

    #[test]
    fn sandbox_faults_instead_of_crashing() {
        let c = |src: &str| EmuCipher::new(assemble(src).unwrap(), &[0; 4], 10_000).unwrap();
        let err = c("encrypt:\nloop_forever: jmp loop_forever").encrypt(1).unwrap_err();
        assert!(err.contains("step limit"));
        let err = c("encrypt:\n mov r1, 5000\n ld r0, [r1]\n halt")
            .encrypt(1)
            .unwrap_err();
        assert!(err.contains("outside memory") && err.contains("line 3"));
        let err = c("encrypt:\n st [r0 + 99999], 1\n halt").encrypt(0).unwrap_err();
        assert!(err.contains("outside memory"));
        let err = c("encrypt:\n call encrypt").encrypt(0).unwrap_err();
        assert!(err.contains("stack overflow"));
        let err = c("encrypt:\n ret").encrypt(0).unwrap_err();
        assert!(err.contains("empty call stack"));
        let err = c("encrypt:\n mov r0, 1").encrypt(0).unwrap_err();
        assert!(err.contains("ran off the end") && err.contains("line 2"), "{err}");
    }

    #[test]
    fn vm_ops_and_addressing() {
        let src = ".block 128\n.data D 10 20 30\n.table T 0xC 5 6 0xB 9 0 0xA 0xD 3 0xE 0xF 8 4 7 1 2\nencrypt:\n\
                   mov r4, 1\n ld r0, [D + r4 + 1]\n mov r1, 0xF0F0F0F0\n rol r1, 4\n mov r2, 0x12345678\n sbox4 r2, T\n\
                   mov r3, 7\n sub r3, 8\n halt";
        let c = EmuCipher::new(assemble(src).unwrap(), &[0; 4], 1000).unwrap();
        let out = c.encrypt(0).unwrap();
        let w = block_to_words(out, 4);
        assert_eq!(w, vec![30, 0x0F0F_0F0F, 0x56B9_0AD3, 0xFFFF_FFFF]);
    }

    #[test]
    fn step_info_tracks_changes() {
        let p = assemble("encrypt:\n mov r0, 5\n st [100], r0\n halt").unwrap();
        let mut vm = Vm::new(&p);
        vm.start(p.encrypt, &[0, 0]);
        let s = vm.step(&p);
        assert_eq!(s.line, 2);
        assert_eq!(s.reg_changed, Some((0, 0, 5)));
        let s = vm.step(&p);
        assert_eq!(s.mem_write, Some((100, 0, 5)));
        vm.step(&p);
        assert_eq!(vm.state, VmState::Halted);
    }

    /// Random n×n matrix (bit-packed rows) from a seeded generator.
    fn random_matrix(rng: &mut Rng, n: usize) -> Vec<u128> {
        let mask = if n >= 128 { u128::MAX } else { (1u128 << n) - 1 };
        (0..n).map(|_| rng.block(u128::MAX) & mask).collect()
    }

    #[test]
    fn gf2_inverse_of_random_invertible_matrices() {
        let mut rng = Rng(1);
        for &n in &[1usize, 2, 7, 32, 64, 100, 128] {
            let mut found = 0;
            for _ in 0..40 {
                let a = random_matrix(&mut rng, n);
                let (rank, inv) = gf2_inverse(&a, n);
                if let Some(inv) = inv {
                    assert_eq!(rank, n);
                    assert_eq!(gf2_mul_mat(&a, &inv), gf2_identity(n), "A·A⁻¹ = I (n = {n})");
                    assert_eq!(gf2_mul_mat(&inv, &a), gf2_identity(n), "A⁻¹·A = I (n = {n})");
                    let x = rng.block(if n >= 128 { u128::MAX } else { (1u128 << n) - 1 });
                    assert_eq!(gf2_mul_vec(&inv, gf2_mul_vec(&a, x)), x);
                    found += 1;
                } else {
                    assert!(rank < n);
                }
            }
            // ~29% of random GF(2) matrices are invertible, so 40 tries always find some.
            assert!(found > 0, "no invertible matrix found for n = {n}");
        }
    }

    #[test]
    fn gf2_singular_matrices_and_rank() {
        // Duplicate row → rank n - 1.
        let mut a = gf2_identity(8);
        a[3] = a[5];
        assert_eq!(gf2_inverse(&a, 8), (7, None));
        assert_eq!(gf2_inverse(&[0u128; 4], 4), (0, None));
        assert_eq!(gf2_inverse(&gf2_identity(128), 128).1, Some(gf2_identity(128)));
        // Product of invertible matrices is invertible, and (AB)⁻¹ = B⁻¹A⁻¹.
        let mut rng = Rng(9);
        let mut inv = Vec::new();
        while inv.len() < 2 {
            let m = random_matrix(&mut rng, 16);
            if let (_, Some(i)) = gf2_inverse(&m, 16) {
                inv.push((m, i));
            }
        }
        let ab = gf2_mul_mat(&inv[0].0, &inv[1].0);
        assert_eq!(gf2_inverse(&ab, 16).1, Some(gf2_mul_mat(&inv[1].1, &inv[0].1)));
    }

    #[test]
    fn attack_breaks_xor_only_and_recovers_key() {
        let c = cipher(XOR_ONLY, "0f1e2d3c4b5a69788796a5b4c3d2e1f0");
        let a = break_affine(&c, 1).unwrap();
        assert!(a.affine && a.broken());
        assert_eq!(a.recovery_queries, 65);
        assert_eq!(a.rank, 64);
        assert_eq!(a.verified, ATTACK_VERIFY_BLOCKS);
        assert_eq!(a.recovered_key, Some(0x0f1e_2d3c_4b5a_6978));
        let ct = c.encrypt(0x0123_4567_89ab_cdef).unwrap();
        assert_eq!(a.decrypt(ct), Some(0x0123_4567_89ab_cdef));
    }

    #[test]
    fn attack_breaks_linear_spn_without_the_key() {
        let c = cipher(LINEAR_SPN, "00112233445566778899aabbccddeeff");
        let a = break_affine(&c, 2).unwrap();
        assert!(a.affine, "{:?}", a.steps);
        assert!(a.broken());
        assert_eq!(a.recovered_key, None, "A is not the identity");
        assert_ne!(a.matrix, gf2_identity(64));
        // Exact key-free decryption of fresh ciphertexts (agrees with the real decrypt too).
        let mut rng = Rng(77);
        for _ in 0..200 {
            let x = rng.block(c.prog.block_mask());
            let y = c.encrypt(x).unwrap();
            assert_eq!(a.predict(x), y);
            assert_eq!(a.decrypt(y), Some(x));
            assert_eq!(c.decrypt(y).unwrap(), Some(x));
        }
        // The test bench agrees it is affine.
        let r = analyze(
            &c.prog,
            &parse_key_hex("00112233445566778899aabbccddeeff", 128).unwrap(),
            TestConfig::quick(),
        )
        .unwrap();
        assert!(r.affine);
        assert_eq!(r.roundtrip, Some((256, 256)));
    }

    #[test]
    fn attack_reports_failure_on_toy_feistel() {
        let c = cipher(TOY_FEISTEL, "0f1e2d3c4b5a69788796a5b4c3d2e1f0");
        let a = break_affine(&c, 3).unwrap();
        assert!(!a.affine);
        assert!(!a.broken());
        assert!(a.verified < 5, "verified {}", a.verified);
        assert_eq!(a.decrypt(123), None);
        let last = a.steps.iter().rev().find(|s| s.ok == Some(false)).unwrap();
        assert!(last.detail.contains("NOT affine") && last.detail.contains("differential"));
    }

    #[test]
    fn casm_header_round_trip() {
        let text = write_casm(XOR_ONLY, "0x0f1e 2d3c", "0123456789abcdef");
        assert!(text.starts_with("; @key 0f1e2d3c\n; @plaintext 0123456789abcdef\n"));
        let (h, body) = parse_casm(&text);
        assert_eq!(h.key_hex.as_deref(), Some("0f1e2d3c"));
        assert_eq!(h.plaintext_hex.as_deref(), Some("0123456789abcdef"));
        assert_eq!(body, XOR_ONLY);
        // Saving again replaces (not duplicates) the header.
        let again = write_casm(&text, "ff", "");
        assert_eq!(again.matches("@key").count(), 1);
        assert!(!again.contains("@plaintext"));
        // Garbage header values are ignored; other comments are kept; it still assembles.
        let (h, body) = parse_casm("; @key zz!\n;  @plaintext 0xAB_CD\n; normal comment\nencrypt: halt\n");
        assert_eq!(h.key_hex, None);
        assert_eq!(h.plaintext_hex.as_deref(), Some("ABCD"));
        assert_eq!(body, "; normal comment\nencrypt: halt\n");
        assert!(assemble(&write_casm(&body, "1", "2")).is_ok());
        // Newline injection in the key can't create extra lines.
        assert_eq!(write_casm("encrypt: halt", "ab\nencrypt:", "").lines().count(), 2);
    }

    fn check(src: &str, key_hex: &str, id: usize) -> (bool, String) {
        let p = assemble(src).unwrap();
        let k = parse_key_hex(key_hex, p.key_bits).unwrap();
        check_challenge(id, &p, &k).unwrap()
    }

    #[test]
    fn challenge_1_fewest_rounds() {
        let key = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
        let (ok, msg) = check(TOY_FEISTEL, key, 1);
        // 8 rounds is more than the minimum, so the stock template does not pass…
        assert!(!ok, "{msg}");
        let par: u32 = msg
            .split("par for the stock F: ")
            .nth(1)
            .unwrap()
            .split(')')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert!((2..8).contains(&par), "par = {par}");
        // …but setting ROUNDS to par does.
        let (ok, msg) = check(&with_rounds(TOY_FEISTEL, par), key, 1);
        assert!(ok, "{msg}");
        let (ok, _) = check(XOR_ONLY, key, 1);
        assert!(!ok);
    }

    #[test]
    fn challenge_2_spn_decrypt() {
        let key = "00112233445566778899aabbccddeeff";
        let (ok, msg) = check(TOY_SPN, key, 2);
        assert!(!ok && msg.contains("decrypt"), "{msg}");
        // A correct solution: invert x ^ rol(x,7) ^ rol(x,19) by iterating it (the map L has
        // L^k = I for some k; we find the inverse as L^(order-1) by brute force in Rust).
        let solution = format!("{TOY_SPN}\n{}", spn_decrypt_solution());
        let (ok, msg) = check(&solution, key, 2);
        assert!(ok, "{msg}");
        let (ok, _) = check(TOY_FEISTEL, key, 2);
        assert!(!ok);
    }

    /// Build a decrypt routine for `TOY_SPN`: the linear layer `L(x) = x ^ rol(x,7) ^ rol(x,19)`
    /// is applied `order - 1` times to invert it (`L^order` = identity).
    fn spn_decrypt_solution() -> String {
        let l = |x: u32| x ^ x.rotate_left(7) ^ x.rotate_left(19);
        let mut order = 1;
        let mut x = l(1);
        while x != 1 {
            x = l(x);
            order += 1;
        }
        format!(
            "decrypt:\n    ld r3, [K]\n    xor r0, r3\n    mov r1, ROUNDS\nd_round:\n    sub r1, 1\n    mov r6, {}\n\
             inv:\n    mov r4, r0\n    rol r4, 7\n    mov r5, r0\n    rol r5, 19\n    xor r0, r4\n    xor r0, r5\n\
             \x20   loop r6, inv\n    sbox4 r0, SINV\n    mov r2, r1\n    and r2, 3\n    ld r3, [K + r2]\n\
             \x20   xor r3, r1\n    xor r0, r3\n    jnz r1, d_round\n    halt\n",
            order - 1
        )
    }

    #[test]
    fn challenge_3_and_4_attack_based() {
        let (ok, msg) = check(LINEAR_SPN, "00112233445566778899aabbccddeeff", 3);
        assert!(ok, "{msg}");
        let (ok, msg) = check(XOR_ONLY, "0f1e2d3c4b5a69788796a5b4c3d2e1f0", 3);
        assert!(!ok && msg.contains("identity"), "{msg}");
        let (ok, _) = check(TOY_FEISTEL, "0f1e2d3c4b5a69788796a5b4c3d2e1f0", 3);
        assert!(!ok);
        let (ok, msg) = check(LINEAR_SPN, "00112233445566778899aabbccddeeff", 4);
        assert!(!ok && msg.contains("affine"), "{msg}");
        // The stock Speck passes every test but is not the user's own design.
        let (ok, msg) = check(SPECK64, "1b1a1918131211100b0a090803020100", 4);
        assert!(!ok && msg.contains("not your own design"), "{msg}");
        // A modified Speck (one round fewer) is a different program and passes.
        let own = SPECK64.replace(".const ROUNDS 27", ".const ROUNDS 26");
        let (ok, msg) = check(&own, "1b1a1918131211100b0a090803020100", 4);
        assert!(ok, "{msg}");
        let p = assemble(XOR_ONLY).unwrap();
        assert!(check_challenge(99, &p, &[0; 4]).is_err());
        assert_eq!(CHALLENGES.len(), 5);
    }

    #[test]
    fn hex_parsing() {
        assert_eq!(parse_key_hex("ff", 64).unwrap(), vec![0, 0xff]);
        assert!(parse_key_hex("zz", 64).is_err());
        assert!(parse_key_hex(&"f".repeat(17), 64).is_err());
        assert_eq!(parse_block_hex("0x10", 32).unwrap(), 16);
        assert_eq!(format_block(0xab, 32), "000000ab");
        assert_eq!(
            words_to_block(&block_to_words(0x1122_3344_5566_7788, 2)),
            0x1122_3344_5566_7788
        );
    }

    #[test]
    fn ai_distinguisher_beats_weak_ciphers_not_strong_ones() {
        let quick = MlConfig {
            train: 4_000,
            test: 2_000,
            epochs: 4,
            delta_bit: 0,
            seed: 7,
        };
        let key = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
        // XOR-only: the output difference is always exactly Δ → perfect distinguisher.
        let r = ml_distinguisher(&cipher(XOR_ONLY, key), quick).unwrap();
        assert!(r.test_accuracy > 0.99 && r.distinguishes, "{}", r.verdict());
        // Feistel with only 2 rounds leaks biased difference bits.
        let weak = TOY_FEISTEL.replace(".const ROUNDS 8", ".const ROUNDS 2");
        let r = ml_distinguisher(&cipher(&weak, key), quick).unwrap();
        assert!(
            r.distinguishes,
            "2-round Feistel should be distinguishable: {}",
            r.verdict()
        );
        // Full Speck64/128 (27 rounds): the simple model must not beat chance.
        let r = ml_distinguisher(&cipher(SPECK64, "1b1a1918131211100b0a090803020100"), quick).unwrap();
        assert!(
            !r.distinguishes,
            "Speck should resist this simple model: {}",
            r.verdict()
        );
        assert!((r.test_accuracy - 0.5).abs() < 0.05);
        assert_eq!(r.queries, 2 * (4_000 + 2_000));
        assert_eq!(r.weights.len(), 64);
        // Bad settings are errors, not panics.
        assert!(ml_distinguisher(&cipher(SPECK64, "00"), MlConfig { delta_bit: 64, ..quick }).is_err());
        assert!(ml_distinguisher(&cipher(SPECK64, "00"), MlConfig { train: 10, ..quick }).is_err());
    }

    #[test]
    fn stock_templates_are_recognised() {
        assert_eq!(stock_design(&assemble(SPECK64).unwrap()), Some("Speck64/128"));
        assert_eq!(stock_design(&assemble(XTEA).unwrap()), Some("XTEA"));
        // Renaming and re-commenting does not make it your own design…
        let renamed = SPECK64
            .replace(".name \"Speck64/128\"", ".name \"Totally mine\"")
            .replace("; round keys", "; my round keys");
        assert_eq!(stock_design(&assemble(&renamed).unwrap()), Some("Speck64/128"));
        // …changing the algorithm does.
        let changed = SPECK64.replace(".const ROUNDS 27", ".const ROUNDS 26");
        assert_eq!(stock_design(&assemble(&changed).unwrap()), None);
        assert_eq!(stock_design(&assemble(TOY_FEISTEL).unwrap()), None);
        let (ok, msg) = check(XTEA, "000102030405060708090a0b0c0d0e0f", 5);
        assert!(!ok && msg.contains("not your own design"), "{msg}");
    }

    #[test]
    fn instruction_cost_matches_the_test_bench() {
        let key = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
        let c = cipher(TOY_FEISTEL, key);
        let cost = instruction_cost(&c, 16, 1).unwrap();
        // The Toy Feistel runs the same instructions for every block.
        let r = analyze(&c.prog, &parse_key_hex(key, 128).unwrap(), TestConfig::quick()).unwrap();
        assert!((cost - r.avg_steps).abs() < 1e-9, "{cost} vs {}", r.avg_steps);
        assert!(cost > 50.0);
        assert!(instruction_cost(&c, 0, 1).is_err());
        assert_eq!(beat_the_ai_deltas(64), [0, 32, 63]);
        assert_eq!(beat_the_ai_deltas(32), [0, 16, 31]);
    }

    #[test]
    fn challenge_5_beat_the_ai() {
        let key = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
        let t = std::time::Instant::now();
        let (ok, msg) = check(TOY_FEISTEL, key, 5);
        eprintln!("challenge 5 on 8-round Toy Feistel: {:?} — {msg}", t.elapsed());
        assert!(ok, "{msg}");
        for d in ["Δ = bit 0", "Δ = bit 32", "Δ = bit 63", "instructions per block"] {
            assert!(msg.contains(d), "missing {d}: {msg}");
        }
        let weak = TOY_FEISTEL.replace(".const ROUNDS 8", ".const ROUNDS 2");
        let (ok, msg) = check(&weak, key, 5);
        assert!(!ok && msg.contains("AI wins"), "{msg}");
        let (ok, msg) = check(SPECK64, "1b1a1918131211100b0a090803020100", 5);
        assert!(!ok && msg.contains("not your own design"), "{msg}");
        // Affine → Break-it wins; no decrypt → not a usable cipher.
        let (ok, msg) = check(XOR_ONLY, key, 5);
        assert!(!ok && msg.contains("affine"), "{msg}");
        let (ok, msg) = check(TOY_SPN, "00112233445566778899aabbccddeeff", 5);
        assert!(!ok && msg.contains("no 'decrypt:'"), "{msg}");
    }

    #[test]
    fn design_report_has_every_section() {
        let key = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
        let c = cipher(TOY_FEISTEL, key);
        let k = parse_key_hex(key, 128).unwrap();
        let none: Vec<Option<Result<(bool, String), String>>> = Vec::new();
        let base = DesignReportInput {
            prog: &c.prog,
            source: TOY_FEISTEL,
            key_hex: key,
            pt_hex: "0123456789abcdef",
            bench: None,
            attack: None,
            ai: None,
            challenges: &none,
        };
        // Nothing run yet: every result section says so, but the design itself is complete.
        let md = design_report(&base);
        for s in [
            "# Toy Feistel — a CryptoLab cipher design",
            "EXPERIMENTAL — educational only, not for production",
            "| Block size | 64 bits |",
            "| Key size | 128 bits |",
            "Instruction cost per block",
            "```asm\n; @key 0f1e2d3c4b5a69788796a5b4c3d2e1f0\n; @plaintext 0123456789abcdef\n.name \"Toy Feistel\"",
            "## Test bench\n\nNot run.",
            "## Break-it (affine-recovery attack)\n\nNot run.",
            "## AI attack (machine-learning distinguisher)\n\nNot run.",
            "| 5 | Beat the AI | not run |",
            "Can you break it? Reply with your attack.",
        ] {
            assert!(md.contains(s), "missing {s:?} in:\n{md}");
        }
        // With results.
        let bench = analyze(&c.prog, &k, TestConfig::quick()).unwrap();
        let attack = break_affine(&c, 1).unwrap();
        let ai = ml_distinguisher(
            &c,
            MlConfig {
                train: 400,
                test: 200,
                epochs: 1,
                ..MlConfig::default()
            },
        )
        .unwrap();
        let ch = vec![None, None, None, Some(Ok((true, "a | b".to_string())))];
        let md = design_report(&DesignReportInput {
            bench: Some(&bench),
            attack: Some(&attack),
            ai: Some(&ai),
            challenges: &ch,
            ..base
        });
        for s in [
            "| Test | p-value | Result |",
            "Plaintext avalanche",
            "✔ Attack failed — not affine",
            "| Input difference Δ | bit 0 (0x1) |",
            "| z-score (> 5 = real weakness) |",
            "| Top output bits | bit ",
            "| 4 | Unbreakable (by this attack) | ✔ passed — a \\| b |",
        ] {
            assert!(md.contains(s), "missing {s:?} in:\n{md}");
        }
        let cost = format!("| Instruction cost per block | {:.0} ", bench.avg_steps);
        assert!(md.contains(&cost), "{md}");
        // Source containing backticks gets a longer fence.
        assert_eq!(code_fence("a ``` b"), "````");
        assert_eq!(code_fence("plain"), "```");
        // A bad key doesn't panic: the cost is reported as n/a.
        let md = design_report(&DesignReportInput { key_hex: "zz", ..base });
        assert!(md.contains("| Instruction cost per block | n/a"), "{md}");
    }

    #[test]
    fn hand_built_sbox_out_of_range_faults_instead_of_panicking() {
        // Regression: a hand-built `Program` (the fields are public) whose S-box table runs
        // past the end of memory used to index out of bounds, or overflow `base + byte`.
        let src = ".block 32\n.key 32\nencrypt:\n    nop\n    halt\n";
        let near_end = (MEM_WORDS - 10) as u32;
        let cases = [
            (Op::Sbox8(0, near_end), 0xffff_ffff),
            (Op::Sbox8(0, u32::MAX), 0), // base + 0 = u32::MAX: no overflow panic, just a fault
            (Op::Sbox4(0, near_end), 0xffff_ffff),
        ];
        for (op, x) in cases {
            let mut p = assemble(src).unwrap();
            p.instrs[0].op = op;
            let mut vm = Vm::new(&p);
            vm.start(p.encrypt, &[x]);
            let err = vm.run(&p, 100).unwrap_err();
            assert!(err.contains("outside memory") && err.starts_with("line 4:"), "{err}");
            assert!(matches!(vm.state, VmState::Fault(_)));
        }
    }

    #[test]
    fn hex_input_accepts_upper_case_prefix_and_rejects_signs() {
        assert_eq!(parse_key_hex("0XFF", 64).unwrap(), vec![0, 0xff]);
        assert_eq!(parse_block_hex("0XaB_cd", 32).unwrap(), 0xabcd);
        assert_eq!(parse_block_hex(" 12 34 ", 32).unwrap(), 0x1234);
        assert!(parse_block_hex("+1", 32).is_err());
        assert!(parse_block_hex("", 32).is_err());
        assert!(parse_block_hex("123456789", 32).is_err());
    }
}
