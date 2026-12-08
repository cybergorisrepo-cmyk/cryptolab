//! Property-based "fuzz" tests for every parser that takes user input, plus math properties.
//!
//! These run on stable Rust with [`proptest`]: it generates hundreds of random inputs per test,
//! and if one fails it *shrinks* it to a minimal failing input and prints it.
//!
//! Two kinds of inputs are used for the parsers:
//! * completely arbitrary strings (finds crashes in the lexer / tokenizer), and
//! * structured, *almost valid* programs built from the real grammar (reaches the deeper
//!   evaluator / assembler / VM code that random noise rarely gets to).
//!
//! The contract under test is simple: user input may produce an `Err`, never a panic.
//! Emulator programs may *fault* (that is the sandbox doing its job), never panic.

use cryptolab_core::{emu, notebook, nt, toy};
use num_bigint::{BigInt, BigUint};
use num_integer::Integer;
use num_traits::{One, ToPrimitive, Zero};
use proptest::prelude::*;

/// Number of random cases for the parser tests (each case is cheap).
const PARSER_CASES: u32 = 512;
/// Number of random cases for the heavier math / VM tests.
const MATH_CASES: u32 = 256;
/// Step budget for fuzzed emulator programs: small, so infinite loops end quickly as faults.
const FUZZ_STEPS: u64 = 2_000;

fn parser_config() -> ProptestConfig {
    ProptestConfig {
        cases: PARSER_CASES,
        // Don't write `proptest-regressions/` files into the source tree from CI.
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

fn math_config() -> ProptestConfig {
    ProptestConfig {
        cases: MATH_CASES,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

// ---------------------------------------------------------------------------------------------
// Generators for structured, near-valid inputs
// ---------------------------------------------------------------------------------------------

/// Small numbers (including edge cases like 0, -1 and hex/binary literals) as notebook source.
fn nb_number() -> impl Strategy<Value = String> {
    prop_oneof![
        (-3i64..300).prop_map(|n| n.to_string()),
        Just("0".to_string()),
        Just("1".to_string()),
        Just("97".to_string()),
        Just("0xff".to_string()),
        Just("0b1011".to_string()),
        Just("0x".to_string()),
        Just("1_000".to_string()),
        Just("65537".to_string()),
    ]
}

/// Notebook function names (the real ones, plus a typo) — arguments are kept small so expensive
/// functions such as `rsa`, `factorial` or `randprime` stay fast.
const NB_FUNCS: &[&str] = &[
    "modpow",
    "mod",
    "modinv",
    "gcd",
    "lcm",
    "egcd",
    "isprime",
    "nextprime",
    "prevprime",
    "randprime",
    "primes",
    "factor",
    "phi",
    "order",
    "primroot",
    "crt",
    "dlog",
    "isqrt",
    "bits",
    "abs",
    "min",
    "max",
    "sum",
    "len",
    "range",
    "hex",
    "bin",
    "text2int",
    "int2text",
    "factorial",
    "rsa",
    "nosuchfn",
];

const NB_OPS: &[&str] = &[
    "+", "-", "*", "/", "%", "^", "**", "==", "!=", "<", ">", "<=", ">=", "&&", "||",
];

/// A recursive generator of notebook expressions built from the real grammar.
fn nb_expr() -> impl Strategy<Value = String> {
    let leaf = prop_oneof![
        nb_number(),
        prop::sample::select(vec!["x", "y", "ans", "undefined_var"]).prop_map(str::to_string),
        Just("\"hi\"".to_string()),
        Just("'abc'".to_string()),
    ];
    leaf.prop_recursive(4, 24, 4, |inner| {
        prop_oneof![
            (inner.clone(), prop::sample::select(NB_OPS), inner.clone()).prop_map(|(a, op, b)| format!("{a} {op} {b}")),
            inner.clone().prop_map(|a| format!("-{a}")),
            inner.clone().prop_map(|a| format!("!{a}")),
            inner.clone().prop_map(|a| format!("({a})")),
            (
                prop::sample::select(NB_FUNCS),
                prop::collection::vec(inner.clone(), 0..4)
            )
                .prop_map(|(f, args)| format!("{f}({})", args.join(", "))),
            prop::collection::vec(inner.clone(), 0..4).prop_map(|items| format!("[{}]", items.join(", "))),
            (inner.clone(), inner).prop_map(|(a, i)| format!("{a}[{i}]")),
        ]
    })
}

/// A notebook line: an expression, an assignment, or a command — sometimes truncated.
fn nb_line() -> impl Strategy<Value = String> {
    let line = prop_oneof![
        4 => nb_expr(),
        2 => (prop::sample::select(vec!["x", "y", "z1", "_t"]), nb_expr()).prop_map(|(v, e)| format!("{v} = {e}")),
        1 => prop::sample::select(vec!["help", "clear", "vars", "who", "whos", "help()", "clear()"]).prop_map(str::to_string),
        1 => nb_expr().prop_map(|e| format!("{e} # a comment")),
    ];
    // Truncate at a random char boundary to produce unbalanced brackets / dangling operators.
    (line, any::<prop::sample::Index>(), any::<bool>()).prop_map(|(s, cut, truncate)| {
        if !truncate || s.is_empty() {
            return s;
        }
        let bounds: Vec<usize> = s.char_indices().map(|(i, _)| i).collect();
        s[..bounds[cut.index(bounds.len())]].to_string()
    })
}

/// One plausible emulator assembly line.
fn asm_line() -> impl Strategy<Value = String> {
    let reg = (0u8..18).prop_map(|r| format!("r{r}")); // r16/r17 are invalid on purpose
    let imm = prop_oneof![
        (0u32..64).prop_map(|v| v.to_string()),
        any::<u32>().prop_map(|v| format!("0x{v:x}")),
        Just("-1".to_string()),
        Just("99999999999".to_string()),
        Just("TBL".to_string()),
        Just("ROUNDS".to_string()),
    ];
    let src = prop_oneof![reg.clone(), imm.clone()];
    let label = prop::sample::select(vec!["encrypt", "decrypt", "setup", "loop1", "done", "missing"]);
    let addr_term = prop_oneof![
        Just("K".to_string()),
        Just("TBL".to_string()),
        Just("BUF".to_string()),
        reg.clone(),
        (0u32..2000).prop_map(|v| v.to_string()),
    ];
    let addr = prop::collection::vec(addr_term, 1..4).prop_map(|t| format!("[{}]", t.join(" + ")));
    let alu = prop::sample::select(vec![
        "mov", "add", "sub", "mul", "xor", "and", "or", "shl", "shr", "rol", "ror",
    ]);
    let jcc = prop::sample::select(vec!["jeq", "jlt"]);
    prop_oneof![
        3 => (alu, reg.clone(), src.clone()).prop_map(|(op, d, s)| format!("    {op} {d}, {s}")),
        1 => reg.clone().prop_map(|r| format!("    not {r}")),
        1 => (reg.clone(), reg.clone()).prop_map(|(a, b)| format!("    swap {a}, {b}")),
        1 => (reg.clone(), addr.clone()).prop_map(|(r, a)| format!("    ld {r}, {a}")),
        1 => (addr, src.clone()).prop_map(|(a, s)| format!("    st {a}, {s}")),
        1 => (prop::sample::select(vec!["sbox8", "sbox4"]), reg.clone())
            .prop_map(|(op, r)| format!("    {op} {r}, TBL")),
        1 => label.clone().prop_map(|l| format!("    jmp {l}")),
        1 => (prop::sample::select(vec!["jz", "jnz", "loop"]), reg.clone(), label.clone())
            .prop_map(|(op, r, l)| format!("    {op} {r}, {l}")),
        1 => (jcc, reg, src, label.clone()).prop_map(|(op, r, s, l)| format!("    {op} {r}, {s}, {l}")),
        1 => label.clone().prop_map(|l| format!("    call {l}")),
        1 => prop::sample::select(vec!["    ret", "    halt", "    nop", "    bogus r1"]).prop_map(str::to_string),
        1 => label.prop_map(|l| format!("{l}:")),
        1 => prop::sample::select(vec![
            ".block 32", ".block 64", ".block 128", ".block 7", ".key 64", ".key 256", ".key 0",
            ".const ROUNDS 8", ".data BUF 1 2 3", ".space BUF 4000", ".space BIG 999999",
            ".table TBL 0 1 2", ".name \"x\"", ".name", ".unknown",
        ])
        .prop_map(str::to_string),
    ]
}

/// A near-valid emulator program: header + a 256-entry table + random lines + both entries.
fn asm_program() -> impl Strategy<Value = String> {
    (
        prop::sample::select(vec![32usize, 64, 128]),
        prop::collection::vec(asm_line(), 0..24),
        prop::collection::vec(asm_line(), 0..12),
    )
        .prop_map(|(bits, enc, dec)| {
            let table: Vec<String> = (0..256).map(|i| ((i * 7 + 3) % 256).to_string()).collect();
            format!(
                ".block {bits}\n.key 128\n.const ROUNDS 4\n.table TBL {}\n.space BUF 8\n\
                 encrypt:\n{}\n    halt\ndecrypt:\n{}\n    halt\n",
                table.join(" "),
                enc.join("\n"),
                dec.join("\n"),
            )
        })
}

/// A real template with random lines deleted, duplicated or swapped.
fn mutated_template() -> impl Strategy<Value = String> {
    (
        prop::sample::select(emu::TEMPLATES.iter().map(|t| t.3).collect::<Vec<_>>()),
        prop::collection::vec((any::<prop::sample::Index>(), 0u8..3), 0..6),
    )
        .prop_map(|(src, edits)| {
            let mut lines: Vec<String> = src.lines().map(str::to_string).collect();
            for (idx, kind) in edits {
                if lines.is_empty() {
                    break;
                }
                let i = idx.index(lines.len());
                match kind {
                    0 => {
                        lines.remove(i);
                    }
                    1 => {
                        let l = lines[i].clone();
                        lines.insert(i, l);
                    }
                    _ => {
                        let j = (i + 1) % lines.len();
                        lines.swap(i, j);
                    }
                }
            }
            lines.join("\n")
        })
}

/// Assemble `src`; if it assembles, run every entry point under a small step budget.
/// Faults (`Err`) are fine — only a panic fails the test.
fn assemble_and_run(src: &str, key: &[u32], block: u128) {
    let Ok(prog) = emu::assemble(src) else {
        return;
    };
    let mut vm = emu::Vm::new(&prog);
    vm.load_key(key);
    if let Some(s) = prog.setup {
        vm.start(s, &[]);
        let _ = vm.run(&prog, FUZZ_STEPS);
    }
    let n = prog.block_words();
    let words = emu::block_to_words(block & prog.block_mask(), n);
    for entry in [Some(prog.encrypt), prog.decrypt].into_iter().flatten() {
        vm.start(entry, &words);
        let _ = vm.run(&prog, FUZZ_STEPS);
    }
    // The block-cipher wrapper must not panic either.
    if let Ok(c) = emu::EmuCipher::new(prog, key, FUZZ_STEPS) {
        let _ = c.encrypt(block);
        let _ = c.decrypt(block);
    }
}

// ---------------------------------------------------------------------------------------------
// Parser fuzzing: never panic
// ---------------------------------------------------------------------------------------------

proptest! {
    #![proptest_config(parser_config())]

    #[test]
    fn notebook_eval_line_never_panics_on_arbitrary_text(s in any::<String>()) {
        let mut env = notebook::Env::new();
        let _ = env.eval_line(&s);
    }

    #[test]
    fn notebook_eval_line_never_panics_on_ascii_soup(s in "[ -~]{0,64}") {
        // Printable ASCII hits the lexer's operators/brackets far more often than any::<String>.
        let mut env = notebook::Env::new();
        let _ = env.eval_line(&s);
    }

    #[test]
    fn notebook_run_never_panics_on_structured_sessions(lines in prop::collection::vec(nb_line(), 1..8)) {
        // A whole session: variables set by earlier lines are used by later ones.
        let mut nb = notebook::Notebook::default();
        for l in &lines {
            nb.run(l);
        }
    }

    #[test]
    fn notebook_run_never_panics_on_arbitrary_text(lines in prop::collection::vec(any::<String>(), 1..4)) {
        let mut nb = notebook::Notebook::default();
        for l in &lines {
            nb.run(l);
        }
    }

    #[test]
    fn emu_assemble_never_panics_on_arbitrary_text(s in any::<String>()) {
        let _ = emu::assemble(&s);
    }

    #[test]
    fn emu_assemble_never_panics_on_line_soup(lines in prop::collection::vec("[ -~]{0,40}", 0..16)) {
        let _ = emu::assemble(&lines.join("\n"));
    }

    #[test]
    fn emu_structured_programs_never_panic(
        src in asm_program(),
        key in prop::collection::vec(any::<u32>(), 0..8),
        block in any::<u128>(),
    ) {
        assemble_and_run(&src, &key, block);
    }

    #[test]
    fn emu_mutated_templates_never_panic(src in mutated_template(), block in any::<u128>()) {
        assemble_and_run(&src, &[0x0f1e_2d3c, 0x4b5a_6978, 0x8796_a5b4, 0xc3d2_e1f0], block);
    }

    #[test]
    fn emu_parse_key_hex_never_panics(s in any::<String>(), bits in 0usize..300) {
        let _ = emu::parse_key_hex(&s, bits);
    }

    #[test]
    fn emu_parse_key_hex_hexish_never_panics(s in "(0x)?[0-9a-fA-F_ ]{0,70}", bits in prop::sample::select(vec![32usize, 64, 96, 128, 192, 256])) {
        if let Ok(words) = emu::parse_key_hex(&s, bits) {
            prop_assert_eq!(words.len(), bits / 32);
        }
    }

    #[test]
    fn emu_parse_block_hex_never_panics(s in any::<String>(), bits in 0usize..300) {
        let _ = emu::parse_block_hex(&s, bits);
    }

    #[test]
    fn emu_parse_block_hex_round_trips(x in any::<u128>(), bits in prop::sample::select(vec![32usize, 64, 128])) {
        let mask = if bits == 128 { u128::MAX } else { (1u128 << bits) - 1 };
        let x = x & mask;
        let text = emu::format_block(x, bits);
        prop_assert_eq!(emu::parse_block_hex(&text, bits), Ok(x));
    }

    #[test]
    fn nt_parse_biguint_never_panics(s in any::<String>()) {
        let _ = nt::parse_biguint(&s);
    }

    #[test]
    fn nt_parse_bigint_never_panics(s in any::<String>()) {
        let _ = nt::parse_bigint(&s);
    }

    #[test]
    fn nt_parsers_never_panic_on_numberish(s in "[-+ ]{0,2}(0[xXbBoO])?[0-9a-fA-F_ ]{0,40}") {
        let _ = nt::parse_biguint(&s);
        let _ = nt::parse_bigint(&s);
    }

    #[test]
    fn nt_parse_round_trips_decimal(n in any::<u128>(), neg in any::<bool>()) {
        prop_assert_eq!(nt::parse_biguint(&n.to_string()), Ok(BigUint::from(n)));
        let v = if neg { -BigInt::from(n) } else { BigInt::from(n) };
        prop_assert_eq!(nt::parse_bigint(&v.to_string()), Ok(v));
    }
}

// Deep nesting: the notebook parser is recursive and capped at `notebook::MAX_NESTING` levels.
// A deep-but-reasonable expression (100 levels) must still evaluate normally.
#[test]
fn notebook_deep_nesting_is_handled() {
    let mut env = notebook::Env::new();
    let depth = 100;
    let src = format!("{}1{}", "(".repeat(depth), ")".repeat(depth));
    assert_eq!(
        env.eval_line(&src).ok().flatten().map(|v| v.to_string()),
        Some("1".to_string())
    );
    let src = format!("{}1", "-".repeat(depth));
    assert!(env.eval_line(&src).is_ok());
    let src = format!("{}1", "[".repeat(depth));
    assert!(env.eval_line(&src).is_err());
}

// Regression test for a bug this fuzz suite found: the notebook parser used to recurse once per
// nesting level with no limit, so ~500 nested `(`, `-`, `[` or `^` overflowed the stack and ABORTED
// the process (a stack overflow is not a catchable panic). The parser now stops at
// `notebook::MAX_NESTING` levels with a normal error.
#[test]
fn notebook_very_deep_nesting_is_rejected_not_a_crash() {
    let mut env = notebook::Env::new();
    let depth = 10_000;
    // Just past the limit is also rejected cleanly.
    let just_over = notebook::MAX_NESTING + 1;
    let msg = env
        .eval_line(&format!("{}1{}", "(".repeat(just_over), ")".repeat(just_over)))
        .unwrap_err();
    assert!(msg.contains("nested too deeply"), "{msg}");
    for src in [
        format!("{}1{}", "(".repeat(depth), ")".repeat(depth)),
        format!("{}1", "-".repeat(depth)),
        format!("{}1{}", "[".repeat(depth), "]".repeat(depth)),
        format!("2{}", "^2".repeat(depth)),
    ] {
        assert!(env.eval_line(&src).is_err());
    }
}

// ---------------------------------------------------------------------------------------------
// Math properties
// ---------------------------------------------------------------------------------------------

/// Naive repeated multiplication, the reference for `modpow`.
fn naive_modpow(b: u64, e: u64, m: u64) -> u64 {
    if m == 1 {
        return 0;
    }
    let mut r: u128 = 1;
    for _ in 0..e {
        r = r * b as u128 % m as u128;
    }
    r as u64
}

/// Small primes for the RSA round-trip test (both > 2 so φ is even and e = 3/5/17/… may work).
fn small_prime() -> impl Strategy<Value = u64> {
    (11u64..5000).prop_map(|n| nt::next_prime(&BigUint::from(n)).to_u64().unwrap_or(5003))
}

proptest! {
    #![proptest_config(math_config())]

    #[test]
    fn egcd_satisfies_bezout(a in any::<i64>(), b in any::<i64>()) {
        let (a, b) = (BigInt::from(a), BigInt::from(b));
        let r = nt::egcd(&a, &b);
        // Bézout identity: a·x + b·y = g, and g really is the (non-negative) gcd.
        prop_assert_eq!(&a * &r.x + &b * &r.y, r.g.clone());
        prop_assert_eq!(r.g, a.gcd(&b));
    }

    #[test]
    fn mod_inverse_is_correct(a in 0u64..1_000_000, m in 1u64..1_000_000) {
        let (ab, mb) = (BigUint::from(a), BigUint::from(m));
        match nt::mod_inverse(&ab, &mb) {
            Some(inv) => {
                prop_assert!(inv < mb);
                prop_assert_eq!((&ab * &inv) % &mb, BigUint::one() % &mb);
            }
            // No inverse exactly when gcd(a, m) ≠ 1 (m = 1 is the degenerate case: 0 is an inverse).
            None => prop_assert!(!a.gcd(&m).is_one() || m == 1),
        }
    }

    #[test]
    fn modpow_matches_naive(b in 0u64..1000, e in 0u64..200, m in 1u64..10_000) {
        let (r, _steps) = nt::modpow_steps(&BigUint::from(b), &BigUint::from(e), &BigUint::from(m));
        prop_assert_eq!(r, BigUint::from(naive_modpow(b, e, m)));
    }

    #[test]
    fn rsa_toy_round_trips(p in small_prime(), q in small_prime(), m_seed in any::<u64>()) {
        prop_assume!(p != q);
        let (pb, qb) = (BigUint::from(p), BigUint::from(q));
        let phi = (&pb - 1u32) * (&qb - 1u32);
        // First e from the usual list that is coprime to φ.
        let e = [65537u32, 257, 17, 5, 3]
            .into_iter()
            .map(BigUint::from)
            .find(|e| *e < phi && e.gcd(&phi).is_one());
        prop_assume!(e.is_some());
        let Some(e) = e else { return Ok(()) };
        let key = toy::RsaToy::from_primes(&pb, &qb, &e).map_err(TestCaseError::fail)?;
        let m = BigUint::from(m_seed) % &key.n;
        let c = key.encrypt(&m).map_err(TestCaseError::fail)?;
        prop_assert_eq!(key.decrypt(&c), m.clone());
        prop_assert_eq!(key.decrypt_crt(&c).0, m.clone());
        let s = key.sign(&m);
        prop_assert!(key.verify(&m, &s));
    }

    #[test]
    fn crt_solution_satisfies_every_congruence(
        system in prop::collection::vec((any::<i32>(), 1i64..10_000), 1..5)
    ) {
        let residues: Vec<BigInt> = system.iter().map(|(r, _)| BigInt::from(*r)).collect();
        let moduli: Vec<BigInt> = system.iter().map(|(_, m)| BigInt::from(*m)).collect();
        match nt::crt(&residues, &moduli) {
            Ok((x, big_m)) => {
                prop_assert!(!x.is_negative_or_too_big(&big_m));
                for (r, m) in residues.iter().zip(&moduli) {
                    prop_assert_eq!(nt::modulo(&x, m), nt::modulo(r, m));
                }
                // M is the lcm of all moduli.
                let lcm = moduli.iter().fold(BigInt::one(), |acc, m| acc.lcm(m));
                prop_assert_eq!(big_m, lcm);
            }
            // An error is only allowed when some pair of congruences is incompatible.
            Err(_) => {
                let compatible = residues.iter().zip(&moduli).enumerate().all(|(i, (ri, mi))| {
                    residues.iter().zip(&moduli).skip(i + 1).all(|(rj, mj)| {
                        ((ri - rj) % mi.gcd(mj)).is_zero()
                    })
                });
                prop_assert!(!compatible, "crt failed on a solvable system");
            }
        }
    }

    #[test]
    fn crt_coprime_moduli_always_solvable(a in any::<u32>(), b in any::<u32>()) {
        // 7, 11, 13 are pairwise coprime ⇒ a unique solution mod 1001 always exists.
        let r = [BigInt::from(a), BigInt::from(b), BigInt::from(a ^ b)];
        let m = [BigInt::from(7), BigInt::from(11), BigInt::from(13)];
        let (x, big_m) = nt::crt(&r, &m).map_err(TestCaseError::fail)?;
        prop_assert_eq!(big_m, BigInt::from(1001));
        for (ri, mi) in r.iter().zip(&m) {
            prop_assert_eq!(nt::modulo(&x, mi), nt::modulo(ri, mi));
        }
    }

    #[test]
    fn emu_block_words_round_trip(x in any::<u128>(), n in 1usize..=4) {
        let mask = if n == 4 { u128::MAX } else { (1u128 << (32 * n)) - 1 };
        let x = x & mask;
        let words = emu::block_to_words(x, n);
        prop_assert_eq!(words.len(), n);
        prop_assert_eq!(emu::words_to_block(&words), x);
    }
}

/// Small helper so the CRT test reads naturally: is `x` outside `0..m`?
trait RangeCheck {
    fn is_negative_or_too_big(&self, m: &BigInt) -> bool;
}

impl RangeCheck for BigInt {
    fn is_negative_or_too_big(&self, m: &BigInt) -> bool {
        self < &BigInt::zero() || self >= m
    }
}
