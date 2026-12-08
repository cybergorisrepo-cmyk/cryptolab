//! MATLAB-style scratchpad: a tiny expression language over big integers.
//!
//! ```text
//! >> p = nextprime(10^20); q = nextprime(p)
//! >> n = p*q
//! >> modpow(5, 117, 19)
//! >> egcd(240, 46)          # → [2, -9, 47]
//! ```

use crate::nt;
use num_bigint::{BigInt, BigUint};
use num_integer::Integer;
use num_traits::{One, Signed, ToPrimitive, Zero};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Int(BigInt),
    Bool(bool),
    Str(String),
    List(Vec<Value>),
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Int(i) => write!(f, "{i}"),
            Value::Bool(b) => write!(f, "{b}"),
            Value::Str(s) => write!(f, "\"{s}\""),
            Value::List(v) => {
                write!(f, "[")?;
                for (i, x) in v.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{x}")?;
                }
                write!(f, "]")
            }
        }
    }
}

impl Value {
    fn int(&self) -> Result<&BigInt, String> {
        match self {
            Value::Int(i) => Ok(i),
            Value::Bool(_) => Err("expected integer, got boolean".into()),
            Value::Str(_) => Err("expected integer, got string".into()),
            Value::List(_) => Err("expected integer, got list".into()),
        }
    }
    fn uint(&self) -> Result<BigUint, String> {
        nt::to_nonneg(self.int()?)
    }
    fn truthy(&self) -> bool {
        match self {
            Value::Int(i) => !i.is_zero(),
            Value::Bool(b) => *b,
            Value::Str(s) => !s.is_empty(),
            Value::List(v) => !v.is_empty(),
        }
    }
    fn kind(&self) -> &'static str {
        match self {
            Value::Int(_) => "integer",
            Value::Bool(_) => "boolean",
            Value::Str(_) => "string",
            Value::List(_) => "list",
        }
    }
}

fn vi(i: impl Into<BigInt>) -> Value {
    Value::Int(i.into())
}
fn vu(u: BigUint) -> Value {
    Value::Int(BigInt::from(u))
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Num(BigInt),
    Ident(String),
    Str(String),
    Op(&'static str),
    LParen,
    RParen,
    LBrack,
    RBrack,
    Comma,
    Assign,
}

fn lex(src: &str) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '#' {
            break; // comment
        }
        if c.is_ascii_digit() {
            let start = i;
            let (radix, skip) = if c == '0' && i + 1 < chars.len() && matches!(chars[i + 1], 'x' | 'X') {
                (16, 2)
            } else if c == '0' && i + 1 < chars.len() && matches!(chars[i + 1], 'b' | 'B') {
                (2, 2)
            } else {
                (10, 0)
            };
            i += skip;
            let ds = i;
            while i < chars.len() && (chars[i].is_digit(radix) || chars[i] == '_') {
                i += 1;
            }
            let digits: String = chars[ds..i].iter().filter(|c| **c != '_').collect();
            let n = BigInt::parse_bytes(digits.as_bytes(), radix)
                .ok_or_else(|| format!("bad number '{}'", chars[start..i].iter().collect::<String>()))?;
            out.push(Tok::Num(n));
            continue;
        }
        if c.is_alphabetic() || c == '_' {
            let s = i;
            while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            out.push(Tok::Ident(chars[s..i].iter().collect()));
            continue;
        }
        if c == '"' || c == '\'' {
            let q = c;
            i += 1;
            let s = i;
            while i < chars.len() && chars[i] != q {
                i += 1;
            }
            if i >= chars.len() {
                return Err("unterminated string".into());
            }
            out.push(Tok::Str(chars[s..i].iter().collect()));
            i += 1;
            continue;
        }
        let two: String = chars[i..(i + 2).min(chars.len())].iter().collect();
        let op2 = match two.as_str() {
            "==" => Some("=="),
            "!=" => Some("!="),
            "<=" => Some("<="),
            ">=" => Some(">="),
            "**" => Some("^"),
            "&&" => Some("&&"),
            "||" => Some("||"),
            _ => None,
        };
        if let Some(op) = op2 {
            out.push(Tok::Op(op));
            i += 2;
            continue;
        }
        let t = match c {
            '+' => Tok::Op("+"),
            '-' => Tok::Op("-"),
            '*' => Tok::Op("*"),
            '/' => Tok::Op("/"),
            '%' => Tok::Op("%"),
            '^' => Tok::Op("^"),
            '<' => Tok::Op("<"),
            '>' => Tok::Op(">"),
            '!' => Tok::Op("!"),
            '(' => Tok::LParen,
            ')' => Tok::RParen,
            '[' => Tok::LBrack,
            ']' => Tok::RBrack,
            ',' => Tok::Comma,
            '=' => Tok::Assign,
            _ => return Err(format!("unexpected character '{c}'")),
        };
        out.push(t);
        i += 1;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Parser (precedence climbing) → AST
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Expr {
    Lit(Value),
    Var(String),
    Neg(Box<Expr>),
    Not(Box<Expr>),
    Bin(&'static str, Box<Expr>, Box<Expr>),
    Call(String, Vec<Expr>),
    List(Vec<Expr>),
    Index(Box<Expr>, Box<Expr>),
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        self.pos += 1;
        t
    }
    fn expect(&mut self, t: Tok, what: &str) -> Result<(), String> {
        match self.next() {
            Some(ref x) if *x == t => Ok(()),
            other => Err(format!("expected {what}, found {}", show(other.as_ref()))),
        }
    }

    fn binding(op: &str) -> Option<(u8, bool)> {
        // (precedence, right-assoc)
        Some(match op {
            "||" => (1, false),
            "&&" => (2, false),
            "==" | "!=" | "<" | "<=" | ">" | ">=" => (3, false),
            "+" | "-" => (4, false),
            "*" | "/" | "%" => (5, false),
            "^" => (7, true),
            _ => return None,
        })
    }

    fn expr(&mut self, min_prec: u8) -> Result<Expr, String> {
        let mut lhs = self.unary()?;
        while let Some(Tok::Op(op)) = self.peek().cloned() {
            let Some((prec, right)) = Self::binding(op) else { break };
            if prec < min_prec {
                break;
            }
            self.next();
            let rhs = self.expr(if right { prec } else { prec + 1 })?;
            lhs = Expr::Bin(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn unary(&mut self) -> Result<Expr, String> {
        match self.peek() {
            Some(Tok::Op("-")) => {
                self.next();
                // -2^2 = -(2^2): parse operand at power precedence.
                Ok(Expr::Neg(Box::new(self.expr(6)?)))
            }
            Some(Tok::Op("+")) => {
                self.next();
                self.expr(6)
            }
            Some(Tok::Op("!")) => {
                self.next();
                Ok(Expr::Not(Box::new(self.expr(6)?)))
            }
            _ => self.postfix(),
        }
    }

    fn postfix(&mut self) -> Result<Expr, String> {
        let mut e = self.primary()?;
        while let Some(Tok::LBrack) = self.peek() {
            self.next();
            let idx = self.expr(0)?;
            self.expect(Tok::RBrack, "']'")?;
            e = Expr::Index(Box::new(e), Box::new(idx));
        }
        Ok(e)
    }

    fn list_items(&mut self, close: Tok, what: &str) -> Result<Vec<Expr>, String> {
        let mut items = Vec::new();
        if self.peek() == Some(&close) {
            self.next();
            return Ok(items);
        }
        loop {
            items.push(self.expr(0)?);
            match self.next() {
                Some(Tok::Comma) => continue,
                Some(ref t) if *t == close => break,
                other => return Err(format!("expected ',' or {what}, found {}", show(other.as_ref()))),
            }
        }
        Ok(items)
    }

    fn primary(&mut self) -> Result<Expr, String> {
        match self.next() {
            Some(Tok::Num(n)) => Ok(Expr::Lit(Value::Int(n))),
            Some(Tok::Str(s)) => Ok(Expr::Lit(Value::Str(s))),
            Some(Tok::Ident(name)) => {
                if self.peek() == Some(&Tok::LParen) {
                    self.next();
                    let args = self.list_items(Tok::RParen, "')'")?;
                    Ok(Expr::Call(name, args))
                } else {
                    match name.as_str() {
                        "true" => Ok(Expr::Lit(Value::Bool(true))),
                        "false" => Ok(Expr::Lit(Value::Bool(false))),
                        _ => Ok(Expr::Var(name)),
                    }
                }
            }
            Some(Tok::LParen) => {
                let e = self.expr(0)?;
                self.expect(Tok::RParen, "')'")?;
                Ok(e)
            }
            Some(Tok::LBrack) => Ok(Expr::List(self.list_items(Tok::RBrack, "']'")?)),
            other => Err(format!("unexpected {}", show(other.as_ref()))),
        }
    }
}

fn show(t: Option<&Tok>) -> String {
    match t {
        None => "end of input".into(),
        Some(Tok::Num(n)) => format!("number {n}"),
        Some(Tok::Ident(s)) => format!("'{s}'"),
        Some(Tok::Str(s)) => format!("string \"{s}\""),
        Some(Tok::Op(o)) => format!("'{o}'"),
        Some(Tok::LParen) => "'('".into(),
        Some(Tok::RParen) => "')'".into(),
        Some(Tok::LBrack) => "'['".into(),
        Some(Tok::RBrack) => "']'".into(),
        Some(Tok::Comma) => "','".into(),
        Some(Tok::Assign) => "'='".into(),
    }
}

// ---------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------

/// Built-in function reference: (signature, description).
pub const FUNCTIONS: &[(&str, &str)] = &[
    ("modpow(b, e, m)", "b^e mod m (square-and-multiply)"),
    ("mod(a, m)", "a mod m, always in 0..m"),
    ("modinv(a, m)", "inverse of a mod m"),
    ("gcd(a, b, ...)", "greatest common divisor"),
    ("lcm(a, b, ...)", "least common multiple"),
    ("egcd(a, b)", "[g, x, y] with a·x + b·y = g"),
    ("isprime(n)", "Miller–Rabin primality test"),
    ("nextprime(n)", "smallest prime > n"),
    ("prevprime(n)", "largest prime < n"),
    ("randprime(bits)", "random prime of that many bits"),
    ("primes(n)", "list of primes ≤ n (sieve, n ≤ 10^6)"),
    ("factor(n)", "[[p, e], ...] prime factorisation"),
    ("phi(n)", "Euler's totient"),
    ("order(a, n)", "multiplicative order of a mod n"),
    ("primroot(p)", "smallest generator mod prime p"),
    ("crt([r...], [m...])", "Chinese Remainder Theorem → [x, M]"),
    ("dlog(g, h, p)", "discrete log: x with g^x ≡ h (mod p), p < 2^44"),
    ("isqrt(n)", "integer square root"),
    ("bits(n)", "bit length"),
    ("abs(x), min(...), max(...), sum(list)", "basics"),
    ("len(list), range(a, b)", "list helpers"),
    ("hex(n), bin(n)", "format as string"),
    ("text2int(\"s\"), int2text(n)", "UTF-8 text ↔ integer"),
    ("factorial(n)", "n! (n ≤ 5000)"),
    ("rsa(bits)", "toy RSA key [n, e, d, p, q]"),
];

const MAX_POW_BITS: u64 = 4_000_000;

pub struct Env {
    vars: BTreeMap<String, Value>,
}

impl Default for Env {
    fn default() -> Self {
        Self::new()
    }
}

impl Env {
    pub fn new() -> Self {
        Self { vars: BTreeMap::new() }
    }

    pub fn vars(&self) -> &BTreeMap<String, Value> {
        &self.vars
    }

    pub fn clear(&mut self) {
        self.vars.clear();
    }

    /// Evaluate a line, which may contain several `;`-separated statements.
    /// Returns the value of the last statement (also stored as `ans`).
    pub fn eval_line(&mut self, line: &str) -> Result<Option<Value>, String> {
        let mut last = None;
        for stmt in split_statements(line) {
            let stmt = stmt.trim();
            if stmt.is_empty() || stmt.starts_with('#') {
                continue;
            }
            last = Some(self.eval_stmt(stmt)?);
        }
        if let Some(v) = &last {
            self.vars.insert("ans".into(), v.clone());
        }
        Ok(last)
    }

    fn eval_stmt(&mut self, src: &str) -> Result<Value, String> {
        let toks = lex(src)?;
        // Assignment: IDENT '=' expr
        if let [Tok::Ident(name), Tok::Assign, rest @ ..] = toks.as_slice() {
            if matches!(name.as_str(), "true" | "false") {
                return Err(format!("cannot assign to '{name}'"));
            }
            let mut p = Parser {
                toks: rest.to_vec(),
                pos: 0,
            };
            let e = p.expr(0)?;
            if p.pos < p.toks.len() {
                return Err(format!("unexpected {}", show(p.peek())));
            }
            let v = self.eval(&e)?;
            self.vars.insert(name.clone(), v.clone());
            return Ok(v);
        }
        let mut p = Parser { toks, pos: 0 };
        let e = p.expr(0)?;
        if p.pos < p.toks.len() {
            return Err(format!("unexpected {}", show(p.peek())));
        }
        self.eval(&e)
    }

    fn eval(&self, e: &Expr) -> Result<Value, String> {
        match e {
            Expr::Lit(v) => Ok(v.clone()),
            Expr::Var(n) => self
                .vars
                .get(n)
                .cloned()
                .ok_or_else(|| format!("undefined variable '{n}'")),
            Expr::Neg(x) => Ok(Value::Int(-self.eval(x)?.int()?.clone())),
            Expr::Not(x) => Ok(Value::Bool(!self.eval(x)?.truthy())),
            Expr::List(items) => Ok(Value::List(
                items.iter().map(|i| self.eval(i)).collect::<Result<_, _>>()?,
            )),
            Expr::Index(l, i) => {
                let lv = self.eval(l)?;
                let iv = self.eval(i)?;
                let idx = iv.int()?.to_i64().ok_or("index too large")?;
                match lv {
                    Value::List(v) => {
                        let n = v.len() as i64;
                        let k = if idx < 0 { n + idx } else { idx };
                        if k < 0 || k >= n {
                            return Err(format!("index {idx} out of range (len {n})"));
                        }
                        Ok(v[k as usize].clone())
                    }
                    other => Err(format!("cannot index a {}", other.kind())),
                }
            }
            Expr::Bin(op, a, b) => {
                if *op == "&&" {
                    return Ok(Value::Bool(self.eval(a)?.truthy() && self.eval(b)?.truthy()));
                }
                if *op == "||" {
                    return Ok(Value::Bool(self.eval(a)?.truthy() || self.eval(b)?.truthy()));
                }
                let av = self.eval(a)?;
                let bv = self.eval(b)?;
                binop(op, &av, &bv)
            }
            Expr::Call(name, args) => {
                let vals: Vec<Value> = args.iter().map(|a| self.eval(a)).collect::<Result<_, _>>()?;
                call(name, &vals)
            }
        }
    }
}

fn split_statements(line: &str) -> Vec<&str> {
    // Split on ';' outside of string literals.
    let mut out = Vec::new();
    let mut start = 0;
    let mut quote: Option<char> = None;
    for (i, c) in line.char_indices() {
        match (quote, c) {
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), c) if c == q => quote = None,
            (None, ';') => {
                out.push(&line[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&line[start..]);
    out
}

fn binop(op: &str, a: &Value, b: &Value) -> Result<Value, String> {
    if op == "==" {
        return Ok(Value::Bool(a == b));
    }
    if op == "!=" {
        return Ok(Value::Bool(a != b));
    }
    if op == "+" {
        if let (Value::List(x), Value::List(y)) = (a, b) {
            return Ok(Value::List(x.iter().chain(y).cloned().collect()));
        }
        if let (Value::Str(x), Value::Str(y)) = (a, b) {
            return Ok(Value::Str(format!("{x}{y}")));
        }
    }
    let x = a.int()?;
    let y = b.int()?;
    Ok(match op {
        "+" => vi(x + y),
        "-" => vi(x - y),
        "*" => vi(x * y),
        "/" => {
            if y.is_zero() {
                return Err("division by zero".into());
            }
            vi(x.div_floor(y))
        }
        "%" => {
            if y.is_zero() {
                return Err("modulo by zero".into());
            }
            vi(x.mod_floor(y))
        }
        "^" => {
            if y.is_negative() {
                return Err("negative exponent — use modinv() for modular inverses".into());
            }
            let e = y.to_u32().ok_or("exponent too large (use modpow)")?;
            let est = x.bits().saturating_mul(e as u64);
            if est > MAX_POW_BITS {
                return Err(format!("result would be ~{est} bits — use modpow(b, e, m) instead"));
            }
            vi(num_traits::pow(x.clone(), e as usize))
        }
        "<" => Value::Bool(x < y),
        "<=" => Value::Bool(x <= y),
        ">" => Value::Bool(x > y),
        ">=" => Value::Bool(x >= y),
        _ => return Err(format!("unknown operator {op}")),
    })
}

fn arity(name: &str, args: &[Value], n: usize) -> Result<(), String> {
    if args.len() != n {
        Err(format!("{name}() takes {n} argument(s), got {}", args.len()))
    } else {
        Ok(())
    }
}

fn int_list(v: &Value) -> Result<Vec<BigInt>, String> {
    match v {
        Value::List(xs) => xs.iter().map(|x| x.int().cloned()).collect(),
        other => Err(format!("expected list, got {}", other.kind())),
    }
}

/// Flatten args: f(a, b, c) or f([a, b, c]).
fn varargs(args: &[Value]) -> Result<Vec<BigInt>, String> {
    if let [Value::List(_)] = args {
        int_list(&args[0])
    } else {
        args.iter().map(|a| a.int().cloned()).collect()
    }
}

fn call(name: &str, a: &[Value]) -> Result<Value, String> {
    match name {
        "modpow" => {
            arity(name, a, 3)?;
            let m = a[2].uint()?;
            if m.is_zero() {
                return Err("modulus must be > 0".into());
            }
            let mi = BigInt::from(m.clone());
            let base = nt::modulo(a[0].int()?, &mi).to_biguint().unwrap_or_default();
            let e = a[1].int()?;
            if e.is_negative() {
                let inv = nt::mod_inverse(&base, &m).ok_or("base not invertible for negative exponent")?;
                return Ok(vu(inv.modpow(&e.magnitude().clone(), &m)));
            }
            Ok(vu(base.modpow(e.magnitude(), &m)))
        }
        "mod" => {
            arity(name, a, 2)?;
            let m = a[1].int()?;
            if !m.is_positive() {
                return Err("modulus must be > 0".into());
            }
            Ok(vi(nt::modulo(a[0].int()?, m)))
        }
        "modinv" => {
            arity(name, a, 2)?;
            let m = a[1].int()?;
            if !m.is_positive() {
                return Err("modulus must be > 0".into());
            }
            let x = nt::modulo(a[0].int()?, m).to_biguint().unwrap_or_default();
            let mu = m.to_biguint().unwrap_or_default();
            nt::mod_inverse(&x, &mu)
                .map(vu)
                .ok_or_else(|| format!("{} has no inverse mod {m} (gcd ≠ 1)", a[0]))
        }
        "gcd" | "lcm" => {
            let xs = varargs(a)?;
            if xs.is_empty() {
                return Err(format!("{name}() needs at least one argument"));
            }
            let mut acc = xs[0].abs();
            for x in &xs[1..] {
                acc = if name == "gcd" { acc.gcd(x) } else { acc.lcm(x) };
            }
            Ok(vi(acc))
        }
        "egcd" => {
            arity(name, a, 2)?;
            let e = nt::egcd(a[0].int()?, a[1].int()?);
            Ok(Value::List(vec![vi(e.g), vi(e.x), vi(e.y)]))
        }
        "isprime" => {
            arity(name, a, 1)?;
            let n = a[0].int()?;
            Ok(Value::Bool(n.is_positive() && nt::is_probable_prime(n.magnitude())))
        }
        "nextprime" => {
            arity(name, a, 1)?;
            let n = a[0].int()?;
            let n = if n.is_negative() {
                BigUint::zero()
            } else {
                n.magnitude().clone()
            };
            Ok(vu(nt::next_prime(&n)))
        }
        "prevprime" => {
            arity(name, a, 1)?;
            nt::prev_prime(&a[0].uint()?)
                .map(vu)
                .ok_or_else(|| "no prime below that".into())
        }
        "randprime" => {
            arity(name, a, 1)?;
            let bits = a[0].int()?.to_u64().ok_or("bits must be a small positive integer")?;
            if !(2..=4096).contains(&bits) {
                return Err("bits must be between 2 and 4096".into());
            }
            Ok(vu(nt::random_prime(bits)))
        }
        "primes" => {
            arity(name, a, 1)?;
            let n = a[0].int()?.to_usize().ok_or("n must be a small non-negative integer")?;
            if n > 1_000_000 {
                return Err("primes(n): n must be ≤ 1,000,000".into());
            }
            Ok(Value::List(nt::sieve(n).into_iter().map(vi).collect()))
        }
        "factor" => {
            arity(name, a, 1)?;
            let f = nt::factorize(&a[0].uint()?)?;
            Ok(Value::List(
                f.into_iter().map(|(p, e)| Value::List(vec![vu(p), vi(e)])).collect(),
            ))
        }
        "phi" => {
            arity(name, a, 1)?;
            Ok(vu(nt::euler_phi(&a[0].uint()?)?))
        }
        "order" => {
            arity(name, a, 2)?;
            nt::multiplicative_order(&a[0].uint()?, &a[1].uint()?)?
                .map(vu)
                .ok_or_else(|| "a and n are not coprime — no order".into())
        }
        "primroot" => {
            arity(name, a, 1)?;
            Ok(vu(nt::primitive_root(&a[0].uint()?)?))
        }
        "crt" => {
            arity(name, a, 2)?;
            let (x, m) = nt::crt(&int_list(&a[0])?, &int_list(&a[1])?)?;
            Ok(Value::List(vec![vi(x), vi(m)]))
        }
        "dlog" => {
            arity(name, a, 3)?;
            let g = a[0].uint()?.to_u64().ok_or("g too large")?;
            let h = a[1].uint()?.to_u64().ok_or("h too large")?;
            let p = a[2].uint()?.to_u64().ok_or("p too large")?;
            if p >= 1u64 << 44 {
                return Err("dlog demo limited to p < 2^44 — for real 2048-bit p this is infeasible!".into());
            }
            if !nt::is_probable_prime(&BigUint::from(p)) {
                return Err("p must be prime".into());
            }
            nt::discrete_log_bsgs(g, h, p)
                .map(|(x, _)| vi(x))
                .ok_or_else(|| "no solution".into())
        }
        "isqrt" => {
            arity(name, a, 1)?;
            Ok(vu(a[0].uint()?.sqrt()))
        }
        "bits" => {
            arity(name, a, 1)?;
            Ok(vi(a[0].int()?.bits()))
        }
        "abs" => {
            arity(name, a, 1)?;
            Ok(vi(a[0].int()?.abs()))
        }
        "min" | "max" => {
            let xs = varargs(a)?;
            let r = if name == "min" {
                xs.into_iter().min()
            } else {
                xs.into_iter().max()
            };
            r.map(vi).ok_or_else(|| format!("{name}() of nothing"))
        }
        "sum" => Ok(vi(varargs(a)?.into_iter().fold(BigInt::zero(), |s, x| s + x))),
        "len" => {
            arity(name, a, 1)?;
            match &a[0] {
                Value::List(v) => Ok(vi(v.len())),
                Value::Str(s) => Ok(vi(s.chars().count())),
                other => Err(format!("len() of {}", other.kind())),
            }
        }
        "range" => {
            arity(name, a, 2)?;
            let lo = a[0].int()?.to_i64().ok_or("range too large")?;
            let hi = a[1].int()?.to_i64().ok_or("range too large")?;
            if hi.saturating_sub(lo) > 100_000 {
                return Err("range limited to 100,000 elements".into());
            }
            Ok(Value::List((lo..hi).map(vi).collect()))
        }
        "hex" => {
            arity(name, a, 1)?;
            let n = a[0].int()?;
            Ok(Value::Str(format!(
                "{}0x{:x}",
                if n.is_negative() { "-" } else { "" },
                n.magnitude()
            )))
        }
        "bin" => {
            arity(name, a, 1)?;
            let n = a[0].int()?;
            Ok(Value::Str(format!(
                "{}0b{:b}",
                if n.is_negative() { "-" } else { "" },
                n.magnitude()
            )))
        }
        "text2int" => {
            arity(name, a, 1)?;
            match &a[0] {
                Value::Str(s) => Ok(vu(crate::toy::text_to_int(s))),
                other => Err(format!("text2int() expects a string, got {}", other.kind())),
            }
        }
        "int2text" => {
            arity(name, a, 1)?;
            Ok(Value::Str(crate::toy::int_to_text(&a[0].uint()?)))
        }
        "factorial" => {
            arity(name, a, 1)?;
            let n = a[0].int()?.to_u32().ok_or("n must be a small non-negative integer")?;
            if n > 5000 {
                return Err("factorial limited to n ≤ 5000".into());
            }
            Ok(vu((1..=n).fold(BigUint::one(), |acc, k| acc * k)))
        }
        "rsa" => {
            arity(name, a, 1)?;
            let bits = a[0].int()?.to_u64().ok_or("bits must be small")?;
            if !(8..=2048).contains(&bits) {
                return Err("rsa(bits): per-prime bits between 8 and 2048".into());
            }
            let k = crate::toy::RsaToy::generate(bits);
            Ok(Value::List(vec![vu(k.n), vu(k.e), vu(k.d), vu(k.p), vu(k.q)]))
        }
        _ => Err(format!(
            "unknown function '{name}' — type help() or see the function list"
        )),
    }
}

/// One evaluated notebook cell.
#[derive(Clone, Debug)]
pub struct Cell {
    pub input: String,
    pub output: Result<String, String>,
}

/// The notebook: environment + history.
#[derive(Default)]
pub struct Notebook {
    pub env: Env,
    pub cells: Vec<Cell>,
}

impl Notebook {
    pub fn run(&mut self, input: &str) {
        let output = match input.trim() {
            "help" | "help()" => Ok(FUNCTIONS
                .iter()
                .map(|(s, d)| format!("{s:<38} {d}"))
                .collect::<Vec<_>>()
                .join("\n")),
            "clear" | "clear()" => {
                self.env.clear();
                self.cells.clear();
                return;
            }
            "vars" | "who" | "whos" => Ok(self
                .env
                .vars()
                .iter()
                .map(|(k, v)| format!("{k} = {v}"))
                .collect::<Vec<_>>()
                .join("\n")),
            _ => self
                .env
                .eval_line(input)
                .map(|v| v.map(|v| v.to_string()).unwrap_or_default()),
        };
        self.cells.push(Cell {
            input: input.to_string(),
            output,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(src: &str) -> String {
        let mut e = Env::new();
        match e.eval_line(src) {
            Ok(Some(v)) => v.to_string(),
            Ok(None) => String::new(),
            Err(err) => format!("ERR: {err}"),
        }
    }

    #[test]
    fn arithmetic_and_precedence() {
        assert_eq!(ev("1 + 2 * 3"), "7");
        assert_eq!(ev("(1 + 2) * 3"), "9");
        assert_eq!(ev("2^3^2"), "512");
        assert_eq!(ev("-2^2"), "-4");
        assert_eq!(ev("2**10"), "1024");
        assert_eq!(ev("-7 % 3"), "2");
        assert_eq!(ev("-7 / 2"), "-4");
        assert_eq!(ev("0xff + 0b11"), "258");
        assert_eq!(ev("10^30"), "1000000000000000000000000000000");
    }

    #[test]
    fn functions() {
        assert_eq!(ev("modpow(5,117,19)"), "1");
        assert_eq!(ev("modpow(3,-1,11)"), "4");
        assert_eq!(ev("gcd(48, 18)"), "6");
        assert_eq!(ev("gcd(12, 18, 27)"), "3");
        assert_eq!(ev("lcm(4, 6)"), "12");
        assert_eq!(ev("egcd(240, 46)"), "[2, -9, 47]");
        assert_eq!(ev("modinv(17, 3120)"), "2753");
        assert_eq!(ev("isprime(561)"), "false");
        assert_eq!(ev("isprime(2^127 - 1)"), "true");
        assert_eq!(ev("nextprime(100)"), "101");
        assert_eq!(ev("factor(360)"), "[[2, 3], [3, 2], [5, 1]]");
        assert_eq!(ev("phi(36)"), "12");
        assert_eq!(ev("primroot(23)"), "5");
        assert_eq!(ev("crt([2,3,2],[3,5,7])"), "[23, 105]");
        assert_eq!(ev("dlog(5, 8, 23)"), "6");
        assert_eq!(ev("hex(255)"), "\"0xff\"");
        assert_eq!(ev("int2text(text2int(\"hi\"))"), "\"hi\"");
        assert_eq!(ev("len(primes(100))"), "25");
        assert_eq!(ev("factorial(10)"), "3628800");
    }

    #[test]
    fn variables_and_statements() {
        let mut e = Env::new();
        e.eval_line("a = 240; b = 46").unwrap();
        assert_eq!(e.eval_line("gcd(a, b)").unwrap().unwrap().to_string(), "2");
        assert_eq!(e.eval_line("ans * 10").unwrap().unwrap().to_string(), "20");
        assert_eq!(
            e.eval_line("k = rsa(32); modpow(modpow(42, k[1], k[0]), k[2], k[0])")
                .unwrap()
                .unwrap()
                .to_string(),
            "42"
        );
        assert_eq!(e.eval_line("[1,2,3][-1]").unwrap().unwrap().to_string(), "3");
        assert_eq!(e.eval_line("5 > 3 && isprime(7)").unwrap().unwrap().to_string(), "true");
    }

    #[test]
    fn errors_are_friendly() {
        assert!(ev("1/0").contains("division by zero"));
        assert!(ev("modinv(6, 9)").contains("no inverse"));
        assert!(ev("foo(1)").contains("unknown function"));
        assert!(ev("x + 1").contains("undefined variable"));
        assert!(ev("2^99999999").starts_with("ERR"));
        assert!(ev("(1 + 2").contains("expected"));
        assert!(ev("true = 4").contains("cannot assign"));
        // Variables may share a name with a function (like MATLAB): calls are syntactic.
        assert_eq!(ev("phi = 5; phi(36) + phi"), "17");
        assert!(ev("1 2").contains("unexpected"));
    }

    #[test]
    fn notebook_history() {
        let mut nb = Notebook::default();
        nb.run("x = 5");
        nb.run("x^2");
        nb.run("help");
        assert_eq!(nb.cells.len(), 3);
        assert_eq!(nb.cells[1].output, Ok("25".into()));
        nb.run("clear");
        assert!(nb.cells.is_empty());
    }
}
