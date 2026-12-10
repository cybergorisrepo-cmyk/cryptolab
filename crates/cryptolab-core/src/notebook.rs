//! MATLAB-style scratchpad: a tiny expression language over big integers.
//!
//! ```text
//! >> p = nextprime(10^20); q = nextprime(p)
//! >> n = p*q
//! >> modpow(5, 117, 19)
//! >> egcd(240, 46)          # → [2, -9, 47]
//! >> ys = table("modpow(5, x, 23)", 0, 21)   # evaluate an expression for x = 0..=21
//! >> plot(ys, "5^x mod 23")                  # → a line plot shown inline in the GUI
//! ```
//!
//! There is no list-comprehension syntax. Instead, `table("expr", a, b)` evaluates the
//! expression string once for every integer `x` in `a..=b`, and `map("expr", list)` does the
//! same for every element `x` of a list. Both run through this same (sandboxed) evaluator:
//! the expression can read workspace variables but cannot assign anything, cannot call
//! `table`/`map` recursively, and is capped at [`MAX_TABLE_POINTS`] evaluations.

use crate::nt;
use num_bigint::{BigInt, BigUint};
use num_integer::Integer;
use num_traits::{One, Signed, ToPrimitive, Zero};
use sha2::Digest;
use std::collections::BTreeMap;
use std::fmt;

/// What kind of chart a [`Plot`] value should be drawn as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlotKind {
    /// Points joined by straight lines (`plot`).
    Line,
    /// Unconnected dots (`scatter`).
    Scatter,
    /// Vertical bars (`bar`).
    Bar,
}

impl PlotKind {
    /// Lower-case name used in text output, e.g. `"line"`.
    pub fn name(self) -> &'static str {
        match self {
            PlotKind::Line => "line",
            PlotKind::Scatter => "scatter",
            PlotKind::Bar => "bar",
        }
    }
}

/// A chart produced by `plot`, `scatter` or `bar`. The core only builds the data;
/// the GUI draws it (with `egui_plot`) inline in the notebook history.
#[derive(Clone, Debug, PartialEq)]
pub struct Plot {
    /// Line, scatter or bar chart.
    pub kind: PlotKind,
    /// Optional caption (empty string = none).
    pub title: String,
    /// The `[x, y]` data points, in input order.
    pub points: Vec<[f64; 2]>,
}

/// Most points a single plot may hold (keeps the GUI responsive).
pub const MAX_PLOT_POINTS: usize = 100_000;

/// Most evaluations a single `table(...)` / `map(...)` call may perform.
pub const MAX_TABLE_POINTS: usize = 10_000;

/// A notebook value: what every expression evaluates to.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// Arbitrary-precision integer.
    Int(BigInt),
    /// `true` / `false`.
    Bool(bool),
    /// Text (printed with quotes).
    Str(String),
    /// A list of values (may be nested).
    List(Vec<Value>),
    /// A chart made by `plot`, `scatter` or `bar`.
    Plot(Plot),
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
            Value::Plot(p) => {
                write!(f, "<{} plot", p.kind.name())?;
                if !p.title.is_empty() {
                    write!(f, " \"{}\"", p.title)?;
                }
                write!(f, ": {} points>", p.points.len())
            }
        }
    }
}

impl Value {
    fn int(&self) -> Result<&BigInt, String> {
        match self {
            Value::Int(i) => Ok(i),
            other => Err(format!("expected integer, got {}", other.kind())),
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
            Value::Plot(_) => true,
        }
    }
    fn kind(&self) -> &'static str {
        match self {
            Value::Int(_) => "integer",
            Value::Bool(_) => "boolean",
            Value::Str(_) => "string",
            Value::List(_) => "list",
            Value::Plot(_) => "plot",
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

/// Maximum nesting depth of an expression. Each level of `(`, `[`, unary `-`/`!` or `^` recurses
/// once in the parser (and again in the evaluator); without a cap, hostile input such as 10,000
/// opening parentheses would overflow the stack and abort the whole app.
pub const MAX_NESTING: usize = 128;

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    /// Current recursion depth of `expr` (guards against stack overflow).
    depth: usize,
}

impl Parser {
    fn new(toks: Vec<Tok>) -> Self {
        Self { toks, pos: 0, depth: 0 }
    }

    /// Parse the whole token stream as one expression; leftover tokens are an error.
    fn parse_all(toks: Vec<Tok>) -> Result<Expr, String> {
        let mut p = Self::new(toks);
        let e = p.expr(0)?;
        match p.peek() {
            None => Ok(e),
            Some(t) => Err(format!("unexpected {}", show(Some(t)))),
        }
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        self.pos += 1;
        t
    }
    fn expect(&mut self, t: &Tok, what: &str) -> Result<(), String> {
        match self.next() {
            Some(ref x) if x == t => Ok(()),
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
        if self.depth >= MAX_NESTING {
            return Err(format!("expression nested too deeply (limit {MAX_NESTING} levels)"));
        }
        self.depth += 1;
        let result = self.expr_inner(min_prec);
        self.depth -= 1;
        result
    }

    fn expr_inner(&mut self, min_prec: u8) -> Result<Expr, String> {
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
            self.expect(&Tok::RBrack, "']'")?;
            e = Expr::Index(Box::new(e), Box::new(idx));
        }
        Ok(e)
    }

    fn list_items(&mut self, close: &Tok, what: &str) -> Result<Vec<Expr>, String> {
        let mut items = Vec::new();
        if self.peek() == Some(close) {
            self.next();
            return Ok(items);
        }
        loop {
            items.push(self.expr(0)?);
            match self.next() {
                Some(Tok::Comma) => continue,
                Some(ref t) if t == close => break,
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
                    let args = self.list_items(&Tok::RParen, "')'")?;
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
                self.expect(&Tok::RParen, "')'")?;
                Ok(e)
            }
            Some(Tok::LBrack) => Ok(Expr::List(self.list_items(&Tok::RBrack, "']'")?)),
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
    (
        "table(\"expr\", a, b)",
        "evaluate expr for x = a..=b → list (≤ 10,000 points)",
    ),
    (
        "map(\"expr\", list)",
        "evaluate expr for each x in list → list (≤ 10,000)",
    ),
    ("powers(g, p)", "[g^0, g^1, ..., g^(p-2)] mod p"),
    ("plot(ys) / plot(xs, ys)", "line plot; optional title as last arg"),
    (
        "scatter(ys) / scatter(xs, ys)",
        "scatter plot; optional title as last arg",
    ),
    ("bar(ys) / bar(xs, ys)", "bar chart; optional title as last arg"),
    (
        "sha256(\"s\"), sha3(\"s\")",
        "SHA-256 / SHA3-256 hex digest (text or byte list)",
    ),
    ("bytes(\"s\")", "UTF-8 bytes of text as a list of ints"),
    ("hex2int(\"0xff\"), int2hex(n)", "hex string ↔ integer"),
    ("xor(a, b)", "bitwise XOR of ints, or of equal-length byte lists"),
    ("popcount(n)", "number of 1 bits in n ≥ 0"),
    ("hamming(a, b)", "bit distance = popcount(xor(a, b))"),
    ("randint(a, b)", "uniform random integer in a..=b (not for keys)"),
];

const MAX_POW_BITS: u64 = 4_000_000;

/// The workspace: variable name → value.
pub struct Env {
    vars: BTreeMap<String, Value>,
    /// True while evaluating the inner expression of `table`/`map`, so they
    /// cannot nest (a nested call could multiply the 10,000-point cap).
    in_table: bool,
}

impl Default for Env {
    fn default() -> Self {
        Self::new()
    }
}

impl Env {
    /// An empty workspace.
    pub fn new() -> Self {
        Self {
            vars: BTreeMap::new(),
            in_table: false,
        }
    }

    /// All variables currently defined (sorted by name).
    pub fn vars(&self) -> &BTreeMap<String, Value> {
        &self.vars
    }

    /// Remove every variable.
    pub fn clear(&mut self) {
        self.vars.clear();
    }

    /// Evaluate a line, which may contain several `;`-separated statements.
    /// Returns the value of the last statement (also stored as `ans`), or `None` when the
    /// line holds only blanks and comments.
    ///
    /// # Errors
    ///
    /// Returns a human-readable message for the first statement that fails to lex, parse
    /// or evaluate (e.g. an undefined variable or division by zero). Statements before it
    /// have already run, so their assignments are kept.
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
            let v = self.eval(&Parser::parse_all(rest.to_vec())?)?;
            self.vars.insert(name.clone(), v.clone());
            return Ok(v);
        }
        self.eval(&Parser::parse_all(toks)?)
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
            Expr::Call(name, args) if name == "table" || name == "map" => self.eval_table(name, args),
            Expr::Call(name, args) => {
                let vals: Vec<Value> = args.iter().map(|a| self.eval(a)).collect::<Result<_, _>>()?;
                call(name, &vals)
            }
        }
    }

    /// `table("expr", a, b)` and `map("expr", list)`: evaluate `expr` once per `x`.
    ///
    /// The expression is parsed once, then evaluated in a *copy* of the workspace with `x`
    /// bound, so it can read variables but never change them.
    fn eval_table(&self, name: &str, args: &[Expr]) -> Result<Value, String> {
        if self.in_table {
            return Err(format!("{name}() cannot be nested inside table()/map()"));
        }
        let vals: Vec<Value> = args.iter().map(|a| self.eval(a)).collect::<Result<_, _>>()?;
        // Collect the x values to iterate over.
        let xs: Vec<Value> = if name == "table" {
            arity(name, &vals, 3)?;
            let lo = vals[1].int()?;
            let hi = vals[2].int()?;
            if hi < lo {
                return Err("table(expr, a, b): need a ≤ b".into());
            }
            let count = (hi - lo + 1u32).to_usize().unwrap_or(usize::MAX);
            if count > MAX_TABLE_POINTS {
                return Err(format!(
                    "table() limited to {MAX_TABLE_POINTS} points (asked for {count})"
                ));
            }
            let mut out = Vec::with_capacity(count);
            let mut x = lo.clone();
            while &x <= hi {
                out.push(Value::Int(x.clone()));
                x += 1u32;
            }
            out
        } else {
            arity(name, &vals, 2)?;
            match &vals[1] {
                Value::List(items) if items.len() > MAX_TABLE_POINTS => {
                    return Err(format!(
                        "map() limited to {MAX_TABLE_POINTS} elements (got {})",
                        items.len()
                    ));
                }
                Value::List(items) => items.clone(),
                other => return Err(format!("map() expects a list as 2nd argument, got {}", other.kind())),
            }
        };
        let Value::Str(src) = &vals[0] else {
            return Err(format!(
                "{name}() expects the expression as a string, e.g. {name}(\"x^2\", ...)"
            ));
        };
        // Parse once (expression only — no assignment, no ';').
        let mut p = Parser::new(lex(src)?);
        let expr = p.expr(0)?;
        if let Some(t) = p.peek() {
            return Err(format!("in {name}() expression: unexpected {}", show(Some(t))));
        }
        // Sandboxed child workspace: a copy of the variables, plus `x`, nesting forbidden.
        let mut child = Env {
            vars: self.vars.clone(),
            in_table: true,
        };
        let mut out = Vec::with_capacity(xs.len());
        for x in xs {
            let shown = x.to_string();
            child.vars.insert("x".into(), x);
            out.push(child.eval(&expr).map_err(|e| format!("{name}() at x = {shown}: {e}"))?);
        }
        Ok(Value::List(out))
    }
}

/// Split a line into statements on `;` outside string literals. A `#` outside a string starts
/// a comment that runs to the end of the line, so a `;` inside the comment does not split.
fn split_statements(line: &str) -> Vec<&str> {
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
            (None, '#') => {
                out.push(&line[start..i]);
                return out;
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
            // 0, 1 and -1 stay tiny for any exponent, so only larger bases are size-checked.
            if x.magnitude() <= &BigUint::one() {
                let one = y.is_zero() || (x.is_negative() && y.is_even());
                return Ok(vi(if one { BigInt::one() } else { x.clone() }));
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
    if args.len() == n {
        Ok(())
    } else {
        Err(format!("{name}() takes {n} argument(s), got {}", args.len()))
    }
}

/// A modulus argument, which must be a strictly positive integer.
fn positive_modulus(v: &Value) -> Result<&BigInt, String> {
    let m = v.int()?;
    if m.is_positive() {
        Ok(m)
    } else {
        Err("modulus must be > 0".into())
    }
}

/// Format `n` as `0x…`/`0b…` (per `radix`) with a leading `-` for negatives.
fn signed_radix(n: &BigInt, radix: u32) -> Value {
    let sign = if n.is_negative() { "-" } else { "" };
    let digits = n.magnitude().to_str_radix(radix);
    let prefix = if radix == 16 { "0x" } else { "0b" };
    Value::Str(format!("{sign}{prefix}{digits}"))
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

/// Bytes for hashing / XOR: a string gives its UTF-8 bytes, a list must hold ints 0..=255.
fn byte_input(name: &str, v: &Value) -> Result<Vec<u8>, String> {
    match v {
        Value::Str(s) => Ok(s.as_bytes().to_vec()),
        Value::List(items) => items
            .iter()
            .map(|x| {
                x.int()?
                    .to_u8()
                    .ok_or_else(|| format!("{name}(): list items must be bytes 0..=255, got {x}"))
            })
            .collect(),
        other => Err(format!(
            "{name}() expects a string or a list of bytes, got {}",
            other.kind()
        )),
    }
}

/// Parse `"ff"`, `"0xFF"`, `"-0x1a"` or `"de_ad"` as a hexadecimal integer.
fn parse_hex(s: &str) -> Result<BigInt, String> {
    let t = s.trim();
    let (neg, t) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t),
    };
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    let digits: String = t.chars().filter(|c| *c != '_').collect();
    let n =
        BigInt::parse_bytes(digits.as_bytes(), 16).ok_or_else(|| format!("hex2int(): '{s}' is not a hex number"))?;
    Ok(if neg { -n } else { n })
}

/// Convert an integer list to plot coordinates (`f64`), rejecting values too big to draw.
fn plot_coords(name: &str, v: &Value) -> Result<Vec<f64>, String> {
    let Value::List(items) = v else {
        return Err(format!("{name}() expects lists of integers, got {}", v.kind()));
    };
    items
        .iter()
        .map(|x| {
            let i = x.int().map_err(|e| format!("{name}(): {e}"))?;
            i.to_f64()
                .filter(|f| f.is_finite())
                .ok_or_else(|| format!("{name}(): value too large to plot"))
        })
        .collect()
}

/// Build a [`Plot`] from `f(ys)`, `f(xs, ys)`, each with an optional trailing title string.
fn make_plot(kind: PlotKind, name: &str, a: &[Value]) -> Result<Value, String> {
    // Peel off an optional title (last argument, if it is a string).
    let (title, data) = match a.split_last() {
        Some((Value::Str(t), rest)) => (t.clone(), rest),
        _ => (String::new(), a),
    };
    let points: Vec<[f64; 2]> = match data {
        [ys] => plot_coords(name, ys)?
            .into_iter()
            .enumerate()
            .map(|(i, y)| [i as f64, y])
            .collect(),
        [xs, ys] => {
            let xs = plot_coords(name, xs)?;
            let ys = plot_coords(name, ys)?;
            if xs.len() != ys.len() {
                return Err(format!("{name}(xs, ys): lengths differ ({} vs {})", xs.len(), ys.len()));
            }
            xs.into_iter().zip(ys).map(|(x, y)| [x, y]).collect()
        }
        _ => {
            return Err(format!(
                "usage: {name}(ys) or {name}(xs, ys), optionally with a title string last"
            ));
        }
    };
    if points.len() > MAX_PLOT_POINTS {
        return Err(format!("{name}(): at most {MAX_PLOT_POINTS} points"));
    }
    Ok(Value::Plot(Plot { kind, title, points }))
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
            let m = positive_modulus(&a[1])?;
            Ok(vi(nt::modulo(a[0].int()?, m)))
        }
        "modinv" => {
            arity(name, a, 2)?;
            let m = positive_modulus(&a[1])?;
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
            Ok(signed_radix(a[0].int()?, 16))
        }
        "bin" => {
            arity(name, a, 1)?;
            Ok(signed_radix(a[0].int()?, 2))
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
        "powers" => {
            arity(name, a, 2)?;
            let g = a[0].int()?;
            let p = a[1].int()?;
            if p < &BigInt::from(2) {
                return Err("powers(g, p): p must be ≥ 2".into());
            }
            let count = (p - 1u32).to_usize().unwrap_or(usize::MAX);
            if count > MAX_PLOT_POINTS {
                return Err(format!("powers(g, p): p must be ≤ {}", MAX_PLOT_POINTS + 1));
            }
            // Successive multiplication: g^0, g^1, ..., g^(p-2), all reduced mod p.
            let g = nt::modulo(g, p);
            let mut acc = nt::modulo(&BigInt::one(), p);
            let mut out = Vec::with_capacity(count);
            for _ in 0..count {
                out.push(vi(acc.clone()));
                acc = (acc * &g) % p;
            }
            Ok(Value::List(out))
        }
        "plot" => make_plot(PlotKind::Line, name, a),
        "scatter" => make_plot(PlotKind::Scatter, name, a),
        "bar" => make_plot(PlotKind::Bar, name, a),
        "sha256" => {
            arity(name, a, 1)?;
            Ok(Value::Str(hex::encode(sha2::Sha256::digest(byte_input(name, &a[0])?))))
        }
        "sha3" => {
            arity(name, a, 1)?;
            Ok(Value::Str(hex::encode(sha3::Sha3_256::digest(byte_input(
                name, &a[0],
            )?))))
        }
        "bytes" => {
            arity(name, a, 1)?;
            match &a[0] {
                Value::Str(s) => Ok(Value::List(s.bytes().map(vi).collect())),
                other => Err(format!("bytes() expects a string, got {}", other.kind())),
            }
        }
        "hex2int" => {
            arity(name, a, 1)?;
            let Value::Str(s) = &a[0] else {
                return Err(format!("hex2int() expects a string, got {}", a[0].kind()));
            };
            parse_hex(s).map(vi)
        }
        "int2hex" => call("hex", a),
        "xor" => {
            arity(name, a, 2)?;
            match (&a[0], &a[1]) {
                (Value::List(_), Value::List(_)) => {
                    let x = byte_input(name, &a[0])?;
                    let y = byte_input(name, &a[1])?;
                    if x.len() != y.len() {
                        return Err(format!(
                            "xor() of lists needs equal lengths ({} vs {})",
                            x.len(),
                            y.len()
                        ));
                    }
                    Ok(Value::List(x.iter().zip(&y).map(|(p, q)| vi(p ^ q)).collect()))
                }
                _ => Ok(vu(a[0].uint()? ^ a[1].uint()?)),
            }
        }
        "popcount" => {
            arity(name, a, 1)?;
            Ok(vi(a[0].uint()?.count_ones()))
        }
        "hamming" => {
            arity(name, a, 2)?;
            Ok(vi((a[0].uint()? ^ a[1].uint()?).count_ones()))
        }
        "randint" => {
            arity(name, a, 2)?;
            let lo = a[0].int()?;
            let hi = a[1].int()?;
            if hi < lo {
                return Err("randint(a, b): need a ≤ b".into());
            }
            // Draw an offset in [0, hi − lo] (inclusive), then shift it by lo.
            let span = (hi - lo + 1u32).magnitude().clone();
            let offset = nt::random_below(&mut rand::rng(), &span);
            Ok(vi(lo + BigInt::from(offset)))
        }
        _ => Err(format!(
            "unknown function '{name}' — type help() or see the function list"
        )),
    }
}

/// One evaluated notebook cell.
#[derive(Clone, Debug)]
pub struct Cell {
    /// The line the user typed.
    pub input: String,
    /// Printed result (`Ok`, possibly empty) or the error message.
    pub output: Result<String, String>,
    /// If the line's result was a chart, its data — the GUI draws it under the output.
    pub plot: Option<Plot>,
}

impl Cell {
    /// Append the cell's output line (if any) or `error: …` to `out`.
    fn push_output(&self, out: &mut String) {
        match &self.output {
            Ok(s) if s.is_empty() => {}
            Ok(s) => {
                out.push_str(s);
                out.push('\n');
            }
            Err(e) => {
                out.push_str("error: ");
                out.push_str(e);
                out.push('\n');
            }
        }
    }
}

/// The notebook: environment + history.
#[derive(Default)]
pub struct Notebook {
    /// Variables defined so far.
    pub env: Env,
    /// Every line run so far, in order, with its result.
    pub cells: Vec<Cell>,
}

/// Most lines [`Notebook::run_script`] will run from one script.
pub const MAX_SCRIPT_LINES: usize = 5_000;

impl Notebook {
    /// Run one input line (statements separated by `;`) and append a [`Cell`] to the history.
    /// The commands `help`, `vars` and `clear` are handled here.
    pub fn run(&mut self, input: &str) {
        let mut plot = None;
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
            _ => self.env.eval_line(input).map(|v| match v {
                Some(Value::Plot(p)) => {
                    let text = Value::Plot(p.clone()).to_string();
                    plot = Some(p);
                    text
                }
                Some(v) => v.to_string(),
                None => String::new(),
            }),
        };
        self.cells.push(Cell {
            input: input.to_string(),
            output,
            plot,
        });
    }

    /// Run every non-blank line of a script (e.g. a `.cln` file) in order.
    /// Errors do not stop the script; they are recorded in the history like typed lines.
    /// Returns how many lines were run (at most [`MAX_SCRIPT_LINES`]).
    pub fn run_script(&mut self, script: &str) -> usize {
        let mut n = 0;
        for line in script.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if n == MAX_SCRIPT_LINES {
                break;
            }
            self.run(line);
            n += 1;
        }
        n
    }

    /// All inputs, one per line — the format of a saved `.cln` script.
    pub fn script(&self) -> String {
        let mut s: String = self.cells.iter().map(|c| format!("{}\n", c.input)).collect();
        if s.is_empty() {
            s.push('\n');
        }
        s
    }

    /// Plain-text transcript (`>> input` followed by its output), for the clipboard.
    pub fn transcript(&self) -> String {
        let mut out = String::new();
        for c in &self.cells {
            out.push_str(&format!(">> {}\n", c.input));
            c.push_output(&mut out);
        }
        out
    }

    /// Markdown export of the session: each cell as a code block with its output or error.
    pub fn to_markdown(&self) -> String {
        let mut md = String::from("# CryptoLab notebook session\n\n");
        md.push_str(&format!(
            "{} cell(s). Re-run the inputs in the Notebook tab to reproduce.\n\n",
            self.cells.len()
        ));
        for (i, c) in self.cells.iter().enumerate() {
            md.push_str(&format!("## [{}]\n\n```text\n>> {}\n", i + 1, c.input));
            c.push_output(&mut md);
            md.push_str("```\n\n");
            if let Some(p) = &c.plot {
                md.push_str(&format!(
                    "_{} plot{} with {} points (charts are only drawn in the app)._\n\n",
                    p.kind.name(),
                    if p.title.is_empty() {
                        String::new()
                    } else {
                        format!(" \"{}\"", p.title)
                    },
                    p.points.len()
                ));
            }
        }
        md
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

    #[test]
    fn table_and_map() {
        assert_eq!(ev("table(\"x^2\", 0, 4)"), "[0, 1, 4, 9, 16]");
        assert_eq!(ev("table(\"modpow(5, x, 23)\", 0, 5)"), "[1, 5, 2, 10, 4, 20]");
        assert_eq!(ev("table(\"x\", -2, 1)"), "[-2, -1, 0, 1]");
        assert_eq!(ev("map(\"x * 3\", [1, 2, 5])"), "[3, 6, 15]");
        assert_eq!(ev("map(\"isprime(x)\", [2, 4])"), "[true, false]");
        assert_eq!(ev("map(\"x\", [])"), "[]");
        // Expressions can read workspace variables...
        assert_eq!(ev("p = 7; table(\"x * p\", 1, 3)"), "[7, 14, 21]");
        // ...but `x` inside the table never leaks out or overwrites a user variable.
        let mut e = Env::new();
        e.eval_line("x = 100").unwrap();
        e.eval_line("table(\"x + 1\", 0, 2)").unwrap();
        assert_eq!(e.vars()["x"], vi(100));
        // Exactly at the cap is fine.
        let v = Env::new().eval_line("len(table(\"x\", 1, 10000))").unwrap().unwrap();
        assert_eq!(v, vi(10_000));
    }

    #[test]
    fn table_errors_and_cap() {
        assert!(ev("table(\"x\", 0, 10000)").contains("limited to 10000"));
        assert!(ev("table(\"x\", 0, 10^30)").contains("limited to"));
        assert!(ev("map(\"x\", range(0, 10001))").contains("limited to 10000"));
        assert!(ev("table(\"x\", 5, 1)").contains("a ≤ b"));
        assert!(ev("table(x, 0, 3)").contains("undefined variable"));
        assert!(ev("table(42, 0, 3)").contains("as a string"));
        assert!(ev("table(\"x\", 0)").contains("takes 3"));
        assert!(ev("map(\"x\", 5)").contains("expects a list"));
        assert!(ev("table(\"1 / (x - 2)\", 0, 4)").contains("at x = 2: division by zero"));
        assert!(ev("table(\"(x\", 0, 1)").contains("expected"));
        assert!(ev("table(\"x 1\", 0, 1)").contains("unexpected"));
        assert!(ev("table(\"y = x\", 0, 1)").starts_with("ERR"));
        assert!(ev("table(\"table(\\\"x\\\", 0, 1)\", 0, 1)").starts_with("ERR"));
        assert!(ev("table(\"map('x', [x])\", 0, 1)").contains("cannot be nested"));
    }

    #[test]
    fn powers_list() {
        assert_eq!(ev("powers(5, 7)"), "[1, 5, 4, 6, 2, 3]");
        assert_eq!(ev("powers(-1, 5)"), "[1, 4, 1, 4]");
        assert_eq!(ev("powers(3, 2)"), "[1]");
        assert_eq!(ev("powers(5, 23) == table(\"modpow(5, x, 23)\", 0, 21)"), "true");
        assert!(ev("powers(2, 1)").contains("≥ 2"));
        assert!(ev("powers(2, 10^9)").contains("≤"));
    }

    fn plot_of(src: &str) -> Plot {
        match Env::new().eval_line(src) {
            Ok(Some(Value::Plot(p))) => p,
            other => panic!("expected a plot from {src}, got {other:?}"),
        }
    }

    #[test]
    fn plot_values() {
        let p = plot_of("plot([3, 1, 2])");
        assert_eq!(p.kind, PlotKind::Line);
        assert_eq!(p.title, "");
        assert_eq!(p.points, vec![[0.0, 3.0], [1.0, 1.0], [2.0, 2.0]]);

        let p = plot_of("plot([10, 20], [5, -5], \"my title\")");
        assert_eq!(p.title, "my title");
        assert_eq!(p.points, vec![[10.0, 5.0], [20.0, -5.0]]);

        let p = plot_of("scatter(range(0, 22), powers(5, 23), \"5^x mod 23\")");
        assert_eq!(p.kind, PlotKind::Scatter);
        assert_eq!(p.points.len(), 22);
        assert_eq!(p.points[1], [1.0, 5.0]);

        let p = plot_of("bar([4, 2], \"t\")");
        assert_eq!(p.kind, PlotKind::Bar);
        assert_eq!(p.points, vec![[0.0, 4.0], [1.0, 2.0]]);

        assert_eq!(ev("plot([1, 2, 3])"), "<line plot: 3 points>");
        assert_eq!(ev("bar([1], \"t\")"), "<bar plot \"t\": 1 points>");
        assert_eq!(ev("plot([])"), "<line plot: 0 points>");
        // A plot can be stored in a variable like any value.
        assert_eq!(ev("pl = scatter([1, 2]); pl"), "<scatter plot: 2 points>");
    }

    #[test]
    fn plot_errors() {
        assert!(ev("plot()").contains("usage"));
        assert!(ev("plot(\"only a title\")").contains("usage"));
        assert!(ev("plot([1], [2], [3])").contains("usage"));
        assert!(ev("plot([1, 2], [3])").contains("lengths differ"));
        assert!(ev("plot(5)").contains("expects lists"));
        assert!(ev("plot([1, \"a\"])").contains("expected integer"));
        assert!(ev("plot([10^400])").contains("too large"));
        assert!(ev("plot([1]) + 1").contains("expected integer, got plot"));
    }

    #[test]
    fn hashes_and_bytes() {
        assert_eq!(
            ev("sha256(\"abc\")"),
            "\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\""
        );
        assert_eq!(
            ev("sha3(\"abc\")"),
            "\"3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532\""
        );
        assert_eq!(
            ev("sha256(\"\")"),
            "\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\""
        );
        // A list of bytes hashes the same as the equivalent text.
        assert_eq!(ev("sha256(bytes(\"abc\")) == sha256(\"abc\")"), "true");
        assert!(ev("sha256(5)").contains("expects a string or a list"));
        assert!(ev("sha3([256])").contains("bytes 0..=255"));
        assert_eq!(ev("bytes(\"Hi!\")"), "[72, 105, 33]");
        assert_eq!(ev("bytes(\"é\")"), "[195, 169]");
        assert!(ev("bytes(1)").contains("expects a string"));
    }

    #[test]
    fn hex_conversion() {
        assert_eq!(ev("hex2int(\"0xff\")"), "255");
        assert_eq!(ev("hex2int(\"FF\")"), "255");
        assert_eq!(ev("hex2int(\"-0x1a\")"), "-26");
        assert_eq!(ev("hex2int(\"de_ad\")"), "57005");
        assert_eq!(ev("int2hex(255)"), "\"0xff\"");
        assert_eq!(ev("hex2int(int2hex(2^100 + 7)) == 2^100 + 7"), "true");
        assert!(ev("hex2int(\"xyz\")").contains("not a hex number"));
        assert!(ev("hex2int(\"\")").contains("not a hex number"));
        assert!(ev("hex2int(12)").contains("expects a string"));
    }

    #[test]
    fn bit_helpers() {
        assert_eq!(ev("xor(12, 10)"), "6");
        assert_eq!(ev("xor(2^200, 2^200)"), "0");
        assert_eq!(ev("xor([1, 2, 255], [1, 3, 15])"), "[0, 1, 240]");
        // One-time-pad style round trip on bytes.
        assert_eq!(
            ev("k = bytes(\"key\"); xor(xor(bytes(\"msg\"), k), k) == bytes(\"msg\")"),
            "true"
        );
        assert!(ev("xor([1], [1, 2])").contains("equal lengths"));
        assert!(ev("xor(-1, 2)").starts_with("ERR"));
        assert_eq!(ev("popcount(0)"), "0");
        assert_eq!(ev("popcount(255)"), "8");
        assert_eq!(ev("popcount(2^127 - 1)"), "127");
        assert!(ev("popcount(-3)").starts_with("ERR"));
        assert_eq!(ev("hamming(0b1011, 0b0010)"), "2");
        assert_eq!(ev("hamming(7, 7)"), "0");
        assert!(ev("hamming(1)").contains("takes 2"));
    }

    #[test]
    fn randint_range() {
        let mut e = Env::new();
        for _ in 0..200 {
            let v = e.eval_line("randint(-3, 3)").unwrap().unwrap();
            let Value::Int(i) = v else { panic!("not an int") };
            assert!((-3..=3).contains(&i.to_i64().unwrap()));
        }
        assert_eq!(ev("randint(5, 5)"), "5");
        assert!(ev("randint(10^40, 10^40 + 1) >= 10^40").contains("true"));
        assert!(ev("randint(3, 1)").contains("a ≤ b"));
    }

    #[test]
    fn every_listed_function_is_known() {
        // Each name in FUNCTIONS must reach a real implementation (not "unknown function").
        for (sig, _) in FUNCTIONS {
            for part in sig.split([',', '/']) {
                let Some(name) = part.trim().split('(').next().filter(|n| !n.is_empty()) else {
                    continue;
                };
                if !part.contains('(') {
                    continue;
                }
                let out = ev(&format!("{name}()"));
                assert!(!out.contains("unknown function"), "{name} is listed but unknown");
            }
        }
    }

    #[test]
    fn notebook_cells_carry_plots_and_exports() {
        let mut nb = Notebook::default();
        nb.run("ys = powers(5, 23)");
        nb.run("plot(ys, \"5^x mod 23\")");
        nb.run("1/0");
        assert!(nb.cells[0].plot.is_none());
        let p = nb.cells[1].plot.as_ref().expect("plot attached to cell");
        assert_eq!(p.points.len(), 22);
        assert_eq!(nb.cells[1].output, Ok("<line plot \"5^x mod 23\": 22 points>".into()));

        assert_eq!(nb.script(), "ys = powers(5, 23)\nplot(ys, \"5^x mod 23\")\n1/0\n");
        let t = nb.transcript();
        assert!(t.contains(">> 1/0\nerror: division by zero"));
        let md = nb.to_markdown();
        assert!(md.starts_with("# CryptoLab notebook session"));
        assert!(md.contains("## [3]"));
        assert!(md.contains("error: division by zero"));
        assert!(md.contains("line plot \"5^x mod 23\" with 22 points"));
        assert_eq!(md.matches("```").count(), 6);
    }

    #[test]
    fn run_script_skips_blanks_and_keeps_going() {
        let mut nb = Notebook::default();
        let n = nb.run_script("a = 2\n\n   \nfoo(1)\nb = a * 21\r\n# just a comment\n");
        assert_eq!(n, 4);
        assert_eq!(nb.cells.len(), 4);
        assert!(nb.cells[1].output.is_err());
        assert_eq!(nb.env.vars()["b"], vi(42));
        // Saving then re-running a script reproduces the session.
        let mut again = Notebook::default();
        again.run_script(&nb.script());
        assert_eq!(again.env.vars()["b"], vi(42));
        // Cap on number of lines.
        let mut big = Notebook::default();
        let long = "1\n".repeat(MAX_SCRIPT_LINES + 10);
        assert_eq!(big.run_script(&long), MAX_SCRIPT_LINES);
        assert_eq!(Notebook::default().script(), "\n");
    }

    #[test]
    fn semicolon_inside_a_comment_does_not_start_a_statement() {
        // Regression: `;` after `#` used to split, so "undefined" ran as a statement.
        let mut e = Env::new();
        let v = e.eval_line("a = 2 # note; undefined").unwrap().unwrap();
        assert_eq!(v.to_string(), "2");
        assert_eq!(ev("x = \"#;\"; x"), "\"#;\"");
        assert_eq!(ev("# only a comment; 1"), "");
    }

    #[test]
    fn powers_of_zero_and_unit_bases_skip_the_size_guard() {
        // Regression: 1^e and (-1)^e for large e were rejected as "~e bits".
        assert_eq!(ev("1^10000000"), "1");
        assert_eq!(ev("(-1)^10000001"), "-1");
        assert_eq!(ev("(-1)^(10^30)"), "1");
        assert_eq!(ev("0^10000000"), "0");
        assert_eq!(ev("0^0"), "1");
        assert_eq!(ev("(-1)^0"), "1");
        assert!(ev("2^10000000").contains("modpow"));
    }

    #[test]
    fn hex_bin_and_modulus_helpers() {
        assert_eq!(ev("hex(-26)"), "\"-0x1a\"");
        assert_eq!(ev("bin(0)"), "\"0b0\"");
        assert_eq!(ev("bin(-5)"), "\"-0b101\"");
        assert!(ev("mod(5, 0)").contains("modulus must be > 0"));
        assert!(ev("modinv(3, -7)").contains("modulus must be > 0"));
    }
}
