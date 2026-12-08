//! Number theory primitives with step-by-step traces for teaching.
//!
//! Everything here works on arbitrary-precision integers (`num-bigint`) so you
//! can explore both toy-sized and realistic-sized numbers. These functions are
//! for *learning*; they are not constant-time and must not be used to protect
//! real data.

use num_bigint::{BigInt, BigUint, RandBigInt, Sign};
use num_integer::Integer;
use num_traits::{One, Signed, ToPrimitive, Zero};

/// Small primes used for trial division and as deterministic Miller-Rabin bases.
pub const SMALL_PRIMES: [u32; 25] = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
];

/// Parse a decimal or `0x` hex integer (underscores and spaces allowed).
pub fn parse_biguint(s: &str) -> Result<BigUint, String> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace() && *c != '_').collect();
    if cleaned.is_empty() {
        return Err("empty number".into());
    }
    let (digits, radix) = match cleaned.strip_prefix("0x").or_else(|| cleaned.strip_prefix("0X")) {
        Some(h) => (h, 16),
        None => (cleaned.as_str(), 10),
    };
    BigUint::parse_bytes(digits.as_bytes(), radix).ok_or_else(|| format!("'{s}' is not a non-negative integer"))
}

/// Signed version of [`parse_biguint`].
pub fn parse_bigint(s: &str) -> Result<BigInt, String> {
    let t = s.trim();
    if let Some(rest) = t.strip_prefix('-') {
        Ok(-BigInt::from(parse_biguint(rest)?))
    } else {
        Ok(BigInt::from(parse_biguint(t)?))
    }
}

/// Mathematical modulo: result always in `0..m` (m > 0).
pub fn modulo(a: &BigInt, m: &BigInt) -> BigInt {
    let r = a % m;
    if r.is_negative() { r + m } else { r }
}

// ---------------------------------------------------------------------------
// GCD / extended GCD
// ---------------------------------------------------------------------------

/// One line of the Euclidean algorithm: `a = q*b + r`.
#[derive(Clone, Debug, PartialEq)]
pub struct GcdStep {
    pub a: BigUint,
    pub b: BigUint,
    pub q: BigUint,
    pub r: BigUint,
}

/// Euclid's algorithm, returning the gcd and every division step.
pub fn gcd_steps(a: &BigUint, b: &BigUint) -> (BigUint, Vec<GcdStep>) {
    let (mut a, mut b) = (a.clone(), b.clone());
    let mut steps = Vec::new();
    while !b.is_zero() {
        let (q, r) = a.div_rem(&b);
        steps.push(GcdStep {
            a: a.clone(),
            b: b.clone(),
            q,
            r: r.clone(),
        });
        a = b;
        b = r;
    }
    (a, steps)
}

/// One row of the extended Euclidean table: `r_i = s_i*a + t_i*b`.
#[derive(Clone, Debug, PartialEq)]
pub struct EgcdRow {
    pub q: Option<BigInt>,
    pub r: BigInt,
    pub s: BigInt,
    pub t: BigInt,
}

/// Result of the extended Euclidean algorithm: `g = x*a + y*b`.
#[derive(Clone, Debug)]
pub struct Egcd {
    pub g: BigInt,
    pub x: BigInt,
    pub y: BigInt,
    pub rows: Vec<EgcdRow>,
}

/// Extended Euclid with the full (q, r, s, t) table.
pub fn egcd(a: &BigInt, b: &BigInt) -> Egcd {
    let mut rows = vec![
        EgcdRow {
            q: None,
            r: a.clone(),
            s: BigInt::one(),
            t: BigInt::zero(),
        },
        EgcdRow {
            q: None,
            r: b.clone(),
            s: BigInt::zero(),
            t: BigInt::one(),
        },
    ];
    loop {
        let n = rows.len();
        let (prev, cur) = (&rows[n - 2], &rows[n - 1]);
        if cur.r.is_zero() {
            break;
        }
        let q = prev.r.div_floor(&cur.r);
        let row = EgcdRow {
            r: &prev.r - &q * &cur.r,
            s: &prev.s - &q * &cur.s,
            t: &prev.t - &q * &cur.t,
            q: Some(q),
        };
        rows.push(row);
    }
    let last = rows[rows.len() - 2].clone();
    // Normalise so gcd is non-negative.
    let (g, x, y) = if last.r.is_negative() {
        (-last.r, -last.s, -last.t)
    } else {
        (last.r, last.s, last.t)
    };
    Egcd { g, x, y, rows }
}

/// Modular inverse of `a` mod `m`, if `gcd(a, m) = 1`.
pub fn mod_inverse(a: &BigUint, m: &BigUint) -> Option<BigUint> {
    if m.is_zero() {
        return None;
    }
    let m_i = BigInt::from(m.clone());
    let e = egcd(&BigInt::from(a.clone()), &m_i);
    if !e.g.is_one() {
        return None;
    }
    modulo(&e.x, &m_i).to_biguint()
}

pub fn lcm(a: &BigUint, b: &BigUint) -> BigUint {
    if a.is_zero() || b.is_zero() {
        BigUint::zero()
    } else {
        a / a.gcd(b) * b
    }
}

// ---------------------------------------------------------------------------
// Modular exponentiation
// ---------------------------------------------------------------------------

/// One step of left-to-right square-and-multiply.
#[derive(Clone, Debug)]
pub struct PowStep {
    pub bit: bool,
    pub after_square: BigUint,
    pub after_multiply: Option<BigUint>,
}

/// `base^exp mod m` using square-and-multiply, recording each bit's work.
pub fn modpow_steps(base: &BigUint, exp: &BigUint, m: &BigUint) -> (BigUint, Vec<PowStep>) {
    assert!(!m.is_zero(), "modulus must be > 0");
    let b = base % m;
    let mut acc = BigUint::one() % m;
    let mut steps = Vec::new();
    for i in (0..exp.bits()).rev() {
        let bit = exp.bit(i);
        acc = (&acc * &acc) % m;
        let after_square = acc.clone();
        let after_multiply = if bit {
            acc = (&acc * &b) % m;
            Some(acc.clone())
        } else {
            None
        };
        steps.push(PowStep {
            bit,
            after_square,
            after_multiply,
        });
    }
    (acc, steps)
}

// ---------------------------------------------------------------------------
// Primality
// ---------------------------------------------------------------------------

/// Trace of a single Miller–Rabin round, for display.
#[derive(Clone, Debug)]
pub struct MrTrace {
    pub base: BigUint,
    pub s: u64,
    pub d: BigUint,
    pub sequence: Vec<BigUint>,
    pub passed: bool,
}

/// Run one Miller–Rabin round with base `a` on odd `n > 3`.
pub fn miller_rabin_round(n: &BigUint, a: &BigUint) -> MrTrace {
    let one = BigUint::one();
    let n1 = n - &one;
    let s = n1.trailing_zeros().unwrap_or(0);
    let d = &n1 >> s;
    let mut x = a.modpow(&d, n);
    let mut sequence = vec![x.clone()];
    let mut passed = x == one || x == n1;
    if !passed {
        for _ in 1..s {
            x = (&x * &x) % n;
            sequence.push(x.clone());
            if x == n1 {
                passed = true;
                break;
            }
            if x == one {
                break;
            }
        }
    }
    MrTrace {
        base: a.clone(),
        s,
        d,
        sequence,
        passed,
    }
}

/// Miller–Rabin primality test.
///
/// Uses the first 13 primes as bases (deterministic for n < 3.3·10^24) plus
/// `extra_random_rounds` random bases for larger inputs. Error probability for
/// a composite passing is at most 4^-(rounds).
pub fn is_probable_prime(n: &BigUint) -> bool {
    is_probable_prime_rounds(n, 16)
}

pub fn is_probable_prime_rounds(n: &BigUint, extra_random_rounds: usize) -> bool {
    let two = BigUint::from(2u32);
    if *n < two {
        return false;
    }
    for &p in SMALL_PRIMES.iter() {
        let p = BigUint::from(p);
        if *n == p {
            return true;
        }
        if (n % &p).is_zero() {
            return false;
        }
    }
    for &a in SMALL_PRIMES.iter().take(13) {
        if !miller_rabin_round(n, &BigUint::from(a)).passed {
            return false;
        }
    }
    if n.bits() > 81 {
        let mut rng = rand::thread_rng();
        let hi = n - &two;
        for _ in 0..extra_random_rounds {
            let a = rng.gen_biguint_range(&two, &hi);
            if !miller_rabin_round(n, &a).passed {
                return false;
            }
        }
    }
    true
}

/// Smallest probable prime strictly greater than `n`.
pub fn next_prime(n: &BigUint) -> BigUint {
    let two = BigUint::from(2u32);
    if *n < two {
        return two;
    }
    let mut c = n + 1u32;
    if c.is_even() && c != two {
        c += 1u32;
    }
    while !is_probable_prime(&c) {
        c += 2u32;
    }
    c
}

/// Largest prime strictly less than `n`, if any.
pub fn prev_prime(n: &BigUint) -> Option<BigUint> {
    if *n <= BigUint::from(2u32) {
        return None;
    }
    let mut c = n - 1u32;
    while c >= BigUint::from(2u32) {
        if is_probable_prime(&c) {
            return Some(c);
        }
        c -= 1u32;
    }
    None
}

/// Random probable prime with exactly `bits` bits (bits >= 2).
pub fn random_prime(bits: u64) -> BigUint {
    let bits = bits.max(2);
    let mut rng = rand::thread_rng();
    loop {
        let mut c = rng.gen_biguint(bits);
        c.set_bit(bits - 1, true); // exact size
        if bits > 2 {
            c.set_bit(0, true); // odd
        }
        if is_probable_prime(&c) {
            return c;
        }
    }
}

/// Sieve of Eratosthenes up to `limit` inclusive.
pub fn sieve(limit: usize) -> Vec<u64> {
    if limit < 2 {
        return vec![];
    }
    let mut is = vec![true; limit + 1];
    is[0] = false;
    is[1] = false;
    let mut i = 2;
    while i * i <= limit {
        if is[i] {
            let mut j = i * i;
            while j <= limit {
                is[j] = false;
                j += i;
            }
        }
        i += 1;
    }
    is.iter()
        .enumerate()
        .filter(|(_, p)| **p)
        .map(|(i, _)| i as u64)
        .collect()
}

// ---------------------------------------------------------------------------
// Factoring / totient / order
// ---------------------------------------------------------------------------

fn pollard_rho(n: &BigUint, max_iters: u64) -> Option<BigUint> {
    if n.is_even() {
        return Some(BigUint::from(2u32));
    }
    let mut rng = rand::thread_rng();
    for _attempt in 0..8 {
        let c = rng.gen_biguint_below(n);
        let f = |x: &BigUint| (x * x + &c) % n;
        let mut x = rng.gen_biguint_below(n);
        let mut y = x.clone();
        let mut d = BigUint::one();
        let mut it = 0u64;
        while d.is_one() && it < max_iters {
            x = f(&x);
            y = f(&f(&y));
            let diff = if x > y { &x - &y } else { &y - &x };
            d = diff.gcd(n);
            it += 1;
        }
        if !d.is_one() && &d != n {
            return Some(d);
        }
    }
    None
}

/// Prime factorisation as (prime, exponent) pairs, sorted.
///
/// Trial division then Pollard's rho. Returns `Err` if a large factor could
/// not be split within the iteration budget (this is exactly why RSA works!).
pub fn factorize(n: &BigUint) -> Result<Vec<(BigUint, u32)>, String> {
    let mut out: Vec<(BigUint, u32)> = Vec::new();
    if n.is_zero() {
        return Err("0 has no prime factorisation".into());
    }
    let mut stack = vec![n.clone()];
    let mut primes: Vec<BigUint> = Vec::new();
    // Trial division by small numbers first.
    let mut rest = n.clone();
    let mut p = 2u32;
    while p < 10_000 && BigUint::from(p) * BigUint::from(p) <= rest {
        while (&rest % p).is_zero() {
            primes.push(BigUint::from(p));
            rest /= p;
        }
        p += if p == 2 { 1 } else { 2 };
    }
    stack[0] = rest;
    while let Some(m) = stack.pop() {
        if m.is_one() {
            continue;
        }
        if is_probable_prime(&m) {
            primes.push(m);
            continue;
        }
        match pollard_rho(&m, 2_000_000) {
            Some(d) => {
                stack.push(&m / &d);
                stack.push(d);
            }
            None => {
                return Err(format!(
                    "could not factor {m} within budget (too large — that's the point of RSA!)"
                ));
            }
        }
    }
    primes.sort();
    for pr in primes {
        match out.last_mut() {
            Some((q, e)) if *q == pr => *e += 1,
            _ => out.push((pr, 1)),
        }
    }
    Ok(out)
}

/// Euler's totient φ(n).
pub fn euler_phi(n: &BigUint) -> Result<BigUint, String> {
    let f = factorize(n)?;
    let mut phi = n.clone();
    for (p, _) in f {
        phi = phi / &p * (&p - 1u32);
    }
    Ok(phi)
}

/// Multiplicative order of `a` mod `n` (smallest k>0 with a^k ≡ 1), if it exists.
pub fn multiplicative_order(a: &BigUint, n: &BigUint) -> Result<Option<BigUint>, String> {
    if !a.gcd(n).is_one() {
        return Ok(None);
    }
    let phi = euler_phi(n)?;
    let mut ord = phi.clone();
    for (p, _) in factorize(&phi)? {
        while (&ord % &p).is_zero() && a.modpow(&(&ord / &p), n).is_one() {
            ord /= &p;
        }
    }
    Ok(Some(ord))
}

/// Smallest primitive root (generator) modulo prime `p`.
pub fn primitive_root(p: &BigUint) -> Result<BigUint, String> {
    if !is_probable_prime(p) {
        return Err(format!("{p} is not prime"));
    }
    let two = BigUint::from(2u32);
    if *p == two {
        return Ok(BigUint::one());
    }
    let phi = p - 1u32;
    let factors = factorize(&phi)?;
    let mut g = two;
    while &g < p {
        if factors.iter().all(|(q, _)| !g.modpow(&(&phi / q), p).is_one()) {
            return Ok(g);
        }
        g += 1u32;
    }
    Err("no primitive root found".into())
}

/// Chinese Remainder Theorem: x ≡ r_i (mod m_i). Returns (x, M).
pub fn crt(residues: &[BigInt], moduli: &[BigInt]) -> Result<(BigInt, BigInt), String> {
    if residues.len() != moduli.len() || residues.is_empty() {
        return Err("crt needs equal-length, non-empty lists".into());
    }
    let mut x = BigInt::zero();
    let mut m = BigInt::one();
    for (r, mi) in residues.iter().zip(moduli) {
        if !mi.is_positive() {
            return Err("moduli must be positive".into());
        }
        // Solve x + m*k ≡ r (mod mi)
        let e = egcd(&m, mi);
        let diff = r - &x;
        if !(&diff % &e.g).is_zero() {
            return Err("no solution (moduli not compatible)".into());
        }
        let lcm = &m / &e.g * mi;
        let k = modulo(&(&diff / &e.g * &e.x), &(mi / &e.g));
        x = modulo(&(x + &m * k), &lcm);
        m = lcm;
    }
    Ok((x, m))
}

// ---------------------------------------------------------------------------
// Discrete logarithm
// ---------------------------------------------------------------------------

/// Solve g^x ≡ h (mod p) with baby-step giant-step. Works for p up to ~2^44.
/// Returns (x, operations) where operations counts multiplications done.
pub fn discrete_log_bsgs(g: u64, h: u64, p: u64) -> Option<(u64, u64)> {
    if p < 2 {
        return None;
    }
    let mulm = |a: u64, b: u64| ((a as u128 * b as u128) % p as u128) as u64;
    let m = (p as f64).sqrt().ceil() as u64;
    let mut table = std::collections::HashMap::with_capacity(m as usize);
    let mut e = 1u64 % p;
    let mut ops = 0u64;
    for j in 0..m {
        table.entry(e).or_insert(j);
        e = mulm(e, g % p);
        ops += 1;
    }
    // factor = g^(-m) = g^(m*(p-2)) for prime p
    let gm_inv = {
        let gi = BigUint::from(g).modpow(&BigUint::from(p - 2), &BigUint::from(p));
        gi.modpow(&BigUint::from(m), &BigUint::from(p)).to_u64()?
    };
    let mut gamma = h % p;
    for i in 0..m {
        if let Some(j) = table.get(&gamma) {
            return Some((i * m + j, ops));
        }
        gamma = mulm(gamma, gm_inv);
        ops += 1;
    }
    None
}

/// Brute-force discrete log: try x = 0, 1, 2, ... recording g^x mod p.
pub fn discrete_log_brute(g: u64, h: u64, p: u64, limit: u64) -> (Option<u64>, Vec<u64>) {
    let mut seq = Vec::new();
    if p < 2 {
        return (None, seq);
    }
    let mut v = 1 % p;
    for x in 0..limit.min(p) {
        seq.push(v);
        if v == h % p {
            return (Some(x), seq);
        }
        v = ((v as u128 * g as u128) % p as u128) as u64;
    }
    (None, seq)
}

/// Convert a BigInt to BigUint, clamping negatives to an error.
pub fn to_nonneg(v: &BigInt) -> Result<BigUint, String> {
    match v.sign() {
        Sign::Minus => Err(format!("expected non-negative integer, got {v}")),
        _ => Ok(v.magnitude().clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(n: u64) -> BigUint {
        BigUint::from(n)
    }

    #[test]
    fn gcd_and_steps() {
        let (g, steps) = gcd_steps(&b(1071), &b(462));
        assert_eq!(g, b(21));
        assert_eq!(steps.len(), 3);
    }

    #[test]
    fn egcd_bezout() {
        let e = egcd(&BigInt::from(240), &BigInt::from(46));
        assert_eq!(e.g, BigInt::from(2));
        assert_eq!(&e.x * 240 + &e.y * 46, e.g);
    }

    #[test]
    fn inverse() {
        assert_eq!(mod_inverse(&b(3), &b(11)), Some(b(4)));
        assert_eq!(mod_inverse(&b(17), &b(3120)), Some(b(2753)));
        assert_eq!(mod_inverse(&b(6), &b(9)), None);
    }

    #[test]
    fn modpow_matches_builtin() {
        let (r, steps) = modpow_steps(&b(5), &b(117), &b(19));
        assert_eq!(r, b(5).modpow(&b(117), &b(19)));
        assert_eq!(r, b(1));
        assert_eq!(steps.len(), 7);
    }

    #[test]
    fn primes() {
        assert!(is_probable_prime(&b(2)));
        assert!(is_probable_prime(&b(97)));
        assert!(!is_probable_prime(&b(561))); // Carmichael
        assert!(is_probable_prime(&b(2_147_483_647)));
        let m127 = (BigUint::one() << 127u32) - 1u32;
        assert!(is_probable_prime(&m127));
        assert!(!is_probable_prime(&(&m127 + 2u32)));
        assert_eq!(next_prime(&b(100)), b(101));
        assert_eq!(prev_prime(&b(100)), Some(b(97)));
        assert_eq!(sieve(30), vec![2, 3, 5, 7, 11, 13, 17, 19, 23, 29]);
        let p = random_prime(64);
        assert_eq!(p.bits(), 64);
        assert!(is_probable_prime(&p));
    }

    #[test]
    fn factor_and_phi() {
        let f = factorize(&b(360)).unwrap();
        assert_eq!(f, vec![(b(2), 3), (b(3), 2), (b(5), 1)]);
        assert_eq!(euler_phi(&b(36)).unwrap(), b(12));
        // semiprime needing rho
        let n = b(1_000_003) * b(1_000_033);
        let f = factorize(&n).unwrap();
        assert_eq!(f, vec![(b(1_000_003), 1), (b(1_000_033), 1)]);
    }

    #[test]
    fn order_and_root() {
        assert_eq!(primitive_root(&b(23)).unwrap(), b(5));
        assert_eq!(multiplicative_order(&b(2), &b(7)).unwrap(), Some(b(3)));
    }

    #[test]
    fn crt_works() {
        let (x, m) = crt(
            &[BigInt::from(2), BigInt::from(3), BigInt::from(2)],
            &[BigInt::from(3), BigInt::from(5), BigInt::from(7)],
        )
        .unwrap();
        assert_eq!((x, m), (BigInt::from(23), BigInt::from(105)));
    }

    #[test]
    fn dlog() {
        let p = 1_000_003u64;
        let g = 2u64;
        let x = 123_456u64;
        let h = b(g).modpow(&b(x), &b(p)).to_u64().unwrap();
        let (found, _) = discrete_log_bsgs(g, h, p).unwrap();
        assert_eq!(b(g).modpow(&b(found), &b(p)), b(h));
        let (bf, seq) = discrete_log_brute(5, 8, 23, 100);
        assert_eq!(bf, Some(6));
        assert_eq!(seq.len(), 7);
    }

    #[test]
    fn parsing() {
        assert_eq!(parse_biguint("0xff").unwrap(), b(255));
        assert_eq!(parse_biguint("1_000").unwrap(), b(1000));
        assert_eq!(parse_bigint("-5").unwrap(), BigInt::from(-5));
        assert!(parse_biguint("abc").is_err());
    }
}
