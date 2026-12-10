//! Lattice Lab: 2D lattices and toy Learning With Errors (LWE).
//!
//! Everything in here is EXPERIMENTAL — educational only, not for production.
//! The *real* post-quantum KEM is ML-KEM (FIPS 203); see [`ML_KEM_PARAMS`].
//!
//! Part 1 — 2D lattice geometry (floating point, via `nalgebra`):
//! * a lattice is every integer combination `c1·b1 + c2·b2` of two basis vectors;
//! * the determinant `|det [b1 b2]|` is the area of the fundamental parallelogram;
//! * Gauss/Lagrange reduction (= LLL in 2D) turns a "bad" (long, skinny) basis into a "good"
//!   (short, nearly orthogonal) one without changing the lattice;
//! * Babai rounding solves the closest-vector problem (CVP) well with a good basis and badly with a
//!   bad basis — this is exactly the trapdoor idea behind GGH and, in spirit, LWE schemes;
//! * the shortest vector (SVP) can be found by brute-force enumeration in 2D (exponential in high dimension!).
//!
//! Part 2 — toy LWE (integer arithmetic mod q):
//! * key generation `b = A·s + e (mod q)`;
//! * Regev-style encryption of single bits and decryption with a q/4 threshold;
//! * error-rate estimates for growing noise;
//! * the "no noise" attack: plain Gaussian elimination mod q recovers the secret.

use nalgebra::{Matrix2, Vector2};
use rand::{Rng, RngExt};

/// A 2D vector with `f64` coordinates.
pub type V2 = Vector2<f64>;

// ---------------------------------------------------------------------------------------------
// Part 1: 2D lattices
// ---------------------------------------------------------------------------------------------

/// A basis of a 2D lattice: two linearly independent vectors.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Basis2 {
    /// First basis vector.
    pub b1: V2,
    /// Second basis vector.
    pub b2: V2,
}

/// One lattice point together with the integer coefficients that produce it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LatticePoint {
    /// Coefficient of `b1`.
    pub c1: i64,
    /// Coefficient of `b2`.
    pub c2: i64,
    /// The point `c1·b1 + c2·b2`.
    pub p: V2,
}

/// Result of Babai's rounding algorithm.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BabaiResult {
    /// Real-valued coordinates of the target in this basis (before rounding).
    pub real_coeffs: V2,
    /// Rounded coefficient of `b1`.
    pub c1: i64,
    /// Rounded coefficient of `b2`.
    pub c2: i64,
    /// The lattice point `c1·b1 + c2·b2`.
    pub point: V2,
    /// Euclidean distance from the target to `point`.
    pub distance: f64,
}

/// One step of Gauss/Lagrange reduction (for the step-by-step display).
#[derive(Clone, Debug, PartialEq)]
pub struct ReductionStep {
    /// Human-readable explanation of what happened.
    pub description: String,
    /// The basis *after* this step.
    pub basis: Basis2,
}

/// Full trace of a reduction.
#[derive(Clone, Debug, PartialEq)]
pub struct Reduction {
    /// Every swap / size-reduction step in order.
    pub steps: Vec<ReductionStep>,
    /// The final, reduced basis.
    pub reduced: Basis2,
}

impl Basis2 {
    /// Builds a basis from two `(x, y)` pairs.
    pub fn new(b1: (f64, f64), b2: (f64, f64)) -> Self {
        Self {
            b1: V2::new(b1.0, b1.1),
            b2: V2::new(b2.0, b2.1),
        }
    }

    /// The basis matrix with `b1` and `b2` as *columns*.
    pub fn matrix(&self) -> Matrix2<f64> {
        Matrix2::from_columns(&[self.b1, self.b2])
    }

    /// Signed determinant `det [b1 b2]`.
    pub fn signed_det(&self) -> f64 {
        self.matrix().determinant()
    }

    /// `|det|` = area of the fundamental parallelogram = "volume" of the lattice.
    /// It is the same for every basis of the same lattice.
    pub fn determinant(&self) -> f64 {
        self.signed_det().abs()
    }

    /// True if the two vectors are (numerically) linearly independent.
    pub fn is_valid(&self) -> bool {
        let scale = self.b1.norm() * self.b2.norm();
        scale > 0.0 && self.determinant() > 1e-9 * scale
    }

    /// Hadamard ratio `H = (det / (|b1|·|b2|))^(1/2)` in `(0, 1]`.
    /// 1 means perfectly orthogonal ("good"), close to 0 means long and skinny ("bad").
    pub fn hadamard_ratio(&self) -> f64 {
        let prod = self.b1.norm() * self.b2.norm();
        if prod == 0.0 {
            return 0.0;
        }
        (self.determinant() / prod).sqrt()
    }

    /// Integer combination `c1·b1 + c2·b2`.
    pub fn combine(&self, c1: i64, c2: i64) -> V2 {
        self.b1 * c1 as f64 + self.b2 * c2 as f64
    }

    /// Real coordinates of `t` in this basis (solves `B·x = t`). `None` if the basis is degenerate.
    pub fn coordinates(&self, t: V2) -> Option<V2> {
        self.matrix().try_inverse().map(|inv| inv * t)
    }

    /// All lattice points inside the rectangle `[xmin, xmax] × [ymin, ymax]`.
    ///
    /// We bound the coefficient range by mapping the 4 corners through `B⁻¹` (the window is convex,
    /// so the coefficients of points inside lie between those of the corners). Capped at `max_points`.
    pub fn points_in_window(&self, xmin: f64, xmax: f64, ymin: f64, ymax: f64, max_points: usize) -> Vec<LatticePoint> {
        let Some(inv) = self.matrix().try_inverse() else {
            return Vec::new();
        };
        let corners = [
            V2::new(xmin, ymin),
            V2::new(xmin, ymax),
            V2::new(xmax, ymin),
            V2::new(xmax, ymax),
        ];
        let (mut lo1, mut hi1, mut lo2, mut hi2) = (f64::MAX, f64::MIN, f64::MAX, f64::MIN);
        for c in corners {
            let x = inv * c;
            lo1 = lo1.min(x.x);
            hi1 = hi1.max(x.x);
            lo2 = lo2.min(x.y);
            hi2 = hi2.max(x.y);
        }
        // Guard against absurd ranges (nearly-degenerate bases).
        let lim = 2000.0;
        let (lo1, hi1) = (lo1.floor().max(-lim) as i64, hi1.ceil().min(lim) as i64);
        let (lo2, hi2) = (lo2.floor().max(-lim) as i64, hi2.ceil().min(lim) as i64);
        let mut out = Vec::new();
        for c1 in lo1..=hi1 {
            for c2 in lo2..=hi2 {
                let p = self.combine(c1, c2);
                if p.x >= xmin && p.x <= xmax && p.y >= ymin && p.y <= ymax {
                    out.push(LatticePoint { c1, c2, p });
                    if out.len() >= max_points {
                        return out;
                    }
                }
            }
        }
        out
    }

    /// Babai's rounding: write `t` in basis coordinates, round each coordinate to the nearest integer.
    /// Works well when the basis is nearly orthogonal; can be far off for a skinny basis.
    pub fn babai_round(&self, t: V2) -> Option<BabaiResult> {
        let x = self.coordinates(t)?;
        let (c1, c2) = (x.x.round() as i64, x.y.round() as i64);
        let point = self.combine(c1, c2);
        Some(BabaiResult {
            real_coeffs: x,
            c1,
            c2,
            point,
            distance: (point - t).norm(),
        })
    }

    /// Basis multiplied by an integer unimodular matrix `U = [[k, k-1], [k+1, k]]` (`det U = 1`).
    /// The result spans *the same lattice* but is a terrible ("bad") basis for `k ≥ 2`.
    /// New vectors: `b1' = k·b1 + (k+1)·b2`, `b2' = (k-1)·b1 + k·b2`.
    pub fn scrambled(&self, k: i64) -> Basis2 {
        Basis2 {
            b1: self.combine(k, k + 1),
            b2: self.combine(k - 1, k),
        }
    }
}

/// Gauss/Lagrange reduction — the 2D special case of LLL.
///
/// Repeat: make `|b1| ≤ |b2|`, then subtract the nearest-integer multiple
/// `m = round(⟨b1,b2⟩/|b1|²)` of `b1` from `b2`. Stops when `m = 0`. The output's `b1` is a
/// shortest nonzero lattice vector. Each step is an integer unimodular operation, so the
/// lattice (and `|det|`) never changes.
pub fn gauss_reduce(basis: Basis2) -> Reduction {
    let mut b = basis;
    let mut steps = Vec::new();
    // Safety cap: each iteration shrinks the basis, but floating-point edge cases shouldn't hang the UI.
    for _ in 0..1000 {
        if b.b1.norm_squared() > b.b2.norm_squared() {
            std::mem::swap(&mut b.b1, &mut b.b2);
            steps.push(ReductionStep {
                description: format!("swap: b1 is now the shorter vector (|b1| = {:.3})", b.b1.norm()),
                basis: b,
            });
        }
        let n1 = b.b1.norm_squared();
        if n1 == 0.0 {
            break;
        }
        let m = (b.b1.dot(&b.b2) / n1).round();
        if m == 0.0 {
            steps.push(ReductionStep {
                description: "done: |⟨b1,b2⟩| ≤ |b1|²/2 and |b1| ≤ |b2| → reduced".to_string(),
                basis: b,
            });
            break;
        }
        b.b2 -= b.b1 * m;
        steps.push(ReductionStep {
            description: format!("b2 ← b2 − ({m})·b1   (|b2| = {:.3})", b.b2.norm()),
            basis: b,
        });
    }
    Reduction { steps, reduced: b }
}

/// Exact shortest nonzero vector by enumeration.
///
/// Any `v = B·c` has `c = B⁻¹·v`, so `|c_i| ≤ |row_i(B⁻¹)|·|v|`. Since the shortest vector is no
/// longer than `min(|b1|, |b2|)`, we only need to try a finite box of coefficients.
/// (In dimension n this box grows exponentially — that is why SVP is hard.)
pub fn shortest_vector(basis: &Basis2) -> Option<LatticePoint> {
    let inv = basis.matrix().try_inverse()?;
    let bound = basis.b1.norm().min(basis.b2.norm());
    let r1 = ((inv.row(0).norm() * bound).ceil() as i64).min(5000);
    let r2 = ((inv.row(1).norm() * bound).ceil() as i64).min(5000);
    // The trivial combination (the zero vector) is not a candidate.
    best_in_box(basis, -r1..=r1, -r2..=r2, |lp| {
        ((lp.c1, lp.c2) != (0, 0)).then(|| lp.p.norm_squared())
    })
}

/// Exact closest lattice vector to `t` by enumeration (the ground truth for checking Babai).
///
/// Uses the Babai distance `d` as a radius: the answer `v` satisfies `|v − t| ≤ d`, so each
/// coefficient lies in `[row_i·t − |row_i|·d, row_i·t + |row_i|·d]`.
pub fn closest_vector(basis: &Basis2, t: V2) -> Option<LatticePoint> {
    let inv = basis.matrix().try_inverse()?;
    let d = basis.babai_round(t)?.distance;
    let x = inv * t;
    let w1 = (inv.row(0).norm() * d).min(5000.0);
    let w2 = (inv.row(1).norm() * d).min(5000.0);
    best_in_box(
        basis,
        (x.x - w1).floor() as i64..=(x.x + w1).ceil() as i64,
        (x.y - w2).floor() as i64..=(x.y + w2).ceil() as i64,
        |lp| Some((lp.p - t).norm_squared()),
    )
}

/// The lattice point with the smallest `cost` over a box of coefficients; points whose cost is
/// `None` are skipped. Returns `None` if no candidate remains.
///
/// Ties within `1e-9` keep the first point found, so results are deterministic.
fn best_in_box(
    basis: &Basis2,
    c1_range: std::ops::RangeInclusive<i64>,
    c2_range: std::ops::RangeInclusive<i64>,
    cost: impl Fn(&LatticePoint) -> Option<f64>,
) -> Option<LatticePoint> {
    let mut best: Option<(LatticePoint, f64)> = None;
    for c1 in c1_range {
        for c2 in c2_range.clone() {
            let lp = LatticePoint {
                c1,
                c2,
                p: basis.combine(c1, c2),
            };
            if let Some(c) = cost(&lp)
                && best.is_none_or(|(_, bc)| c < bc - 1e-9)
            {
                best = Some((lp, c));
            }
        }
    }
    best.map(|(lp, _)| lp)
}

// ---------------------------------------------------------------------------------------------
// Part 2: toy LWE (Regev encryption)
// ---------------------------------------------------------------------------------------------

/// The seeded random generator used by the LWE playground (re-exported so the GUI crate
/// doesn't need its own `rand` dependency).
pub type LabRng = rand::rngs::StdRng;

/// A reproducible RNG from a seed.
pub fn lab_rng(seed: u64) -> LabRng {
    use rand::SeedableRng;
    LabRng::seed_from_u64(seed)
}

/// Reduce `x` into `[0, q)`.
///
/// # Panics
///
/// Panics if `q` is zero.
pub fn modq(x: i64, q: i64) -> i64 {
    x.rem_euclid(q)
}

/// Map a residue to the "centered" range `(−q/2, q/2]`.
pub fn centered(x: i64, q: i64) -> i64 {
    let r = modq(x, q);
    if r > q / 2 { r - q } else { r }
}

/// Deterministic primality test for a modulus `q` (negative numbers are not prime).
///
/// Delegates to [`crate::ec::is_prime_u64`].
pub fn is_prime(n: i64) -> bool {
    u64::try_from(n).is_ok_and(crate::ec::is_prime_u64)
}

/// Smallest prime `≥ n`.
pub fn next_prime(n: i64) -> i64 {
    let mut p = n.max(2);
    while !is_prime(p) {
        p += 1;
    }
    p
}

/// Modular inverse of `a` mod `q > 0` via the extended Euclidean algorithm.
///
/// # Panics
///
/// Panics if `q` is zero.
pub fn mod_inverse(a: i64, q: i64) -> Option<i64> {
    let (mut old_r, mut r) = (modq(a, q), q);
    let (mut old_s, mut s) = (1i64, 0i64);
    while r != 0 {
        let quo = old_r / r;
        (old_r, r) = (r, old_r - quo * r);
        (old_s, s) = (s, old_s - quo * s);
    }
    if old_r == 1 { Some(modq(old_s, q)) } else { None }
}

/// Sample from a rounded Gaussian with standard deviation `sigma` (Box–Muller transform).
/// `sigma <= 0` gives exactly 0 (no noise).
pub fn sample_noise<R: Rng>(rng: &mut R, sigma: f64) -> i64 {
    if sigma <= 0.0 {
        return 0;
    }
    let u1: f64 = rng.random_range(f64::MIN_POSITIVE..1.0);
    let u2: f64 = rng.random_range(0.0..1.0);
    let z = (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos();
    (z * sigma).round() as i64
}

/// LWE parameters.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LweParams {
    /// Secret dimension.
    pub n: usize,
    /// Number of samples (rows of A).
    pub m: usize,
    /// Modulus (prime, so Gaussian elimination works).
    pub q: i64,
    /// Standard deviation of the error distribution.
    pub sigma: f64,
}

impl Default for LweParams {
    fn default() -> Self {
        Self {
            n: 8,
            m: 24,
            q: 3329,
            sigma: 2.0,
        }
    }
}

/// An LWE key pair: public `(A, b)` and secret `s`; `e` is kept only for teaching.
#[derive(Clone, Debug, PartialEq)]
pub struct LweKey {
    /// Parameters the key was generated with.
    pub params: LweParams,
    /// m×n public matrix, entries in [0, q).
    pub a: Vec<Vec<i64>>,
    /// Secret vector (length n), uniform in [0, q).
    pub s: Vec<i64>,
    /// Error vector (length m), small, centered.
    pub e: Vec<i64>,
    /// b = A·s + e mod q (length m).
    pub b: Vec<i64>,
}

/// A Regev ciphertext for one bit.
#[derive(Clone, Debug, PartialEq)]
pub struct LweCiphertext {
    /// u = Aᵀ·r mod q (length n).
    pub u: Vec<i64>,
    /// v = ⟨b, r⟩ + bit·⌊q/2⌋ mod q.
    pub v: i64,
    /// The random 0/1 selection vector r (kept only for teaching: lets us show the exact noise).
    pub r: Vec<i64>,
}

/// Everything that happens inside a decryption, for display.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DecryptTrace {
    /// d = v − ⟨u, s⟩ mod q, in [0, q).
    pub d: i64,
    /// d mapped to (−q/2, q/2].
    pub d_centered: i64,
    /// The decrypted bit: 1 iff `|d_centered| > q/4`.
    pub bit: u8,
    /// Accumulated noise ⟨e, r⟩ (only computable because we kept e and r).
    pub noise: i64,
    /// Decision threshold q/4.
    pub threshold: f64,
}

/// `⟨x, y⟩ mod q`, reducing after every term so it never overflows for small `q`.
fn dot_mod(x: &[i64], y: &[i64], q: i64) -> i64 {
    x.iter().zip(y).fold(0i64, |acc, (a, b)| modq(acc + modq(a * b, q), q))
}

/// Key generation: random `A` and `s`, small `e`, and `b = A·s + e mod q`.
pub fn lwe_keygen<R: Rng>(rng: &mut R, params: LweParams) -> LweKey {
    let LweParams { n, m, q, sigma } = params;
    let a: Vec<Vec<i64>> = (0..m)
        .map(|_| (0..n).map(|_| rng.random_range(0..q)).collect())
        .collect();
    let s: Vec<i64> = (0..n).map(|_| rng.random_range(0..q)).collect();
    let e: Vec<i64> = (0..m).map(|_| sample_noise(rng, sigma)).collect();
    let b = a
        .iter()
        .zip(&e)
        .map(|(row, ei)| modq(dot_mod(row, &s, q) + ei, q))
        .collect();
    LweKey { params, a, s, e, b }
}

/// Regev encryption of one bit: pick a random subset `r` of the samples and add them up.
pub fn lwe_encrypt<R: Rng>(rng: &mut R, key: &LweKey, bit: u8) -> LweCiphertext {
    let q = key.params.q;
    let n = key.params.n;
    let r: Vec<i64> = (0..key.a.len()).map(|_| rng.random_range(0..2)).collect();
    let mut u = vec![0i64; n];
    for (row, ri) in key.a.iter().zip(&r) {
        if *ri == 1 {
            for (uj, aij) in u.iter_mut().zip(row) {
                *uj = modq(*uj + aij, q);
            }
        }
    }
    let v = modq(dot_mod(&key.b, &r, q) + (bit as i64 & 1) * (q / 2), q);
    LweCiphertext { u, v, r }
}

/// Decryption: `d = v − ⟨u, s⟩ = ⟨e, r⟩ + bit·⌊q/2⌋ (mod q)`. Small noise → `d` near 0 or near `q/2`.
pub fn lwe_decrypt(key: &LweKey, ct: &LweCiphertext) -> DecryptTrace {
    let q = key.params.q;
    let d = modq(ct.v - dot_mod(&ct.u, &key.s, q), q);
    let dc = centered(d, q);
    let threshold = q as f64 / 4.0;
    let bit = u8::from((dc.abs() as f64) > threshold);
    let noise: i64 = key.e.iter().zip(&ct.r).map(|(e, r)| e * r).sum();
    DecryptTrace {
        d,
        d_centered: dc,
        bit,
        noise,
        threshold,
    }
}

/// Encrypts every bit of `msg` (LSB first per byte), decrypts and returns `(recovered bytes, bit errors)`.
pub fn lwe_roundtrip_message<R: Rng>(rng: &mut R, key: &LweKey, msg: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(msg.len());
    let mut errors = 0;
    for &byte in msg {
        let mut rec = 0u8;
        for i in 0..8 {
            let bit = (byte >> i) & 1;
            let got = lwe_decrypt(key, &lwe_encrypt(rng, key, bit)).bit;
            if got != bit {
                errors += 1;
            }
            rec |= got << i;
        }
        out.push(rec);
    }
    (out, errors)
}

/// One sample for the decryption histogram: the bit that was sent and the centered `d` value.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DecryptionSample {
    /// The plaintext bit that was encrypted.
    pub bit: u8,
    /// Centered decryption value `d` in `(−q/2, q/2]`.
    pub d_centered: i64,
    /// Whether decryption recovered `bit`.
    pub correct: bool,
}

/// Encrypt `trials` random bits under `key`, decrypt, and record the d values.
pub fn lwe_decrypt_samples<R: Rng>(rng: &mut R, key: &LweKey, trials: usize) -> Vec<DecryptionSample> {
    (0..trials)
        .map(|_| {
            let bit = rng.random_range(0..2u8);
            let tr = lwe_decrypt(key, &lwe_encrypt(rng, key, bit));
            DecryptionSample {
                bit,
                d_centered: tr.d_centered,
                correct: tr.bit == bit,
            }
        })
        .collect()
}

/// Estimate the decryption error rate (fresh key per `trials_per_key` encryptions).
pub fn lwe_error_rate<R: Rng>(rng: &mut R, params: LweParams, keys: usize, trials_per_key: usize) -> f64 {
    let mut errors = 0usize;
    let mut total = 0usize;
    for _ in 0..keys.max(1) {
        let key = lwe_keygen(rng, params);
        for s in lwe_decrypt_samples(rng, &key, trials_per_key) {
            total += 1;
            if !s.correct {
                errors += 1;
            }
        }
    }
    errors as f64 / total.max(1) as f64
}

/// Error rate as a function of σ: returns `(σ, error rate)` pairs.
pub fn lwe_error_curve<R: Rng>(
    rng: &mut R,
    base: LweParams,
    sigmas: &[f64],
    keys: usize,
    trials_per_key: usize,
) -> Vec<(f64, f64)> {
    sigmas
        .iter()
        .map(|&sigma| {
            (
                sigma,
                lwe_error_rate(rng, LweParams { sigma, ..base }, keys, trials_per_key),
            )
        })
        .collect()
}

/// Rough theoretical noise standard deviation after encryption: `⟨e, r⟩` sums ~`m/2` Gaussians,
/// so its σ is about `σ·sqrt(m/2)`. Decryption fails when this exceeds `q/4`.
pub fn lwe_noise_std(params: LweParams) -> f64 {
    params.sigma * (params.m as f64 / 2.0).sqrt()
}

/// Complementary error function `erfc(x)`, shared with the cipher lab's statistical tests.
pub use crate::cipher::erfc;

/// Predicted decryption error rate, treating the accumulated noise ⟨e, r⟩ as a Gaussian with
/// std [`lwe_noise_std`]: `P(|noise| > q/4) = erfc((q/4) / (σ_total·√2))`.
pub fn lwe_predicted_error_rate(params: LweParams) -> f64 {
    let st = lwe_noise_std(params);
    if st <= 0.0 {
        return 0.0;
    }
    erfc(params.q as f64 / 4.0 / (st * std::f64::consts::SQRT_2)).min(1.0)
}

/// Solve `A·x = b (mod q)` for a prime `q` by Gaussian elimination (row reduction).
///
/// Returns `None` if the system is inconsistent or `A` does not have full column rank mod `q`.
/// With *noise-free* LWE samples (`b = A·s`) this recovers `s` exactly — that is why LWE needs the noise.
pub fn solve_mod_q(a: &[Vec<i64>], b: &[i64], q: i64) -> Option<Vec<i64>> {
    let rows = a.len();
    let cols = a.first()?.len();
    if rows != b.len() || rows < cols {
        return None;
    }
    // Augmented matrix [A | b], reduced mod q.
    let mut m: Vec<Vec<i64>> = a
        .iter()
        .zip(b)
        .map(|(row, bi)| {
            let mut r: Vec<i64> = row.iter().map(|x| modq(*x, q)).collect();
            r.push(modq(*bi, q));
            r
        })
        .collect();
    for col in 0..cols {
        // Find a pivot row with a nonzero entry in this column.
        let pivot = (col..rows).find(|&r| m[r][col] != 0)?;
        m.swap(col, pivot);
        // Scale the pivot row so the pivot becomes 1.
        let inv = mod_inverse(m[col][col], q)?;
        for x in &mut m[col] {
            *x = modq(*x * inv, q);
        }
        // Eliminate this column from every other row.
        let pivot_row = m[col].clone();
        for (r, row) in m.iter_mut().enumerate() {
            if r != col && row[col] != 0 {
                let f = row[col];
                for (x, p) in row.iter_mut().zip(&pivot_row) {
                    *x = modq(*x - f * p, q);
                }
            }
        }
    }
    // Leftover rows must read 0 = 0, otherwise the system is inconsistent (e.g. noisy samples).
    if m[cols..].iter().any(|row| row[cols] != 0) {
        return None;
    }
    Some((0..cols).map(|i| m[i][cols]).collect())
}

/// Result of the "Gaussian elimination" attack on LWE samples.
#[derive(Clone, Debug, PartialEq)]
pub struct AttackResult {
    /// Solution of the first `n` equations (always exists if that `n×n` block is invertible).
    pub candidate: Option<Vec<i64>>,
    /// True if `candidate` equals the real secret.
    pub recovered_secret: bool,
    /// How many of all `m` equations the candidate satisfies exactly.
    pub equations_satisfied: usize,
    /// Is the whole `m`-equation system consistent?
    pub full_system_consistent: bool,
}

/// Try to recover `s` from `(A, b)` by Gaussian elimination. Works when σ = 0, fails with noise.
pub fn gaussian_attack(key: &LweKey) -> AttackResult {
    let q = key.params.q;
    let n = key.params.n;
    let k = n.min(key.a.len());
    let candidate = solve_mod_q(&key.a[..k], &key.b[..k], q);
    let equations_satisfied = candidate.as_ref().map_or(0, |c| {
        key.a
            .iter()
            .zip(&key.b)
            .filter(|(row, bi)| dot_mod(row, c, q) == **bi)
            .count()
    });
    let full_system_consistent = solve_mod_q(&key.a, &key.b, q).is_some();
    AttackResult {
        recovered_secret: candidate.as_deref() == Some(&key.s[..]),
        candidate,
        equations_satisfied,
        full_system_consistent,
    }
}

// ---------------------------------------------------------------------------------------------
// ML-KEM parameters (FIPS 203) — the VETTED real-world scheme.
// ---------------------------------------------------------------------------------------------

/// One ML-KEM parameter set from FIPS 203, Table 2/3.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MlKemParams {
    /// Parameter-set name, e.g. `"ML-KEM-768"`.
    pub name: &'static str,
    /// Polynomial degree (ring `Z_q[X]/(X^n + 1)`).
    pub n: usize,
    /// Module rank: vectors have k polynomials → effective LWE dimension k·n.
    pub k: usize,
    /// Coefficient modulus (3329 for every ML-KEM set).
    pub q: u32,
    /// CBD parameter for the secret and key-generation noise.
    pub eta1: u32,
    /// CBD parameter for the encryption noise.
    pub eta2: u32,
    /// Bits per coefficient when compressing ciphertext vector `u`.
    pub du: u32,
    /// Bits per coefficient when compressing ciphertext polynomial `v`.
    pub dv: u32,
    /// Encapsulation (public) key size in bytes.
    pub ek_bytes: usize,
    /// Decapsulation (private) key size in bytes.
    pub dk_bytes: usize,
    /// Ciphertext size in bytes.
    pub ct_bytes: usize,
    /// Shared secret size in bytes.
    pub shared_secret_bytes: usize,
    /// NIST security category (1 ≈ AES-128, 3 ≈ AES-192, 5 ≈ AES-256).
    pub nist_category: u8,
}

/// The three standardized ML-KEM parameter sets: 512, 768 and 1024.
pub const ML_KEM_PARAMS: [MlKemParams; 3] = [
    MlKemParams {
        name: "ML-KEM-512",
        n: 256,
        k: 2,
        q: 3329,
        eta1: 3,
        eta2: 2,
        du: 10,
        dv: 4,
        ek_bytes: 800,
        dk_bytes: 1632,
        ct_bytes: 768,
        shared_secret_bytes: 32,
        nist_category: 1,
    },
    MlKemParams {
        name: "ML-KEM-768",
        n: 256,
        k: 3,
        q: 3329,
        eta1: 2,
        eta2: 2,
        du: 10,
        dv: 4,
        ek_bytes: 1184,
        dk_bytes: 2400,
        ct_bytes: 1088,
        shared_secret_bytes: 32,
        nist_category: 3,
    },
    MlKemParams {
        name: "ML-KEM-1024",
        n: 256,
        k: 4,
        q: 3329,
        eta1: 2,
        eta2: 2,
        du: 11,
        dv: 5,
        ek_bytes: 1568,
        dk_bytes: 3168,
        ct_bytes: 1568,
        shared_secret_bytes: 32,
        nist_category: 5,
    },
];

/// The demo lattice used on first open: a nice basis and a target where the bad basis fails.
pub fn demo_good_basis() -> Basis2 {
    Basis2::new((5.0, 1.0), (-1.0, 4.0))
}

/// Demo target point (chosen so Babai with the scrambled basis misses the true closest point).
pub fn demo_target() -> V2 {
    V2::new(7.6, 6.3)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn determinant_and_hadamard() {
        let b = demo_good_basis();
        assert!((b.determinant() - 21.0).abs() < 1e-9);
        let h = b.hadamard_ratio();
        assert!(h > 0.9 && h <= 1.0);
        let bad = b.scrambled(5);
        assert!((bad.determinant() - 21.0).abs() < 1e-6, "unimodular change keeps det");
        assert!(bad.hadamard_ratio() < 0.3);
    }

    #[test]
    fn reduction_preserves_determinant_and_finds_shortest() {
        for k in 2..8 {
            let bad = demo_good_basis().scrambled(k);
            let red = gauss_reduce(bad);
            assert!((red.reduced.determinant() - bad.determinant()).abs() < 1e-6);
            assert!(!red.steps.is_empty());
            assert!(red.reduced.hadamard_ratio() > 0.9);
            let sv = shortest_vector(&bad).expect("valid basis");
            assert!((red.reduced.b1.norm() - sv.p.norm()).abs() < 1e-6);
        }
    }

    #[test]
    fn points_in_window_are_lattice_points() {
        let b = demo_good_basis().scrambled(3);
        let pts = b.points_in_window(-10.0, 10.0, -10.0, 10.0, 10_000);
        // Area 400 / det 21 ≈ 19 points.
        assert!(pts.len() > 12 && pts.len() < 28, "got {}", pts.len());
        assert!(pts.iter().any(|p| p.p.norm() < 1e-9));
    }

    #[test]
    fn babai_good_basis_finds_true_closest_bad_does_not() {
        let good = demo_good_basis();
        let bad = good.scrambled(5);
        let t = demo_target();
        let truth = closest_vector(&good, t).expect("cvp");
        let g = good.babai_round(t).expect("babai");
        assert!((g.point - truth.p).norm() < 1e-9);
        let bb = bad.babai_round(t).expect("babai");
        assert!(
            bb.distance > g.distance + 1.0,
            "bad basis should miss: {} vs {}",
            bb.distance,
            g.distance
        );
        // Reducing the bad basis fixes Babai.
        let red = gauss_reduce(bad).reduced;
        let r = red.babai_round(t).expect("babai");
        assert!((r.point - truth.p).norm() < 1e-9);
        // Same lattice: exact CVP agrees for both bases.
        let truth_bad = closest_vector(&bad, t).expect("cvp");
        assert!((truth_bad.p - truth.p).norm() < 1e-9);
    }

    #[test]
    fn babai_reduced_basis_random_targets() {
        let mut rng = StdRng::seed_from_u64(7);
        let red = gauss_reduce(Basis2::new((3.0, 0.5), (1.0, 2.5)).scrambled(4)).reduced;
        for _ in 0..200 {
            let t = V2::new(rng.random_range(-20.0..20.0), rng.random_range(-20.0..20.0));
            let b = red.babai_round(t).expect("babai");
            let truth = closest_vector(&red, t).expect("cvp");
            // Rounding with a reduced basis is within a small factor of optimal in 2D.
            assert!(b.distance <= truth.p.metric_distance(&t) * 2.0 + 1e-9);
        }
    }

    #[test]
    fn modular_helpers() {
        assert_eq!(centered(3328, 3329), -1);
        assert_eq!(centered(1664, 3329), 1664);
        assert_eq!(mod_inverse(3, 97), Some(65));
        assert!(is_prime(3329) && !is_prime(3330));
        assert_eq!(next_prime(90), 97);
        assert!(!is_prime(-7) && !is_prime(0) && !is_prime(1) && is_prime(2));
    }

    #[test]
    fn shortest_vector_never_returns_zero() {
        let b = Basis2::new((1.0, 0.0), (0.0, 1.0));
        let sv = shortest_vector(&b).expect("valid basis");
        assert!((sv.p.norm() - 1.0).abs() < 1e-12);
        assert_ne!((sv.c1, sv.c2), (0, 0));
    }

    #[test]
    fn lwe_small_noise_decrypts_correctly() {
        let mut rng = StdRng::seed_from_u64(1);
        let key = lwe_keygen(
            &mut rng,
            LweParams {
                n: 8,
                m: 24,
                q: 3329,
                sigma: 2.0,
            },
        );
        for i in 0..500 {
            let bit = (i % 2) as u8;
            let ct = lwe_encrypt(&mut rng, &key, bit);
            let tr = lwe_decrypt(&key, &ct);
            assert_eq!(tr.bit, bit);
            // d is exactly the noise plus bit·⌊q/2⌋.
            assert_eq!(tr.d, modq(tr.noise + bit as i64 * (3329 / 2), 3329));
        }
        let (rec, errs) = lwe_roundtrip_message(&mut rng, &key, b"PQC!");
        assert_eq!(errs, 0);
        assert_eq!(rec, b"PQC!");
    }

    #[test]
    fn lwe_large_noise_fails_often() {
        let mut rng = StdRng::seed_from_u64(2);
        let p = LweParams {
            n: 8,
            m: 24,
            q: 97,
            sigma: 20.0,
        };
        let rate = lwe_error_rate(&mut rng, p, 3, 300);
        assert!(rate > 0.2, "rate {rate}");
        let small = lwe_error_rate(
            &mut rng,
            LweParams {
                sigma: 1.0,
                q: 3329,
                ..p
            },
            3,
            300,
        );
        assert_eq!(small, 0.0);
    }

    #[test]
    fn gaussian_elimination_solves_and_attack_recovers_s_without_noise() {
        let mut rng = StdRng::seed_from_u64(3);
        for &q in &[97i64, 3329] {
            let key = lwe_keygen(
                &mut rng,
                LweParams {
                    n: 8,
                    m: 16,
                    q,
                    sigma: 0.0,
                },
            );
            let att = gaussian_attack(&key);
            assert!(att.recovered_secret, "q = {q}");
            assert!(att.full_system_consistent);
            assert_eq!(att.equations_satisfied, 16);
        }
    }

    #[test]
    fn attack_fails_with_noise() {
        let mut rng = StdRng::seed_from_u64(4);
        let key = lwe_keygen(
            &mut rng,
            LweParams {
                n: 8,
                m: 24,
                q: 3329,
                sigma: 3.0,
            },
        );
        let att = gaussian_attack(&key);
        assert!(!att.recovered_secret);
        assert!(!att.full_system_consistent);
        assert!(att.equations_satisfied < 24);
    }

    #[test]
    fn erfc_and_prediction() {
        assert!((erfc(0.0) - 1.0).abs() < 1e-6);
        assert!((erfc(1.0) - 0.157_299_2).abs() < 1e-6);
        assert!((erfc(-1.0) - 1.842_700_8).abs() < 1e-6);
        let p = LweParams::default();
        assert!(lwe_predicted_error_rate(p) < 1e-9);
        assert!(lwe_predicted_error_rate(LweParams { sigma: 400.0, ..p }) > 0.1);
    }

    #[test]
    fn ml_kem_table() {
        let p = ML_KEM_PARAMS[1];
        assert_eq!(
            (p.name, p.k, p.n, p.q, p.ek_bytes, p.ct_bytes),
            ("ML-KEM-768", 3, 256, 3329, 1184, 1088)
        );
    }
}
