//! Elliptic curves  y² = x³ + a·x + b  — over the real numbers (for pictures) and over
//! small prime fields `F_p` (for the actual group arithmetic that cryptography uses).
//!
//! Three parts:
//! 1. [`RealCurve`] — f64 geometry: discriminant, plot samples, chord/tangent addition.
//! 2. [`FpCurve`]   — exact arithmetic mod a small prime p (u64 values, u128 products):
//!    enumerate points, group order, add/double/negate, double-and-add with a trace,
//!    point orders, generators, Hasse bound.
//! 3. Key formation — private key k, public key Q = k·G, toy ECDH, and the parameters of the
//!    real-world curves P-256 and Curve25519 (shown as text only).
//!
//! The small-field curves here are toys: EXPERIMENTAL — educational only, not for production.
//! Real systems should use X25519 (Curve25519) or P-256 from vetted libraries.

// ============================================================================================
// Part 1: curves over the real numbers
// ============================================================================================

/// A point over the reals. `None` is the "point at infinity" (the group's zero element).
pub type RealPoint = Option<(f64, f64)>;

/// y² = x³ + a·x + b over ℝ.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RealCurve {
    /// Coefficient `a` of the linear term.
    pub a: f64,
    /// Constant term `b`.
    pub b: f64,
}

/// Everything the GUI needs to draw one chord-and-tangent addition P + Q.
#[derive(Clone, Debug)]
pub struct RealAddition {
    /// First summand `P`.
    pub p: RealPoint,
    /// Second summand `Q`.
    pub q: RealPoint,
    /// Slope λ of the line through P and Q (tangent if P == Q). `None` = vertical line.
    pub lambda: Option<f64>,
    /// Intercept ν so that the line is y = λ·x + ν (only when λ exists).
    pub nu: Option<f64>,
    /// The vertical line's x position (when λ is `None` and both points are finite).
    pub vertical_x: Option<f64>,
    /// The third point where the line meets the curve, i.e. −(P+Q). `None` = infinity.
    pub third: RealPoint,
    /// The sum P + Q (the third point reflected over the x-axis). `None` = infinity.
    pub sum: RealPoint,
    /// True when P == Q, so the tangent line was used (point doubling).
    pub is_tangent: bool,
}

impl RealAddition {
    /// Points of the drawn line between `x_min` and `x_max` (two points suffice for a straight line).
    /// For a vertical line, `y_min..y_max` is used instead.
    pub fn line_points(&self, x_min: f64, x_max: f64, y_min: f64, y_max: f64) -> Vec<[f64; 2]> {
        match (self.lambda, self.nu, self.vertical_x) {
            (Some(l), Some(n), _) => vec![[x_min, l * x_min + n], [x_max, l * x_max + n]],
            (_, _, Some(x)) => vec![[x, y_min], [x, y_max]],
            _ => Vec::new(),
        }
    }
}

impl RealCurve {
    /// Curve with coefficients `a` and `b` (smoothness is not checked; see [`Self::is_smooth`]).
    pub fn new(a: f64, b: f64) -> Self {
        Self { a, b }
    }

    /// Discriminant Δ = −16·(4a³ + 27b²). The curve is smooth (a valid elliptic curve) iff Δ ≠ 0.
    pub fn discriminant(&self) -> f64 {
        -16.0 * (4.0 * self.a.powi(3) + 27.0 * self.b.powi(2))
    }

    /// Smooth = no cusps or self-intersections. We use a small tolerance because of f64.
    pub fn is_smooth(&self) -> bool {
        self.discriminant().abs() > 1e-9
    }

    /// Right-hand side x³ + a·x + b.
    pub fn rhs(&self, x: f64) -> f64 {
        x * x * x + self.a * x + self.b
    }

    /// The upper y value at x (if the curve exists there). The lower one is its negative.
    pub fn y_at(&self, x: f64) -> Option<f64> {
        let r = self.rhs(x);
        if r >= 0.0 { Some(r.sqrt()) } else { None }
    }

    /// Is the point on the curve (within a relative tolerance)?
    pub fn contains(&self, p: (f64, f64), tol: f64) -> bool {
        let (x, y) = p;
        (y * y - self.rhs(x)).abs() <= tol * (1.0 + y.abs() * y.abs())
    }

    /// Real roots of x³ + a·x + b = 0, sorted ascending (1 or 3 of them, duplicates possible).
    pub fn cubic_roots(&self) -> Vec<f64> {
        let (a, b) = (self.a, self.b);
        let d = 4.0 * a.powi(3) + 27.0 * b.powi(2);
        let mut roots = if d < 0.0 {
            // Three distinct real roots → trigonometric (Viète) formula. Here a < 0 necessarily.
            let m = 2.0 * (-a / 3.0).sqrt();
            let arg = ((3.0 * b) / (a * m)).clamp(-1.0, 1.0);
            let theta = arg.acos() / 3.0;
            (0..3)
                .map(|k| m * (theta - 2.0 * std::f64::consts::PI * k as f64 / 3.0).cos())
                .collect::<Vec<_>>()
        } else {
            // One real root (or a repeated root when d == 0) → Cardano's formula.
            let s = (b * b / 4.0 + a.powi(3) / 27.0).max(0.0).sqrt();
            vec![(-b / 2.0 + s).cbrt() + (-b / 2.0 - s).cbrt()]
        };
        roots.sort_by(f64::total_cmp);
        roots
    }

    /// Polylines for plotting the curve for x ≤ `x_max`.
    ///
    /// Returns one polyline per connected component:
    /// * the unbounded "egg-less" branch (always present), drawn upper half then lower half;
    /// * a closed oval on the left when the cubic has three real roots (disconnected curve).
    pub fn sample_branches(&self, x_max: f64, n: usize) -> Vec<Vec<[f64; 2]>> {
        let n = n.max(8);
        let roots = self.cubic_roots();
        let mut out = Vec::new();

        // Unbounded component: starts at the largest root.
        let r = *roots.last().unwrap_or(&0.0);
        if x_max > r {
            // x = r + (x_max − r)·t² puts many samples near the vertical tangent at x = r.
            let xs: Vec<f64> = (0..=n)
                .map(|i| r + (x_max - r) * (i as f64 / n as f64).powi(2))
                .collect();
            let mut poly: Vec<[f64; 2]> = xs.iter().rev().map(|&x| [x, self.upper_y(x)]).collect();
            poly.extend(xs.iter().skip(1).map(|&x| [x, -self.upper_y(x)]));
            out.push(poly);
        }

        // Bounded oval between the two smaller roots (only if they are distinct).
        if roots.len() == 3 && roots[1] - roots[0] > 1e-12 {
            let (r1, r2) = (roots[0], roots[1]);
            // Cosine spacing: dense near both vertical tangents.
            let xs: Vec<f64> = (0..=n)
                .map(|i| r1 + (r2 - r1) * (1.0 - (std::f64::consts::PI * i as f64 / n as f64).cos()) / 2.0)
                .collect();
            let mut poly: Vec<[f64; 2]> = xs.iter().map(|&x| [x, self.upper_y(x)]).collect();
            poly.extend(xs.iter().rev().skip(1).map(|&x| [x, -self.upper_y(x)]));
            out.push(poly);
        }
        out
    }

    /// Upper `y` at `x`, clamping tiny negative right-hand sides (rounding near roots) to 0.
    fn upper_y(&self, x: f64) -> f64 {
        self.rhs(x).max(0.0).sqrt()
    }

    /// Negation: reflect over the x-axis.
    pub fn neg(&self, p: RealPoint) -> RealPoint {
        p.map(|(x, y)| (x, -y))
    }

    /// Chord-and-tangent addition with all intermediate geometry.
    ///
    /// * `P ≠ Q`:  `λ = (y_Q − y_P)/(x_Q − x_P)`
    /// * `P = Q`:  `λ = (3x_P² + a)/(2y_P)`        (tangent line)
    /// * `x_R = λ² − x_P − x_Q`, third point `= (x_R, λ(x_R − x_P) + y_P)`, `P + Q = (x_R, −that y)`
    pub fn add(&self, p: RealPoint, q: RealPoint) -> RealAddition {
        let mut res = RealAddition {
            p,
            q,
            lambda: None,
            nu: None,
            vertical_x: None,
            third: None,
            sum: None,
            is_tangent: false,
        };
        let ((x1, y1), (x2, y2)) = match (p, q) {
            (None, _) => {
                res.sum = q;
                return res;
            }
            (_, None) => {
                res.sum = p;
                return res;
            }
            (Some(a), Some(b)) => (a, b),
        };
        let same_x = (x1 - x2).abs() <= 1e-9 * (1.0 + x1.abs());
        let same = same_x && (y1 - y2).abs() <= 1e-9 * (1.0 + y1.abs());
        res.is_tangent = same;
        let lambda = if same {
            if y1.abs() < 1e-12 {
                // Tangent is vertical (point of order 2): P + P = ∞.
                res.vertical_x = Some(x1);
                return res;
            }
            (3.0 * x1 * x1 + self.a) / (2.0 * y1)
        } else if same_x {
            // P and −P: vertical line, sum is the point at infinity.
            res.vertical_x = Some(x1);
            return res;
        } else {
            (y2 - y1) / (x2 - x1)
        };
        let nu = y1 - lambda * x1;
        let x3 = lambda * lambda - x1 - x2;
        let y3_line = lambda * x3 + nu;
        res.lambda = Some(lambda);
        res.nu = Some(nu);
        res.third = Some((x3, y3_line));
        res.sum = Some((x3, -y3_line));
        res
    }
}

// ============================================================================================
// Part 2: curves over a small prime field `F_p`
// ============================================================================================

/// A point over `F_p`. `None` is the point at infinity 𝒪.
pub type FpPoint = Option<(u64, u64)>;

/// Largest p we allow for enumeration (memory ~ p entries). Plotting is nice up to ~10⁴.
pub const MAX_ENUM_P: u64 = 1_000_003;

/// y² = x³ + a·x + b over `F_p`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FpCurve {
    /// Field prime (`> 3`).
    pub p: u64,
    /// Coefficient `a`, reduced into `0..p`.
    pub a: u64,
    /// Constant `b`, reduced into `0..p`.
    pub b: u64,
}

/// One step of double-and-add.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScalarStep {
    /// The bit of k being processed (from most to least significant).
    pub bit: u8,
    /// "double" or "add".
    pub op: &'static str,
    /// The scalar the accumulator represents after this step (accumulator = coeff·P).
    pub coeff: u64,
    /// The accumulator after this step.
    pub point: FpPoint,
}

/// The first twelve primes: Miller–Rabin with these bases is deterministic for every `u64`.
const MR_BASES_U64: [u64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];

/// Deterministic primality test for `u64` (trial division by small primes, then
/// Miller–Rabin with fixed bases, which is exact for every `u64`).
pub fn is_prime_u64(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    for sp in MR_BASES_U64 {
        if n.is_multiple_of(sp) {
            return n == sp;
        }
    }
    let mut d = n - 1;
    let mut s = 0;
    while d.is_multiple_of(2) {
        d /= 2;
        s += 1;
    }
    'outer: for a in MR_BASES_U64 {
        let mut x = pow_mod(a, d, n);
        if x == 1 || x == n - 1 {
            continue;
        }
        for _ in 1..s {
            x = mul_mod(x, x, n);
            if x == n - 1 {
                continue 'outer;
            }
        }
        return false;
    }
    true
}

/// `(a·b) mod m` without overflow (`u128` intermediate).
///
/// # Panics
///
/// Panics if `m` is zero.
pub fn mul_mod(a: u64, b: u64, m: u64) -> u64 {
    ((u128::from(a) * u128::from(b)) % u128::from(m)) as u64
}

/// `(a + b) mod m` without overflow, for any `a`, `b` (`u128` intermediate).
fn add_mod(a: u64, b: u64, m: u64) -> u64 {
    ((u128::from(a) + u128::from(b)) % u128::from(m)) as u64
}

/// `(a − b) mod m` for already-reduced `a, b < m`, without overflow.
fn sub_mod(a: u64, b: u64, m: u64) -> u64 {
    if a >= b { a - b } else { a + (m - b) }
}

/// `a^e mod m` by square-and-multiply.
///
/// # Panics
///
/// Panics if `m` is zero.
pub fn pow_mod(mut a: u64, mut e: u64, m: u64) -> u64 {
    let mut r = 1 % m;
    a %= m;
    while e > 0 {
        if e & 1 == 1 {
            r = mul_mod(r, a, m);
        }
        a = mul_mod(a, a, m);
        e >>= 1;
    }
    r
}

/// Prime factors of `n` with multiplicity (trial division; `n` is a small group order).
pub fn factor_u64(mut n: u64) -> Vec<(u64, u32)> {
    let mut out = Vec::new();
    let mut d = 2u64;
    while d.saturating_mul(d) <= n {
        if n.is_multiple_of(d) {
            let mut e = 0;
            while n.is_multiple_of(d) {
                n /= d;
                e += 1;
            }
            out.push((d, e));
        }
        d += if d == 2 { 1 } else { 2 };
    }
    if n > 1 {
        out.push((n, 1));
    }
    out
}

impl FpCurve {
    /// Build a curve, checking that `p` is a prime `> 3` and that `4a³ + 27b² ≢ 0 (mod p)`.
    ///
    /// # Errors
    ///
    /// Returns `Err` if `p` is not a prime greater than 3 or the curve is singular.
    pub fn new(p: u64, a: u64, b: u64) -> Result<Self, String> {
        if p <= 3 {
            return Err("p must be a prime greater than 3".into());
        }
        if !is_prime_u64(p) {
            return Err(format!("{p} is not prime"));
        }
        let c = Self { p, a: a % p, b: b % p };
        if c.discriminant_mod_p() == 0 {
            return Err(format!("singular curve: 4a³ + 27b² ≡ 0 (mod {p})"));
        }
        Ok(c)
    }

    /// `4a³ + 27b² mod p` (must be non-zero).
    pub fn discriminant_mod_p(&self) -> u64 {
        let p = self.p;
        let a3 = mul_mod(mul_mod(self.a, self.a, p), self.a, p);
        let b2 = mul_mod(self.b, self.b, p);
        add_mod(mul_mod(4, a3, p), mul_mod(27, b2, p), p)
    }

    /// `x³ + a·x + b mod p`.
    pub fn rhs(&self, x: u64) -> u64 {
        let p = self.p;
        let x = x % p;
        let cubic = add_mod(mul_mod(mul_mod(x, x, p), x, p), mul_mod(self.a, x, p), p);
        add_mod(cubic, self.b, p)
    }

    /// Does `pt` satisfy the curve equation with reduced coordinates? `𝒪` always does.
    pub fn is_on_curve(&self, pt: FpPoint) -> bool {
        match pt {
            None => true,
            Some((x, y)) => x < self.p && y < self.p && mul_mod(y, y, self.p) == self.rhs(x),
        }
    }

    /// All affine points `(x, y)`, sorted by `x` then `y`. Does NOT include `𝒪`.
    ///
    /// # Errors
    ///
    /// Returns `Err` when `p` exceeds [`MAX_ENUM_P`].
    pub fn points(&self) -> Result<Vec<(u64, u64)>, String> {
        let p = self.p;
        if p > MAX_ENUM_P {
            return Err(format!("p too large to enumerate (max {MAX_ENUM_P})"));
        }
        // sqrt_table[r] = smallest y with y² ≡ r (or u64::MAX if r is not a square).
        let mut sqrt_table = vec![u64::MAX; p as usize];
        for y in 0..=p / 2 {
            let r = mul_mod(y, y, p) as usize;
            if sqrt_table[r] == u64::MAX {
                sqrt_table[r] = y;
            }
        }
        let mut pts = Vec::new();
        for x in 0..p {
            let y = sqrt_table[self.rhs(x) as usize];
            if y == u64::MAX {
                continue;
            }
            if y == 0 {
                pts.push((x, 0));
            } else {
                pts.push((x, y));
                pts.push((x, p - y));
            }
        }
        pts.sort();
        Ok(pts)
    }

    /// Group order `#E(F_p)` = (number of affine points) + 1 for `𝒪`.
    ///
    /// Counted with the Legendre symbol, so it needs no table (`O(p log p)` time).
    pub fn group_order(&self) -> u64 {
        let p = self.p;
        let mut n = 1u64; // the point at infinity
        for x in 0..p {
            let r = self.rhs(x);
            if r == 0 {
                n += 1;
            } else if pow_mod(r, (p - 1) / 2, p) == 1 {
                n += 2;
            }
        }
        n
    }

    /// Hasse's theorem: `|#E − (p+1)| ≤ 2√p`. Returns the integer interval `[lo, hi]`.
    pub fn hasse_interval(&self) -> (u64, u64) {
        let p = self.p as f64;
        let w = 2.0 * p.sqrt();
        let lo = (p + 1.0 - w).ceil().max(0.0) as u64;
        let hi = (p + 1.0 + w).floor() as u64;
        (lo, hi)
    }

    /// Does `n` satisfy the Hasse bound (exact integer check: `(n − p − 1)² ≤ 4p`)?
    pub fn hasse_ok(&self, n: u64) -> bool {
        let t = n as i128 - self.p as i128 - 1;
        t * t <= 4 * self.p as i128
    }

    /// Modular inverse via Fermat (`p` is prime). Caller guarantees `x ≢ 0`.
    fn inv(&self, x: u64) -> u64 {
        pow_mod(x, self.p - 2, self.p)
    }

    /// `−P = (x, −y)`.
    pub fn neg(&self, pt: FpPoint) -> FpPoint {
        pt.map(|(x, y)| (x, (self.p - y) % self.p))
    }

    /// `P + Q` with the same formulas as over ℝ, but every division is "multiply by inverse mod p".
    pub fn add(&self, pt: FpPoint, qt: FpPoint) -> FpPoint {
        self.add_with_lambda(pt, qt).0
    }

    /// `P + Q` and the slope `λ` used (`None` if a point was `𝒪` or the line was vertical).
    pub fn add_with_lambda(&self, pt: FpPoint, qt: FpPoint) -> (FpPoint, Option<u64>) {
        let p = self.p;
        let ((x1, y1), (x2, y2)) = match (pt, qt) {
            (None, _) => return (qt, None),
            (_, None) => return (pt, None),
            (Some(a), Some(b)) => (a, b),
        };
        let lambda = if x1 == x2 {
            if add_mod(y1, y2, p) == 0 {
                // Q = −P (this includes doubling a point with y = 0): vertical line → 𝒪.
                return (None, None);
            }
            // Doubling: λ = (3x² + a) / (2y)
            let num = add_mod(mul_mod(3, mul_mod(x1, x1, p), p), self.a, p);
            mul_mod(num, self.inv(mul_mod(2, y1, p)), p)
        } else {
            // Chord: λ = (y2 − y1) / (x2 − x1)
            mul_mod(sub_mod(y2, y1, p), self.inv(sub_mod(x2, x1, p)), p)
        };
        let x3 = sub_mod(sub_mod(mul_mod(lambda, lambda, p), x1, p), x2, p);
        let y3 = sub_mod(mul_mod(lambda, sub_mod(x1, x3, p), p), y1, p);
        (Some((x3, y3)), Some(lambda))
    }

    /// `2·P`.
    pub fn double(&self, pt: FpPoint) -> FpPoint {
        self.add(pt, pt)
    }

    /// `k·P` by left-to-right double-and-add, recording every step.
    ///
    /// For each bit of `k` (MSB → LSB): double the accumulator, and if the bit is 1, add P.
    pub fn scalar_mul_trace(&self, k: u64, pt: FpPoint) -> (FpPoint, Vec<ScalarStep>) {
        let mut acc: FpPoint = None;
        let mut coeff = 0u64;
        let mut steps = Vec::new();
        if k == 0 {
            return (None, steps);
        }
        let bits = 64 - k.leading_zeros();
        for i in (0..bits).rev() {
            let bit = ((k >> i) & 1) as u8;
            if coeff != 0 {
                acc = self.double(acc);
                coeff = coeff.wrapping_mul(2);
                steps.push(ScalarStep {
                    bit,
                    op: "double",
                    coeff,
                    point: acc,
                });
            }
            if bit == 1 {
                acc = self.add(acc, pt);
                coeff = coeff.wrapping_add(1);
                steps.push(ScalarStep {
                    bit,
                    op: "add",
                    coeff,
                    point: acc,
                });
            }
        }
        (acc, steps)
    }

    /// `k·P` without the trace (right-to-left double-and-add).
    pub fn scalar_mul(&self, k: u64, pt: FpPoint) -> FpPoint {
        let mut acc = None;
        let mut base = pt;
        let mut k = k;
        while k > 0 {
            if k & 1 == 1 {
                acc = self.add(acc, base);
            }
            base = self.double(base);
            k >>= 1;
        }
        acc
    }

    /// The order of `P`: the smallest `n ≥ 1` with `n·P = 𝒪`.
    ///
    /// Uses Lagrange: `ord(P)` divides `N = #E`, so we strip prime factors of `N` while `n·P`
    /// stays `𝒪`.
    pub fn point_order(&self, pt: FpPoint) -> u64 {
        let n_group = self.group_order();
        self.point_order_in(pt, n_group, &factor_u64(n_group))
    }

    /// [`Self::point_order`] given a precomputed group order and its factorisation, so loops
    /// over many points do not recount the group each time.
    fn point_order_in(&self, pt: FpPoint, n_group: u64, factors: &[(u64, u32)]) -> u64 {
        if pt.is_none() {
            return 1;
        }
        let mut ord = n_group;
        for &(q, _) in factors {
            while ord.is_multiple_of(q) && self.scalar_mul(ord / q, pt).is_none() {
                ord /= q;
            }
        }
        ord
    }

    /// The cyclic subgroup `⟨P⟩ = [P, 2P, 3P, …, 𝒪]` in order (length `= ord(P)`).
    /// `limit` caps the length for huge orders.
    pub fn subgroup(&self, pt: FpPoint, limit: usize) -> Vec<FpPoint> {
        let mut out = Vec::new();
        let mut acc = pt;
        while out.len() < limit {
            out.push(acc);
            if acc.is_none() {
                break;
            }
            acc = self.add(acc, pt);
        }
        out
    }

    /// All points whose order equals the full group order (i.e. generators of `E(F_p)` when it
    /// is cyclic). Empty if the group is not cyclic.
    ///
    /// # Errors
    ///
    /// Returns `Err` when `p` is too large to enumerate (see [`Self::points`]).
    pub fn generators(&self) -> Result<Vec<(u64, u64)>, String> {
        let n = self.group_order();
        let factors = factor_u64(n);
        Ok(self
            .points()?
            .into_iter()
            .filter(|&pt| self.point_order_in(Some(pt), n, &factors) == n)
            .collect())
    }

    /// A "nice" base point for demos: a generator if one exists, otherwise a point of maximal order.
    ///
    /// # Errors
    ///
    /// Returns `Err` when `p` is too large to enumerate (see [`Self::points`]).
    pub fn best_base_point(&self) -> Result<FpPoint, String> {
        let n = self.group_order();
        let factors = factor_u64(n);
        let mut best: FpPoint = None;
        let mut best_ord = 1;
        for pt in self.points()? {
            let o = self.point_order_in(Some(pt), n, &factors);
            if o > best_ord {
                best_ord = o;
                best = Some(pt);
                if o == n {
                    break;
                }
            }
        }
        Ok(best)
    }
}

/// Pretty-print a point over `F_p`.
pub fn fmt_point(pt: FpPoint) -> String {
    match pt {
        None => "𝒪 (infinity)".to_string(),
        Some((x, y)) => format!("({x}, {y})"),
    }
}

// ============================================================================================
// Part 3: how ECC keys form (toy) + real curve parameters (text)
// ============================================================================================

/// A toy key pair on a small curve: private `k`, public `Q = k·G`, and how `Q` was computed.
#[derive(Clone, Debug)]
pub struct ToyKeyPair {
    /// Private scalar `k`.
    pub private_k: u64,
    /// Public point `Q = k·G`.
    pub public_q: FpPoint,
    /// Double-and-add steps that produced `Q`.
    pub trace: Vec<ScalarStep>,
}

/// Generate the public key for private key `k` (EXPERIMENTAL — toy sizes).
pub fn toy_keypair(curve: &FpCurve, g: FpPoint, k: u64) -> ToyKeyPair {
    let (q, trace) = curve.scalar_mul_trace(k, g);
    ToyKeyPair {
        private_k: k,
        public_q: q,
        trace,
    }
}

/// Toy elliptic-curve Diffie–Hellman between Alice and Bob.
#[derive(Clone, Debug)]
pub struct ToyEcdh {
    /// Alice's key pair (private `a`).
    pub alice: ToyKeyPair,
    /// Bob's key pair (private `b`).
    pub bob: ToyKeyPair,
    /// `a·(b·G)` computed by Alice.
    pub alice_shared: FpPoint,
    /// `b·(a·G)` computed by Bob.
    pub bob_shared: FpPoint,
}

impl ToyEcdh {
    /// `true` when both parties derived the same shared point.
    pub fn agree(&self) -> bool {
        self.alice_shared == self.bob_shared
    }
}

/// Run toy ECDH (EXPERIMENTAL — educational only, not for production).
pub fn toy_ecdh(curve: &FpCurve, g: FpPoint, a: u64, b: u64) -> ToyEcdh {
    let alice = toy_keypair(curve, g, a);
    let bob = toy_keypair(curve, g, b);
    let alice_shared = curve.scalar_mul(a, bob.public_q);
    let bob_shared = curve.scalar_mul(b, alice.public_q);
    ToyEcdh {
        alice,
        bob,
        alice_shared,
        bob_shared,
    }
}

/// Parameters of a standardized curve, for display.
#[derive(Clone, Debug)]
pub struct NamedCurveInfo {
    /// Display name.
    pub name: &'static str,
    /// Curve equation and field, as text.
    pub form: &'static str,
    /// `(label, hex or decimal value)` pairs.
    pub params: &'static [(&'static str, &'static str)],
    /// Where it is used and why.
    pub notes: &'static str,
}

/// NIST P-256 (secp256r1), short Weierstrass form, FIPS 186 / SP 800-186.
pub const P256_INFO: NamedCurveInfo = NamedCurveInfo {
    name: "NIST P-256 (secp256r1)",
    form: "y² = x³ − 3x + b  over F_p",
    params: &[
        (
            "p",
            "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF  (= 2²⁵⁶ − 2²²⁴ + 2¹⁹² + 2⁹⁶ − 1)",
        ),
        ("a", "−3"),
        ("b", "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B"),
        ("Gx", "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296"),
        ("Gy", "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5"),
        (
            "n (order of G)",
            "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
        ),
        ("cofactor h", "1"),
    ],
    notes: "Used by ECDSA/ECDH in TLS, FIDO2 and smart cards. ~128-bit security.",
};

/// Curve25519 (RFC 7748), Montgomery form; X25519 is its Diffie–Hellman function.
pub const CURVE25519_INFO: NamedCurveInfo = NamedCurveInfo {
    name: "Curve25519 (X25519, RFC 7748)",
    form: "Montgomery form:  y² = x³ + 486662·x² + x  over F_p",
    params: &[
        ("p", "2²⁵⁵ − 19"),
        ("A", "486662"),
        ("base point u", "9"),
        (
            "ℓ (order of base point)",
            "2²⁵² + 27742317777372353535851937790883648493",
        ),
        ("cofactor h", "8"),
    ],
    notes: "Designed for fast, constant-time, misuse-resistant code. X25519 is the vetted default for key exchange.",
};

#[cfg(test)]
mod tests {
    use super::*;

    fn textbook() -> FpCurve {
        FpCurve::new(17, 2, 2).expect("valid curve")
    }

    #[test]
    fn textbook_curve_has_19_points() {
        let c = textbook();
        assert_eq!(c.points().expect("enumerate").len(), 18);
        assert_eq!(c.group_order(), 19);
        assert!(c.hasse_ok(19));
        let (lo, hi) = c.hasse_interval();
        assert!(lo <= 19 && 19 <= hi);
    }

    #[test]
    fn generator_5_1_has_order_19() {
        let c = textbook();
        let g = Some((5, 1));
        assert!(c.is_on_curve(g));
        assert_eq!(c.point_order(g), 19);
        assert_eq!(c.double(g), Some((6, 3)));
        assert_eq!(c.scalar_mul(3, g), Some((10, 6)));
        assert_eq!(c.scalar_mul(19, g), None);
        assert_eq!(c.subgroup(g, 100).len(), 19);
        // 19 is prime, so every non-infinity point generates the group.
        assert_eq!(c.generators().expect("gens").len(), 18);
    }

    #[test]
    fn group_laws_spot_checks() {
        let c = textbook();
        let pts: Vec<FpPoint> = c.points().expect("pts").into_iter().map(Some).collect();
        for &p in pts.iter().take(6) {
            assert_eq!(c.add(p, None), p);
            assert_eq!(c.add(p, c.neg(p)), None);
            for &q in pts.iter().skip(3).take(6) {
                assert_eq!(c.add(p, q), c.add(q, p), "commutativity");
                assert!(c.is_on_curve(c.add(p, q)));
                for &r in pts.iter().skip(9).take(4) {
                    assert_eq!(c.add(c.add(p, q), r), c.add(p, c.add(q, r)), "associativity");
                }
            }
        }
    }

    #[test]
    fn scalar_trace_is_consistent() {
        let c = textbook();
        let g = Some((5, 1));
        for k in 1..40u64 {
            let (q, steps) = c.scalar_mul_trace(k, g);
            assert_eq!(q, c.scalar_mul(k, g));
            // Every step's point really is coeff·G, and the last coeff is k.
            for s in &steps {
                assert_eq!(s.point, c.scalar_mul(s.coeff, g));
            }
            assert_eq!(steps.last().map(|s| s.coeff), Some(k));
        }
        // 13 = 0b1101 → add, double, add, double, double, add  (6 steps)
        let (_, steps) = c.scalar_mul_trace(13, g);
        let ops: Vec<&str> = steps.iter().map(|s| s.op).collect();
        assert_eq!(ops, vec!["add", "double", "add", "double", "double", "add"]);
    }

    #[test]
    fn ecdh_agrees() {
        let c = textbook();
        let g = Some((5, 1));
        for (a, b) in [(3, 7), (5, 11), (18, 2), (9, 9)] {
            let e = toy_ecdh(&c, g, a, b);
            assert!(e.agree());
            assert_eq!(e.alice_shared, c.scalar_mul(a * b, g));
        }
    }

    #[test]
    fn rejects_bad_parameters() {
        assert!(FpCurve::new(15, 1, 1).is_err()); // not prime
        assert!(FpCurve::new(17, 0, 0).is_err()); // singular
        assert!(FpCurve::new(3, 1, 1).is_err());
    }

    #[test]
    fn larger_curve_orders_match_enumeration() {
        for (p, a, b) in [(97, 2, 3), (101, 1, 1), (1009, 7, 11)] {
            let c = FpCurve::new(p, a, b).expect("curve");
            assert_eq!(c.points().expect("pts").len() as u64 + 1, c.group_order());
            assert!(c.hasse_ok(c.group_order()));
            let g = c.best_base_point().expect("base");
            let o = c.point_order(g);
            assert_eq!(c.group_order() % o, 0);
            assert_eq!(c.scalar_mul(o, g), None);
        }
    }

    #[test]
    fn arithmetic_does_not_overflow_near_u64_max() {
        // Largest prime below 2^64: sums of two reduced values exceed u64::MAX.
        let p = 18_446_744_073_709_551_557;
        // y² = x³ − x + 4, so (0, p − 2) is on the curve.
        let c = FpCurve::new(p, p - 1, 4).expect("valid curve");
        assert_eq!(c.rhs(p - 1), 4);
        let g = Some((0, p - 2));
        assert!(c.is_on_curve(g));
        let g2 = c.double(g);
        assert!(g2.is_some() && c.is_on_curve(g2));
        let g3 = c.add(g2, g);
        assert!(c.is_on_curve(g3));
        assert_eq!(c.add(g3, c.neg(g3)), None);
        assert_eq!(c.scalar_mul(3, g), g3);
    }

    #[test]
    fn real_curve_geometry() {
        let c = RealCurve::new(-1.0, 1.0);
        assert!(c.is_smooth());
        assert_eq!(c.cubic_roots().len(), 1); // y² = x³ − x + 1 is connected
        let p = Some((-1.0, c.y_at(-1.0).expect("y")));
        let q = Some((1.0, c.y_at(1.0).expect("y")));
        let r = c.add(p, q);
        let s = r.sum.expect("finite sum");
        assert!(c.contains(s, 1e-9));
        // P + (−P) = ∞
        assert!(c.add(p, c.neg(p)).sum.is_none());
        // Doubling via tangent stays on the curve
        let d = c.add(p, p);
        assert!(d.is_tangent);
        assert!(c.contains(d.sum.expect("2P"), 1e-9));

        // y² = x³ − x has three roots → two components (oval + unbounded)
        let c2 = RealCurve::new(-1.0, 0.0);
        assert_eq!(c2.cubic_roots().len(), 3);
        assert_eq!(c2.sample_branches(3.0, 50).len(), 2);
        assert!(!RealCurve::new(0.0, 0.0).is_smooth());
    }

    #[test]
    fn real_addition_is_commutative_and_associative() {
        let c = RealCurve::new(-2.0, 3.0);
        let pt = |x: f64| Some((x, c.y_at(x).expect("on curve")));
        let (p, q, r) = (pt(-1.0), pt(0.5), pt(2.0));
        let pq = c.add(p, q).sum.expect("p+q");
        let qp = c.add(q, p).sum.expect("q+p");
        assert!((pq.0 - qp.0).abs() < 1e-9 && (pq.1 - qp.1).abs() < 1e-9);
        let l = c.add(Some(pq), r).sum.expect("(p+q)+r");
        let qr = c.add(q, r).sum;
        let rr = c.add(p, qr).sum.expect("p+(q+r)");
        assert!((l.0 - rr.0).abs() < 1e-6 && (l.1 - rr.1).abs() < 1e-6);
    }

    #[test]
    fn p256_constants_are_consistent() {
        // Check that the displayed generator really lies on the displayed P-256 curve.
        use num_bigint::BigUint;
        let get = |label: &str| {
            let raw = P256_INFO.params.iter().find(|(l, _)| *l == label).expect("param").1;
            let hex = raw.split_whitespace().next().expect("hex");
            BigUint::parse_bytes(hex.as_bytes(), 16).expect("parse")
        };
        let (p, b, gx, gy) = (get("p"), get("b"), get("Gx"), get("Gy"));
        let lhs = (&gy * &gy) % &p;
        let three = BigUint::from(3u8);
        let rhs = (&gx * &gx * &gx + &b + &p * &three - &three * &gx) % &p;
        assert_eq!(lhs, rhs);
    }
}
