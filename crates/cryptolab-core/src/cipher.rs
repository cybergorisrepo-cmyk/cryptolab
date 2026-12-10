//! Toy block-cipher builder + statistical analysis.
//!
//! **EXPERIMENTAL — educational only, not for production.** Everything built here is a *toy*:
//! it exists so you can see how S-boxes, permutations, round keys and round counts affect
//! diffusion and confusion. Passing statistical tests does **not** make a cipher secure — real
//! security comes from years of public cryptanalysis (AES-256-GCM, ChaCha20-Poly1305, ...).
//!
//! # The cipher
//! A substitution–permutation network (SPN) over a 16- or 64-bit block. Each round applies the
//! enabled [`Layer`]s in the order the user chose:
//!
//! * [`Layer::AddKey`]  — `state ^= round_key[r]`
//! * [`Layer::Sbox`]    — every 4-bit nibble goes through the 4-bit S-box
//! * [`Layer::Permute`] — bit `i` moves to position `P(i)`
//! * [`Layer::AddMod`]  — `state = (state + round_key[r]) mod 2^n`
//! * [`Layer::Rotate`]  — rotate the state left by `rotate_bits`
//!
//! After the last round a final "whitening" key `round_key[rounds]` is mixed in with XOR (like `PRESENT`).
//! Decryption runs the inverse layers in reverse order.
//!
//! # Key schedule (deliberately simple — and therefore weak!)
//! The master key `K` is up to 128 bits (hex). For `i = 0..=rounds`:
//!
//! ```text
//! round_key[i] = low_n_bits( rotl128(K, 19·i) )  XOR  low_n_bits( splitmix64(i + 1) )
//! ```
//!
//! The round constant breaks the symmetry between rounds (otherwise slide attacks apply), but
//! the schedule is *linear* in the key bits, which a real design would avoid.

use std::fmt;

// ---------------------------------------------------------------------------------------------
// Small deterministic RNG (so every analysis is reproducible)
// ---------------------------------------------------------------------------------------------

/// `SplitMix64`: one step of a tiny, well-known 64-bit mixing generator.
/// NOT a cryptographic RNG — used only for reproducible sample plaintexts / random permutations.
pub fn splitmix64(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Stateful wrapper around [`splitmix64`].
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        splitmix64(self.0)
    }
}

// ---------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------

/// PRESENT's 4-bit S-box (a strong, well-studied choice: differential uniformity 4, nonlinearity 4).
pub const PRESENT_SBOX: [u8; 16] = [
    0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD, 0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2,
];

/// Identity S-box: `S(x) = x`. Adds no confusion at all.
pub const IDENTITY_SBOX: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

/// An *affine* (linear + constant) S-box: `S(x) = x ⊕ (x≪1 mod 16) ⊕ 6`.
/// It is a bijection, but `S(a⊕b) ⊕ S(a) ⊕ S(b)` is constant — so the whole cipher collapses to a
/// linear system that is solvable with Gaussian elimination.
pub const LINEAR_SBOX: [u8; 16] = linear_sbox();

/// Build [`LINEAR_SBOX`] at compile time.
const fn linear_sbox() -> [u8; 16] {
    let mut s = [0u8; 16];
    let mut x = 0;
    while x < 16 {
        s[x] = ((x as u8) ^ ((x as u8) << 1 & 0xF)) ^ 0x6;
        x += 1;
    }
    s
}

/// Block size in bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockSize {
    /// 16-bit block (four S-boxes): small enough to inspect by hand.
    B16,
    /// 64-bit block (sixteen S-boxes), like `PRESENT`.
    B64,
}

impl BlockSize {
    /// Block width in bits (16 or 64).
    pub fn bits(self) -> u32 {
        match self {
            BlockSize::B16 => 16,
            BlockSize::B64 => 64,
        }
    }
    /// Bit mask with the low `bits()` bits set.
    pub fn mask(self) -> u64 {
        match self {
            BlockSize::B16 => 0xFFFF,
            BlockSize::B64 => u64::MAX,
        }
    }

    /// Block width in bytes (2 or 8).
    fn bytes(self) -> usize {
        (self.bits() / 8) as usize
    }
}

/// Which 4-bit S-box to use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SboxChoice {
    /// [`PRESENT_SBOX`].
    Present,
    /// [`IDENTITY_SBOX`].
    Identity,
    /// [`LINEAR_SBOX`].
    Linear,
    /// 16 user-entered values (each 0..=15).
    Custom([u8; 16]),
}

impl SboxChoice {
    /// The 16-entry lookup table for this choice.
    pub fn table(&self) -> [u8; 16] {
        match self {
            SboxChoice::Present => PRESENT_SBOX,
            SboxChoice::Identity => IDENTITY_SBOX,
            SboxChoice::Linear => LINEAR_SBOX,
            SboxChoice::Custom(t) => *t,
        }
    }

    /// Short display label for the UI.
    pub fn label(&self) -> &'static str {
        match self {
            SboxChoice::Present => "PRESENT (strong)",
            SboxChoice::Identity => "Identity (none)",
            SboxChoice::Linear => "Linear / affine (weak)",
            SboxChoice::Custom(_) => "Custom (16 hex values)",
        }
    }
}

/// Which bit permutation to use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermChoice {
    /// `PRESENT`-style: bit `i → i·(n/4) mod (n−1)`, last bit fixed. Spreads each S-box's output
    /// bits to four different S-boxes in the next round.
    Present,
    /// Every bit stays in place (no diffusion between S-boxes).
    Identity,
    /// A uniformly random permutation from a seed (Fisher–Yates with `SplitMix64`).
    Random(u64),
}

/// One building block of a round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer {
    /// `state ^= round_key[r]`.
    AddKey,
    /// Substitute every nibble through the S-box.
    Sbox,
    /// Move bit `i` to position `P(i)`.
    Permute,
    /// `state = (state + round_key[r]) mod 2^n`.
    AddMod,
    /// Rotate left by [`CipherConfig::rotate_bits`].
    Rotate,
}

impl Layer {
    /// Short display label for the UI.
    pub fn label(self) -> &'static str {
        match self {
            Layer::AddKey => "XOR round key",
            Layer::Sbox => "S-box layer",
            Layer::Permute => "Bit permutation",
            Layer::AddMod => "Add round key mod 2^n",
            Layer::Rotate => "Rotate left",
        }
    }
}

/// Full description of a toy cipher.
#[derive(Clone, Debug, PartialEq)]
pub struct CipherConfig {
    /// Block size.
    pub block: BlockSize,
    /// Number of rounds, 1..=16.
    pub rounds: usize,
    /// Layers applied (in this order) in every round.
    pub layers: Vec<Layer>,
    /// S-box used by [`Layer::Sbox`].
    pub sbox: SboxChoice,
    /// Bit permutation used by [`Layer::Permute`].
    pub perm: PermChoice,
    /// Rotation amount for [`Layer::Rotate`].
    pub rotate_bits: u32,
    /// Master key (up to 128 bits).
    pub key: u128,
}

impl Default for CipherConfig {
    /// A `PRESENT`-like 64-bit SPN with 8 rounds.
    fn default() -> Self {
        Self {
            block: BlockSize::B64,
            rounds: 8,
            layers: vec![Layer::AddKey, Layer::Sbox, Layer::Permute],
            sbox: SboxChoice::Present,
            perm: PermChoice::Present,
            rotate_bits: 7,
            key: 0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210,
        }
    }
}

/// Parse a hex key (spaces/underscores ignored, optional `0x`/`0X`). Up to 32 hex digits = 128 bits.
///
/// # Errors
///
/// Returns a message if the key is empty, longer than 32 digits, or not hexadecimal.
pub fn parse_hex_key(s: &str) -> Result<u128, String> {
    let t = s.trim();
    let clean: String = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t)
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '_')
        .collect();
    if clean.is_empty() {
        return Err("key is empty".into());
    }
    if clean.len() > 32 {
        return Err(format!("key has {} hex digits; max is 32 (128 bits)", clean.len()));
    }
    u128::from_str_radix(&clean, 16).map_err(|_| "key must be hexadecimal (0-9, a-f)".to_string())
}

/// Parse 16 hex nibbles for a custom S-box, e.g. `"C 5 6 B 9 0 A D 3 E F 8 4 7 1 2"` or
/// `"C56B90AD3EF84712"`.
///
/// # Errors
///
/// Returns a message on characters other than hex digits, whitespace and commas, or if there
/// are not exactly 16 digits.
pub fn parse_sbox(s: &str) -> Result<[u8; 16], String> {
    let digits: Vec<char> = s.chars().filter(char::is_ascii_hexdigit).collect();
    let junk = s
        .chars()
        .any(|c| !c.is_ascii_hexdigit() && !c.is_whitespace() && c != ',');
    if junk {
        return Err("use hex digits 0-F separated by spaces or commas".into());
    }
    if digits.len() != 16 {
        return Err(format!("need exactly 16 hex digits, got {}", digits.len()));
    }
    let mut out = [0u8; 16];
    for (o, c) in out.iter_mut().zip(digits) {
        // `to_digit` cannot fail here because we filtered for hex digits above.
        *o = c.to_digit(16).unwrap_or(0) as u8;
    }
    Ok(out)
}

/// True if the S-box is a permutation of 0..16 (needed for decryption).
pub fn is_bijective(s: &[u8; 16]) -> bool {
    let mut seen = [false; 16];
    for &v in s {
        if v > 15 || seen[v as usize] {
            return false;
        }
        seen[v as usize] = true;
    }
    true
}

// ---------------------------------------------------------------------------------------------
// The cipher itself
// ---------------------------------------------------------------------------------------------

/// A ready-to-use toy cipher (tables and round keys precomputed).
#[derive(Clone, Debug)]
pub struct ToyCipher {
    /// The configuration this cipher was built from.
    pub cfg: CipherConfig,
    sbox: [u8; 16],
    inv_sbox: [u8; 16],
    /// `perm[i]` = destination position of source bit `i`.
    perm: Vec<u32>,
    inv_perm: Vec<u32>,
    /// `rounds + 1` round keys; the last is the final whitening key.
    pub round_keys: Vec<u64>,
}

/// Errors when building a cipher.
#[derive(Debug, Clone, PartialEq)]
pub enum CipherError {
    /// `rounds` was outside 1..=16.
    RoundsOutOfRange(usize),
    /// The S-box is not a permutation of `0..16`, so it cannot be inverted.
    SboxNotBijective,
    /// No layers were enabled.
    NoLayers,
}

impl fmt::Display for CipherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CipherError::RoundsOutOfRange(r) => write!(f, "rounds must be 1..=16 (got {r})"),
            CipherError::SboxNotBijective => write!(
                f,
                "S-box is not a permutation of 0..F — two inputs map to the same output, so decryption is impossible"
            ),
            CipherError::NoLayers => write!(f, "enable at least one layer"),
        }
    }
}

/// Build the bit permutation table for `n` bits.
pub fn build_perm(choice: PermChoice, n: u32) -> Vec<u32> {
    match choice {
        PermChoice::Identity => (0..n).collect(),
        PermChoice::Present => (0..n)
            .map(|i| if i == n - 1 { n - 1 } else { (i * (n / 4)) % (n - 1) })
            .collect(),
        PermChoice::Random(seed) => {
            let mut p: Vec<u32> = (0..n).collect();
            let mut rng = Rng(seed);
            // Fisher–Yates shuffle.
            for i in (1..n as usize).rev() {
                let j = (rng.next() % (i as u64 + 1)) as usize;
                p.swap(i, j);
            }
            p
        }
    }
}

impl ToyCipher {
    /// Validate `cfg` and precompute S-box/permutation inverses and the round keys.
    ///
    /// # Errors
    ///
    /// Returns a [`CipherError`] if the round count is out of range, no layer is enabled, or the
    /// S-box is not bijective.
    pub fn new(cfg: CipherConfig) -> Result<Self, CipherError> {
        if !(1..=16).contains(&cfg.rounds) {
            return Err(CipherError::RoundsOutOfRange(cfg.rounds));
        }
        if cfg.layers.is_empty() {
            return Err(CipherError::NoLayers);
        }
        let sbox = cfg.sbox.table();
        if !is_bijective(&sbox) {
            return Err(CipherError::SboxNotBijective);
        }
        let mut inv_sbox = [0u8; 16];
        for (x, &y) in sbox.iter().enumerate() {
            inv_sbox[y as usize] = x as u8;
        }
        let n = cfg.block.bits();
        let perm = build_perm(cfg.perm, n);
        let mut inv_perm = vec![0u32; n as usize];
        for (i, &d) in perm.iter().enumerate() {
            inv_perm[d as usize] = i as u32;
        }
        let round_keys = key_schedule(cfg.key, cfg.rounds, cfg.block);
        Ok(Self {
            cfg,
            sbox,
            inv_sbox,
            perm,
            inv_perm,
            round_keys,
        })
    }

    fn bits(&self) -> u32 {
        self.cfg.block.bits()
    }
    fn mask(&self) -> u64 {
        self.cfg.block.mask()
    }

    fn sub(&self, x: u64, table: &[u8; 16]) -> u64 {
        let mut out = 0u64;
        for i in 0..self.bits() / 4 {
            let nib = ((x >> (4 * i)) & 0xF) as usize;
            out |= (table[nib] as u64) << (4 * i);
        }
        out
    }

    fn permute(&self, x: u64, table: &[u32]) -> u64 {
        let mut out = 0u64;
        for (i, &d) in table.iter().enumerate() {
            out |= ((x >> i) & 1) << d;
        }
        out
    }

    fn rotl(&self, x: u64, r: u32) -> u64 {
        let n = self.bits();
        let r = r % n;
        if r == 0 {
            return x;
        }
        ((x << r) | (x >> (n - r))) & self.mask()
    }

    /// Apply one round `r` (all enabled layers, in order).
    fn round(&self, mut x: u64, r: usize) -> u64 {
        let k = self.round_keys[r];
        for layer in &self.cfg.layers {
            x = match layer {
                Layer::AddKey => x ^ k,
                Layer::Sbox => self.sub(x, &self.sbox),
                Layer::Permute => self.permute(x, &self.perm),
                Layer::AddMod => x.wrapping_add(k) & self.mask(),
                Layer::Rotate => self.rotl(x, self.cfg.rotate_bits),
            };
        }
        x
    }

    fn inv_round(&self, mut x: u64, r: usize) -> u64 {
        let k = self.round_keys[r];
        let n = self.bits();
        for layer in self.cfg.layers.iter().rev() {
            x = match layer {
                Layer::AddKey => x ^ k,
                Layer::Sbox => self.sub(x, &self.inv_sbox),
                Layer::Permute => self.permute(x, &self.inv_perm),
                Layer::AddMod => x.wrapping_sub(k) & self.mask(),
                Layer::Rotate => self.rotl(x, n - self.cfg.rotate_bits % n),
            };
        }
        x
    }

    /// Encrypt one block (only the low `bits()` bits of `pt` are used).
    pub fn encrypt(&self, pt: u64) -> u64 {
        let mut x = pt & self.mask();
        for r in 0..self.cfg.rounds {
            x = self.round(x, r);
        }
        x ^ self.round_keys[self.cfg.rounds]
    }

    /// Decrypt one block — exact inverse of [`encrypt`](Self::encrypt).
    pub fn decrypt(&self, ct: u64) -> u64 {
        let mut x = (ct & self.mask()) ^ self.round_keys[self.cfg.rounds];
        for r in (0..self.cfg.rounds).rev() {
            x = self.inv_round(x, r);
        }
        x
    }

    /// State after `0, 1, ..., rounds` rounds (index 0 = plaintext). The final whitening XOR is
    /// omitted: XOR with a constant never changes a *difference*, so avalanche numbers are the same.
    pub fn encrypt_trace(&self, pt: u64) -> Vec<u64> {
        let mut x = pt & self.mask();
        let mut v = Vec::with_capacity(self.cfg.rounds + 1);
        v.push(x);
        for r in 0..self.cfg.rounds {
            x = self.round(x, r);
            v.push(x);
        }
        v
    }

    /// CTR-mode keystream: block `i = E(i)`. Bytes are emitted little-endian.
    pub fn ctr_keystream(&self, len: usize) -> Vec<u8> {
        let bpb = self.cfg.block.bytes();
        let mut out = Vec::with_capacity(len + bpb);
        let mut ctr = 0u64;
        while out.len() < len {
            let b = self.encrypt(ctr).to_le_bytes();
            out.extend_from_slice(&b[..bpb]);
            ctr = ctr.wrapping_add(1);
        }
        out.truncate(len);
        out
    }

    /// ECB-mode encryption of a byte string (zero-padded to a whole block). ECB is used here
    /// only to show frequency effects — identical plaintext blocks give identical ciphertext.
    pub fn encrypt_ecb(&self, data: &[u8]) -> Vec<u8> {
        let bpb = self.cfg.block.bytes();
        let mut out = Vec::with_capacity(data.len() + bpb);
        for chunk in data.chunks(bpb) {
            let mut buf = [0u8; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            let ct = self.encrypt(u64::from_le_bytes(buf)).to_le_bytes();
            out.extend_from_slice(&ct[..bpb]);
        }
        out
    }
}

/// The documented key schedule (see module docs).
pub fn key_schedule(key: u128, rounds: usize, block: BlockSize) -> Vec<u64> {
    (0..=rounds)
        .map(|i| {
            let rot = key.rotate_left((19 * i as u32) % 128) as u64;
            (rot ^ splitmix64(i as u64 + 1)) & block.mask()
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// S-box analysis
// ---------------------------------------------------------------------------------------------

/// Differential and linear properties of a 4-bit S-box.
#[derive(Clone, Debug)]
pub struct SboxAnalysis {
    /// Is the S-box a permutation of `0..16`?
    pub bijective: bool,
    /// Difference distribution table: `ddt[Δin][Δout] = #{x : S(x) ⊕ S(x⊕Δin) = Δout}`.
    pub ddt: [[u8; 16]; 16],
    /// Max DDT entry over Δin ≠ 0 ("differential uniformity"). Best possible for 4-bit: 4. Worst: 16.
    pub differential_uniformity: u8,
    /// Linear approximation table: `lat[a][b] = #{x : a·x = b·S(x)} − 8`.
    pub lat: [[i8; 16]; 16],
    /// `max |lat[a][b]|` over `b ≠ 0`. Best possible for 4-bit: 4. Worst (linear): 8.
    pub max_linear_bias: u8,
    /// Nonlinearity = `8 − max_linear_bias`. Best for 4-bit bijections: 4. Linear S-box: 0.
    pub nonlinearity: u8,
    /// Number of `x` with `S(x) = x`.
    pub fixed_points: u8,
}

/// Parity (XOR of all bits) of `x`.
fn parity(x: u8) -> u8 {
    (x.count_ones() & 1) as u8
}

/// Compute the DDT, LAT and summary metrics of a 4-bit S-box (entries are masked to 4 bits).
pub fn analyze_sbox(s: &[u8; 16]) -> SboxAnalysis {
    let s: [u8; 16] = std::array::from_fn(|i| s[i] & 0xF);
    let mut ddt = [[0u8; 16]; 16];
    for din in 0..16usize {
        for x in 0..16usize {
            let dout = s[x] ^ s[x ^ din];
            ddt[din][dout as usize] += 1;
        }
    }
    let differential_uniformity = ddt[1..].iter().flat_map(|r| r.iter()).copied().max().unwrap_or(0);

    let mut lat = [[0i8; 16]; 16];
    let mut max_bias = 0u8;
    for a in 0..16u8 {
        for b in 0..16u8 {
            let count = (0..16u8)
                .filter(|&x| parity(a & x) == parity(b & s[x as usize]))
                .count();
            let v = count as i8 - 8;
            lat[a as usize][b as usize] = v;
            if b != 0 {
                max_bias = max_bias.max(v.unsigned_abs());
            }
        }
    }
    SboxAnalysis {
        bijective: is_bijective(&s),
        ddt,
        differential_uniformity,
        lat,
        max_linear_bias: max_bias,
        nonlinearity: 8 - max_bias,
        fixed_points: (0..16).filter(|&x| s[x] as usize == x).count() as u8,
    }
}

// ---------------------------------------------------------------------------------------------
// Avalanche
// ---------------------------------------------------------------------------------------------

/// Avalanche results: what happens to the ciphertext when one plaintext bit flips.
#[derive(Clone, Debug)]
pub struct Avalanche {
    /// Block size `n` in bits.
    pub bits: usize,
    /// Number of random plaintexts used.
    pub samples: usize,
    /// Average fraction of ciphertext bits that changed (ideal: 0.5).
    pub mean_fraction: f64,
    /// `matrix[i][j]` = probability that output bit `j` flips when input bit `i` flips (ideal: 0.5 everywhere).
    pub matrix: Vec<Vec<f64>>,
    /// Average fraction changed after `0, 1, ..., rounds` rounds.
    pub per_round: Vec<f64>,
    /// `hist[w]` = how many trials changed exactly `w` output bits (ideal: Binomial(n, 1/2)).
    pub hist: Vec<u64>,
    /// `max |matrix[i][j] − 0.5|` — the worst violation of the strict avalanche criterion.
    pub sac_max_dev: f64,
}

/// Measure avalanche with `samples` random plaintexts (deterministic from `seed`).
pub fn avalanche(c: &ToyCipher, samples: usize, seed: u64) -> Avalanche {
    let n = c.bits() as usize;
    let rounds = c.cfg.rounds;
    let mut rng = Rng(seed);
    let mut flips = vec![vec![0u64; n]; n];
    let mut per_round_sum = vec![0u64; rounds + 1];
    let mut hist = vec![0u64; n + 1];
    let samples = samples.max(1);
    for _ in 0..samples {
        let pt = rng.next() & c.mask();
        let base = c.encrypt_trace(pt);
        for (i, row) in flips.iter_mut().enumerate() {
            let tr = c.encrypt_trace(pt ^ (1u64 << i));
            for (r, (a, b)) in base.iter().zip(&tr).enumerate() {
                per_round_sum[r] += (a ^ b).count_ones() as u64;
            }
            let diff = base[rounds] ^ tr[rounds];
            hist[diff.count_ones() as usize] += 1;
            for (j, cell) in row.iter_mut().enumerate() {
                *cell += (diff >> j) & 1;
            }
        }
    }
    let trials = (samples * n) as f64;
    let matrix: Vec<Vec<f64>> = flips
        .iter()
        .map(|row| row.iter().map(|&v| v as f64 / samples as f64).collect())
        .collect();
    let per_round: Vec<f64> = per_round_sum.iter().map(|&s| s as f64 / (trials * n as f64)).collect();
    let sac_max_dev = matrix.iter().flatten().map(|p| (p - 0.5).abs()).fold(0.0, f64::max);
    Avalanche {
        bits: n,
        samples,
        mean_fraction: per_round[rounds],
        matrix,
        per_round,
        hist,
        sac_max_dev,
    }
}

/// Binomial(n, 1/2) probabilities — the ideal shape of the bit-difference histogram.
pub fn binomial_half(n: usize) -> Vec<f64> {
    // Work in logs to avoid overflow: ln C(n,k) − n ln 2.
    (0..=n)
        .map(|k| {
            (ln_gamma(n as f64 + 1.0)
                - ln_gamma(k as f64 + 1.0)
                - ln_gamma((n - k) as f64 + 1.0)
                - n as f64 * std::f64::consts::LN_2)
                .exp()
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Special functions (erfc, incomplete gamma) — implemented here, no extra crates
// ---------------------------------------------------------------------------------------------

/// Complementary error function `erfc(x) = 1 − erf(x)`.
/// Chebyshev-fitted formula (Numerical Recipes `erfcc`), fractional error < 1.2e-7 everywhere.
pub fn erfc(x: f64) -> f64 {
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.5 * z);
    let ans = t
        * (-z * z - 1.265_512_23
            + t * (1.000_023_68
                + t * (0.374_091_96
                    + t * (0.096_784_18
                        + t * (-0.186_288_06
                            + t * (0.278_868_07
                                + t * (-1.135_203_98
                                    + t * (1.488_515_87 + t * (-0.822_152_23 + t * 0.170_872_77)))))))))
            .exp();
    if x >= 0.0 { ans } else { 2.0 - ans }
}

/// `ln Γ(x)` via the Lanczos approximation (`x > 0`).
pub fn ln_gamma(x: f64) -> f64 {
    const G: [f64; 6] = [
        76.180_091_729_471_46,
        -86.505_320_329_416_77,
        24.014_098_240_830_91,
        -1.231_739_572_450_155,
        0.120_865_097_386_617_9e-2,
        -0.539_523_938_495_3e-5,
    ];
    let mut y = x;
    let tmp = x + 5.5;
    let tmp = tmp - (x + 0.5) * tmp.ln();
    let mut ser = 1.000_000_000_190_015;
    for g in G {
        y += 1.0;
        ser += g / y;
    }
    -tmp + (2.506_628_274_631_000_5 * ser / x).ln()
}

/// Regularized upper incomplete gamma `Q(a, x) = Γ(a, x) / Γ(a)`. This is NIST's `igamc`,
/// used to turn a chi-square statistic into a p-value: `p = Q(df/2, χ²/2)`.
pub fn igamc(a: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 1.0;
    }
    let gln = ln_gamma(a);
    if x < a + 1.0 {
        // Series for P(a,x), then Q = 1 − P.
        let mut ap = a;
        let mut sum = 1.0 / a;
        let mut del = sum;
        for _ in 0..1000 {
            ap += 1.0;
            del *= x / ap;
            sum += del;
            if del.abs() < sum.abs() * 1e-15 {
                break;
            }
        }
        1.0 - sum * (-x + a * x.ln() - gln).exp()
    } else {
        // Continued fraction for Q(a,x) (modified Lentz).
        let tiny = 1e-300;
        let mut b = x + 1.0 - a;
        let mut c = 1.0 / tiny;
        let mut d = 1.0 / b;
        let mut h = d;
        for i in 1..1000 {
            let an = -(i as f64) * (i as f64 - a);
            b += 2.0;
            d = an * d + b;
            if d.abs() < tiny {
                d = tiny;
            }
            c = b + an / c;
            if c.abs() < tiny {
                c = tiny;
            }
            d = 1.0 / d;
            let del = d * c;
            h *= del;
            if (del - 1.0).abs() < 1e-15 {
                break;
            }
        }
        (-x + a * x.ln() - gln).exp() * h
    }
}

// ---------------------------------------------------------------------------------------------
// Randomness tests (NIST SP 800-22 style)
// ---------------------------------------------------------------------------------------------

/// Significance level used by NIST SP 800-22: `p ≥ 0.01` → PASS.
pub const ALPHA: f64 = 0.01;

/// Outcome of one statistical randomness test.
#[derive(Clone, Debug)]
pub struct TestResult {
    /// Test name for display.
    pub name: &'static str,
    /// The raw test statistic (meaning depends on the test).
    pub statistic: f64,
    /// p-value, clamped to `[0, 1]`.
    pub p_value: f64,
    /// `p_value >= ALPHA`.
    pub pass: bool,
}

impl TestResult {
    /// Build a result, clamping the p-value and deciding pass/fail against [`ALPHA`].
    fn new(name: &'static str, statistic: f64, p_value: f64) -> Self {
        let p = p_value.clamp(0.0, 1.0);
        Self {
            name,
            statistic,
            p_value: p,
            pass: p >= ALPHA,
        }
    }
}

/// Bit `i` of `data`, MSB-first within each byte.
fn bit(data: &[u8], i: usize) -> u8 {
    (data[i / 8] >> (7 - i % 8)) & 1
}

/// Frequency (monobit) test: are there about as many 1s as 0s?
pub fn monobit_test(data: &[u8]) -> TestResult {
    let n = data.len() * 8;
    if n == 0 {
        return TestResult::new("Monobit frequency", 0.0, 0.0);
    }
    let ones: i64 = data.iter().map(|b| b.count_ones() as i64).sum();
    let s = 2 * ones - n as i64;
    let s_obs = (s.abs() as f64) / (n as f64).sqrt();
    TestResult::new("Monobit frequency", s_obs, erfc(s_obs / std::f64::consts::SQRT_2))
}

/// Runs test: is the number of runs (maximal blocks of identical bits) as expected?
pub fn runs_test(data: &[u8]) -> TestResult {
    let n = data.len() * 8;
    if n < 2 {
        return TestResult::new("Runs", 0.0, 0.0);
    }
    let ones: u64 = data.iter().map(|b| b.count_ones() as u64).sum();
    let pi = ones as f64 / n as f64;
    // Prerequisite frequency check from SP 800-22 §2.3.4.
    if (pi - 0.5).abs() >= 2.0 / (n as f64).sqrt() {
        return TestResult::new("Runs", 0.0, 0.0);
    }
    let mut v = 1u64;
    for i in 1..n {
        if bit(data, i) != bit(data, i - 1) {
            v += 1;
        }
    }
    let nf = n as f64;
    let num = (v as f64 - 2.0 * nf * pi * (1.0 - pi)).abs();
    let den = 2.0 * (2.0 * nf).sqrt() * pi * (1.0 - pi);
    TestResult::new("Runs", v as f64, erfc(num / den))
}

/// Block frequency test with `m`-bit blocks: is the proportion of 1s ≈ 1/2 inside each block?
///
/// The result is always labelled "M=128", the block size [`randomness_suite`] uses.
pub fn block_frequency_test(data: &[u8], m: usize) -> TestResult {
    let n = data.len() * 8;
    let blocks = n / m.max(1);
    if blocks == 0 {
        return TestResult::new("Block frequency (M=128)", 0.0, 0.0);
    }
    let mut chi = 0.0;
    for b in 0..blocks {
        let ones = (0..m).filter(|&j| bit(data, b * m + j) == 1).count();
        let pi = ones as f64 / m as f64;
        chi += (pi - 0.5) * (pi - 0.5);
    }
    chi *= 4.0 * m as f64;
    TestResult::new("Block frequency (M=128)", chi, igamc(blocks as f64 / 2.0, chi / 2.0))
}

/// Chi-square test on the byte distribution (256 bins, 255 degrees of freedom).
pub fn chi_square_bytes(data: &[u8]) -> TestResult {
    if data.is_empty() {
        return TestResult::new("Chi-square bytes (255 df)", 0.0, 0.0);
    }
    let counts = byte_histogram(data);
    let expected = data.len() as f64 / 256.0;
    let chi: f64 = counts.iter().map(|&c| (c as f64 - expected).powi(2) / expected).sum();
    TestResult::new("Chi-square bytes (255 df)", chi, igamc(255.0 / 2.0, chi / 2.0))
}

/// Run all four tests.
pub fn randomness_suite(data: &[u8]) -> Vec<TestResult> {
    vec![
        monobit_test(data),
        runs_test(data),
        block_frequency_test(data, 128),
        chi_square_bytes(data),
    ]
}

/// Count of each byte value `0..=255`.
pub fn byte_histogram(data: &[u8]) -> Vec<u64> {
    let mut h = vec![0u64; 256];
    for &b in data {
        h[b as usize] += 1;
    }
    h
}

/// Shannon entropy in bits per byte (max 8.0).
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let n = data.len() as f64;
    byte_histogram(data)
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

// ---------------------------------------------------------------------------------------------
// Vetted comparison: AES-256 / AES-256-GCM
// ---------------------------------------------------------------------------------------------

/// Fixed demo key for the comparison (NOT a secret — just reproducible output).
const DEMO_AES_KEY: [u8; 32] = [
    0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81, 0x1f, 0x35, 0x2c,
    0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4,
];

/// AES-256-GCM keystream: the ciphertext of `len` zero bytes (GCM = CTR mode + GHASH tag, so
/// encrypting zeros reveals the CTR keystream). Fixed demo key and nonce.
///
/// # Errors
///
/// Returns the AEAD library's message if encryption fails (not expected with the fixed inputs).
pub fn aes_gcm_keystream(len: usize) -> Result<Vec<u8>, String> {
    use aes_gcm::aead::{Aead, KeyInit};
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(&DEMO_AES_KEY).map_err(|e| e.to_string())?;
    let nonce = aes_gcm::aead::Nonce::<aes_gcm::Aes256Gcm>::try_from(&[7u8; 12][..])
        .map_err(|_| "bad nonce length".to_string())?;
    let mut ct = cipher
        .encrypt(&nonce, vec![0u8; len].as_slice())
        .map_err(|e| e.to_string())?;
    ct.truncate(len); // drop the 16-byte authentication tag
    Ok(ct)
}

/// AES-256 encryption of the given plaintext in GCM mode (for the frequency comparison).
///
/// # Errors
///
/// Same as [`aes_gcm_keystream`].
pub fn aes_gcm_encrypt(data: &[u8]) -> Result<Vec<u8>, String> {
    let ks = aes_gcm_keystream(data.len())?;
    Ok(data.iter().zip(ks).map(|(a, b)| a ^ b).collect())
}

/// Avalanche of the raw AES-256 block function (128-bit block): mean fraction + histogram.
///
/// # Errors
///
/// Returns the library's message if the AES key cannot be loaded (not expected).
pub fn aes_block_avalanche(samples: usize, seed: u64) -> Result<(f64, Vec<u64>), String> {
    use aes_gcm::aes::Aes256;
    use aes_gcm::aes::cipher::{BlockCipherEncrypt, KeyInit};
    let aes = Aes256::new_from_slice(&DEMO_AES_KEY).map_err(|e| e.to_string())?;
    let enc = |x: u128| -> u128 {
        let mut b = aes_gcm::aes::Block::from(x.to_be_bytes());
        aes.encrypt_block(&mut b);
        let mut out = [0u8; 16];
        out.copy_from_slice(&b);
        u128::from_be_bytes(out)
    };
    let mut rng = Rng(seed);
    let mut hist = vec![0u64; 129];
    let mut total = 0u64;
    let samples = samples.max(1);
    for _ in 0..samples {
        let pt = ((rng.next() as u128) << 64) | rng.next() as u128;
        let c0 = enc(pt);
        for i in 0..128 {
            let w = (c0 ^ enc(pt ^ (1u128 << i))).count_ones();
            hist[w as usize] += 1;
            total += w as u64;
        }
    }
    Ok((total as f64 / (samples as f64 * 128.0 * 128.0), hist))
}

// ---------------------------------------------------------------------------------------------
// One-shot report for the GUI
// ---------------------------------------------------------------------------------------------

/// Everything the Cipher Sandbox shows for one configuration.
#[derive(Clone, Debug)]
pub struct SandboxReport {
    /// DDT/LAT metrics of the configured S-box.
    pub sbox: SboxAnalysis,
    /// Plaintext-bit avalanche measurements.
    pub avalanche: Avalanche,
    /// Randomness tests on [`KEYSTREAM_BYTES`] of CTR keystream.
    pub keystream_tests: Vec<TestResult>,
    /// Shannon entropy of that keystream (bits per byte).
    pub keystream_entropy: f64,
    /// Byte histogram of the plaintext.
    pub plain_hist: Vec<u64>,
    /// Byte histogram of the ECB ciphertext.
    pub cipher_hist: Vec<u64>,
    /// Shannon entropy of the plaintext (bits per byte).
    pub plain_entropy: f64,
    /// Shannon entropy of the ECB ciphertext (bits per byte).
    pub cipher_entropy: f64,
    /// `decrypt(encrypt(x)) == x` for all sampled `x`.
    pub roundtrip_ok: bool,
    /// The first (up to) four ciphertext blocks as space-separated hex.
    pub first_ct_hex: String,
    /// The expanded round keys.
    pub round_keys: Vec<u64>,
}

/// The same measurements on a vetted algorithm.
#[derive(Clone, Debug)]
pub struct VettedReport {
    /// Randomness tests on AES-256-GCM keystream.
    pub keystream_tests: Vec<TestResult>,
    /// Shannon entropy of that keystream (bits per byte).
    pub keystream_entropy: f64,
    /// Byte histogram of the AES-256-GCM ciphertext.
    pub cipher_hist: Vec<u64>,
    /// Shannon entropy of that ciphertext (bits per byte).
    pub cipher_entropy: f64,
    /// Mean fraction of AES output bits flipped per input-bit flip (ideal 0.5).
    pub aes_avalanche: f64,
    /// Histogram of flipped AES output bits (`0..=128`).
    pub aes_hist: Vec<u64>,
}

/// Bytes of keystream tested (2^16 bytes = 524 288 bits).
pub const KEYSTREAM_BYTES: usize = 1 << 16;

/// Build the toy cipher from `cfg` and run every measurement the sandbox shows.
///
/// # Errors
///
/// Returns the [`CipherError`] message if `cfg` is invalid.
pub fn analyze(cfg: &CipherConfig, plaintext: &[u8], samples: usize) -> Result<SandboxReport, String> {
    let c = ToyCipher::new(cfg.clone()).map_err(|e| e.to_string())?;
    let av = avalanche(&c, samples, 42);
    let ks = c.ctr_keystream(KEYSTREAM_BYTES);
    let ct = c.encrypt_ecb(plaintext);
    let mut rng = Rng(7);
    let roundtrip_ok = (0..256).all(|_| {
        let x = rng.next() & c.mask();
        c.decrypt(c.encrypt(x)) == x
    });
    let first_ct_hex = ct
        .chunks(c.cfg.block.bytes())
        .take(4)
        .map(hex::encode)
        .collect::<Vec<_>>()
        .join(" ");
    Ok(SandboxReport {
        sbox: analyze_sbox(&c.cfg.sbox.table()),
        avalanche: av,
        keystream_tests: randomness_suite(&ks),
        keystream_entropy: shannon_entropy(&ks),
        plain_hist: byte_histogram(plaintext),
        cipher_hist: byte_histogram(&ct),
        plain_entropy: shannon_entropy(plaintext),
        cipher_entropy: shannon_entropy(&ct),
        roundtrip_ok,
        first_ct_hex,
        round_keys: c.round_keys.clone(),
    })
}

/// The same measurements on AES-256(-GCM), for comparison.
///
/// # Errors
///
/// Propagates errors from the AES helpers (not expected in practice).
pub fn analyze_vetted(plaintext: &[u8], samples: usize) -> Result<VettedReport, String> {
    let ks = aes_gcm_keystream(KEYSTREAM_BYTES)?;
    let ct = aes_gcm_encrypt(plaintext)?;
    let (aes_avalanche, aes_hist) = aes_block_avalanche(samples, 42)?;
    Ok(VettedReport {
        keystream_tests: randomness_suite(&ks),
        keystream_entropy: shannon_entropy(&ks),
        cipher_hist: byte_histogram(&ct),
        cipher_entropy: shannon_entropy(&ct),
        aes_avalanche,
        aes_hist,
    })
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn all_layers() -> Vec<Layer> {
        vec![Layer::AddKey, Layer::Sbox, Layer::Permute, Layer::AddMod, Layer::Rotate]
    }

    #[test]
    fn roundtrip_many_configs() {
        for block in [BlockSize::B16, BlockSize::B64] {
            for sbox in [SboxChoice::Present, SboxChoice::Identity, SboxChoice::Linear] {
                for perm in [PermChoice::Present, PermChoice::Identity, PermChoice::Random(99)] {
                    for rounds in [1, 5, 16] {
                        let cfg = CipherConfig {
                            block,
                            rounds,
                            layers: all_layers(),
                            sbox: sbox.clone(),
                            perm,
                            rotate_bits: 5,
                            key: (0xDEAD_BEEF_u128 << 64) | 0x1234,
                        };
                        let c = ToyCipher::new(cfg).unwrap();
                        let mut rng = Rng(1);
                        for _ in 0..200 {
                            let x = rng.next() & block.mask();
                            assert_eq!(c.decrypt(c.encrypt(x)), x);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn roundtrip_custom_layer_order() {
        let cfg = CipherConfig {
            layers: vec![Layer::Rotate, Layer::Sbox, Layer::AddMod, Layer::Permute, Layer::AddKey],
            ..Default::default()
        };
        let c = ToyCipher::new(cfg).unwrap();
        for x in [0u64, 1, u64::MAX, 0x0123_4567_89AB_CDEF] {
            assert_eq!(c.decrypt(c.encrypt(x)), x);
        }
    }

    #[test]
    fn encryption_changes_data_and_depends_on_key() {
        let c1 = ToyCipher::new(CipherConfig::default()).unwrap();
        let c2 = ToyCipher::new(CipherConfig {
            key: 1,
            ..Default::default()
        })
        .unwrap();
        assert_ne!(c1.encrypt(0), 0);
        assert_ne!(c1.encrypt(0), c2.encrypt(0));
    }

    #[test]
    fn bad_configs_rejected() {
        let mut cfg = CipherConfig {
            rounds: 0,
            ..Default::default()
        };
        assert!(ToyCipher::new(cfg.clone()).is_err());
        cfg.rounds = 17;
        assert!(ToyCipher::new(cfg.clone()).is_err());
        cfg.rounds = 4;
        cfg.sbox = SboxChoice::Custom([0; 16]);
        assert_eq!(ToyCipher::new(cfg.clone()).unwrap_err(), CipherError::SboxNotBijective);
        cfg.sbox = SboxChoice::Present;
        cfg.layers.clear();
        assert_eq!(ToyCipher::new(cfg).unwrap_err(), CipherError::NoLayers);
    }

    #[test]
    fn present_permutation_is_a_permutation() {
        for n in [16u32, 64] {
            for choice in [PermChoice::Present, PermChoice::Random(5), PermChoice::Identity] {
                let mut p = build_perm(choice, n);
                p.sort();
                assert_eq!(p, (0..n).collect::<Vec<_>>());
            }
        }
        // PRESENT spec: bit 1 → 16, bit 4 → 1, bit 63 → 63.
        let p = build_perm(PermChoice::Present, 64);
        assert_eq!((p[1], p[4], p[63]), (16, 1, 63));
    }

    #[test]
    fn parse_helpers() {
        assert_eq!(parse_hex_key("0x00ff").unwrap(), 255);
        assert_eq!(parse_hex_key("de ad_be ef").unwrap(), 0xDEAD_BEEF);
        assert_eq!(parse_hex_key("0XfF").unwrap(), 255);
        // Only one prefix is stripped: "0x0x1" is not a valid key.
        assert!(parse_hex_key("0x0x1").is_err());
        assert!(parse_hex_key("").is_err());
        assert!(parse_hex_key("xyz").is_err());
        assert!(parse_hex_key(&"f".repeat(33)).is_err());
        assert_eq!(parse_sbox("C 5 6 B 9 0 A D 3 E F 8 4 7 1 2").unwrap(), PRESENT_SBOX);
        assert_eq!(parse_sbox("C56B90AD3EF84712").unwrap(), PRESENT_SBOX);
        assert!(parse_sbox("123").is_err());
        assert!(parse_sbox("C56B90AD3EF8471G").is_err());
    }

    #[test]
    fn sbox_metrics_present_vs_linear() {
        let p = analyze_sbox(&PRESENT_SBOX);
        assert!(p.bijective);
        assert_eq!(p.differential_uniformity, 4);
        assert_eq!(p.nonlinearity, 4);
        assert_eq!(p.fixed_points, 0);

        let l = analyze_sbox(&LINEAR_SBOX);
        assert!(l.bijective);
        assert_eq!(
            l.differential_uniformity, 16,
            "linear S-box maps each Δin to exactly one Δout"
        );
        assert_eq!(l.nonlinearity, 0);

        let id = analyze_sbox(&IDENTITY_SBOX);
        assert_eq!(id.differential_uniformity, 16);
        assert_eq!(id.nonlinearity, 0);
        assert_eq!(id.fixed_points, 16);
        // DDT rows always sum to 16.
        for row in p.ddt {
            assert_eq!(row.iter().map(|&v| v as u32).sum::<u32>(), 16);
        }
        // LAT[0][0] = 8 (trivial approximation always holds).
        assert_eq!(p.lat[0][0], 8);
    }

    #[test]
    fn linear_sbox_really_is_affine() {
        for a in 0..16usize {
            for b in 0..16usize {
                assert_eq!(LINEAR_SBOX[a ^ b] ^ LINEAR_SBOX[a] ^ LINEAR_SBOX[b], LINEAR_SBOX[0]);
            }
        }
    }

    #[test]
    fn avalanche_strong_vs_weak() {
        let strong = ToyCipher::new(CipherConfig::default()).unwrap();
        let a = avalanche(&strong, 64, 1);
        assert!((a.mean_fraction - 0.5).abs() < 0.03, "strong mean {}", a.mean_fraction);
        assert_eq!(a.per_round.len(), 9);
        assert_eq!(a.per_round[0], 1.0 / 64.0); // before any round exactly one bit differs
        assert_eq!(a.hist.iter().sum::<u64>(), 64 * 64);
        assert_eq!(a.matrix.len(), 64);

        // Identity S-box + identity permutation + XOR only: one flipped bit stays one flipped bit.
        let weak = ToyCipher::new(CipherConfig {
            sbox: SboxChoice::Identity,
            perm: PermChoice::Identity,
            layers: vec![Layer::AddKey, Layer::Sbox, Layer::Permute],
            ..Default::default()
        })
        .unwrap();
        let w = avalanche(&weak, 16, 1);
        assert!((w.mean_fraction - 1.0 / 64.0).abs() < 1e-12);
        assert!((w.sac_max_dev - 0.5).abs() < 1e-12);
    }

    #[test]
    fn avalanche_grows_with_rounds() {
        let c = ToyCipher::new(CipherConfig {
            rounds: 6,
            ..Default::default()
        })
        .unwrap();
        let a = avalanche(&c, 32, 3);
        assert!(a.per_round[1] < a.per_round[2]);
        assert!(a.per_round[2] < a.per_round[4]);
    }

    #[test]
    fn binomial_sums_to_one() {
        let b = binomial_half(64);
        assert!((b.iter().sum::<f64>() - 1.0).abs() < 1e-9);
        assert!((b[32] - 0.0993).abs() < 1e-3);
    }

    #[test]
    fn erfc_known_values() {
        assert!((erfc(0.0) - 1.0).abs() < 1e-7);
        assert!((erfc(1.0) - 0.157_299_207).abs() < 1e-7);
        assert!((erfc(2.0) - 0.004_677_735).abs() < 1e-8);
        assert!((erfc(-1.0) - 1.842_700_793).abs() < 1e-7);
    }

    #[test]
    fn igamc_known_values() {
        // Q(1, x) = e^{-x}
        assert!((igamc(1.0, 2.0) - (-2.0f64).exp()).abs() < 1e-10);
        // Q(0.5, x) = erfc(sqrt(x))
        assert!((igamc(0.5, 1.0) - erfc(1.0)).abs() < 1e-6);
        // NIST SP 800-22 block-frequency example: igamc(3/2, 1/2) = 0.801252
        assert!((igamc(1.5, 0.5) - 0.801_252).abs() < 1e-6);
        assert!((ln_gamma(5.0) - 24f64.ln()).abs() < 1e-10);
    }

    #[test]
    fn nist_monobit_example() {
        // SP 800-22 §2.1.8 example: ε = 1011010101, n = 10, P-value = 0.527089.
        // Pack the 10 bits into bytes and test just those bits via a padded check:
        let bits = [1, 0, 1, 1, 0, 1, 0, 1, 0, 1];
        let s: i32 = bits.iter().map(|&b| 2 * b - 1).sum();
        let s_obs = (s.abs() as f64) / 10f64.sqrt();
        assert!((erfc(s_obs / std::f64::consts::SQRT_2) - 0.527_089).abs() < 1e-5);
    }

    #[test]
    fn randomness_tests_detect_bad_data() {
        let zeros = vec![0u8; 4096];
        assert!(randomness_suite(&zeros).iter().all(|t| !t.pass));
        let alternating = vec![0x55u8; 4096]; // balanced, but far too many runs
        assert!(monobit_test(&alternating).pass);
        assert!(!runs_test(&alternating).pass);
        assert!(!chi_square_bytes(&alternating).pass);
    }

    #[test]
    fn strong_toy_and_aes_pass_randomness() {
        let c = ToyCipher::new(CipherConfig::default()).unwrap();
        let ks = c.ctr_keystream(1 << 14);
        assert!(randomness_suite(&ks).iter().all(|t| t.pass));
        let aes = aes_gcm_keystream(1 << 14).unwrap();
        assert!(randomness_suite(&aes).iter().all(|t| t.pass));
        assert!(shannon_entropy(&aes) > 7.9);
    }

    #[test]
    fn aes_avalanche_is_half() {
        let (m, h) = aes_block_avalanche(8, 1).unwrap();
        assert!((m - 0.5).abs() < 0.02, "{m}");
        assert_eq!(h.iter().sum::<u64>(), 8 * 128);
    }

    #[test]
    fn aes_gcm_encrypt_is_xor_with_keystream() {
        let pt = b"hello world";
        let ct = aes_gcm_encrypt(pt).unwrap();
        let back = aes_gcm_encrypt(&ct).unwrap(); // CTR is its own inverse
        assert_eq!(&back, pt);
    }

    #[test]
    fn entropy_and_histogram() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[5; 100]), 0.0);
        let all: Vec<u8> = (0..=255).collect();
        assert!((shannon_entropy(&all) - 8.0).abs() < 1e-12);
        assert_eq!(byte_histogram(&all).iter().sum::<u64>(), 256);
    }

    #[test]
    fn full_report_runs() {
        let r = analyze(
            &CipherConfig {
                block: BlockSize::B16,
                ..Default::default()
            },
            b"attack at dawn",
            8,
        )
        .unwrap();
        assert!(r.roundtrip_ok);
        assert_eq!(r.avalanche.bits, 16);
        assert_eq!(r.keystream_tests.len(), 4);
        assert_eq!(r.round_keys.len(), 9);
        assert!(
            analyze(
                &CipherConfig {
                    rounds: 0,
                    ..Default::default()
                },
                b"x",
                8
            )
            .is_err()
        );
    }
}
