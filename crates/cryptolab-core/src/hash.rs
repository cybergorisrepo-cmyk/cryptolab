//! Hash functions and password hashing — the engine behind the "Hash & Password Lab" tab.
//!
//! What lives here (no GUI code):
//!
//! * [`digest`] — the four **vetted** hash functions banks, shops and mail servers rely on:
//!   SHA-256 / SHA-512 (FIPS 180-4) and SHA3-256 / SHA3-512 (FIPS 202).
//! * [`avalanche`] / [`avalanche_samples`] — flip ONE input bit and watch ~50 % of the output bits change.
//! * [`toy_hash`] / [`birthday_search`] — a deliberately weak, short hash (**EXPERIMENTAL**) and a
//!   birthday-collision finder that shows collisions appear after only ~√(2ⁿ) tries.
//!   This is *why* real digests are 256 bits long: a collision then needs ~2¹²⁸ tries.
//! * [`hash_password`] — four ways to store a password, from terrible (plain SHA-256) to
//!   recommended (Argon2id), each timed on this machine, plus [`verify_argon2`].
//! * [`analyze_password`] / [`crack_time_estimate`] — rough "how long would an attacker need" maths.
//!
//! All attacker speeds in this module are **illustrative** round numbers, not measurements of any
//! specific hardware. They are meant to show orders of magnitude, nothing more.

use std::collections::HashMap;
use std::fmt;
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version};
use rand::{Rng, RngExt};
use sha2::{Digest, Sha256, Sha512};
use sha3::{Sha3_256, Sha3_512};

// ---------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------

/// Everything that can go wrong in this module (always shown to the user, never a panic).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashError {
    /// The message is empty, so there is no bit to flip.
    EmptyMessage,
    /// A bit index past the end of the message.
    BitOutOfRange {
        /// Requested bit index.
        bit: usize,
        /// Number of bits in the message.
        len_bits: usize,
    },
    /// Toy hash width outside the supported 1..=64 bits.
    BadBits(u32),
    /// Invalid password-hashing parameters (e.g. Argon2 memory too small).
    BadParams(String),
    /// A stored hash string that cannot be parsed.
    Malformed(String),
}

impl fmt::Display for HashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HashError::EmptyMessage => write!(f, "the message is empty — type something to hash"),
            HashError::BitOutOfRange { bit, len_bits } => {
                write!(f, "bit {bit} is out of range (message has {len_bits} bits)")
            }
            HashError::BadBits(b) => write!(f, "hash width must be 1..=64 bits, got {b}"),
            HashError::BadParams(s) => write!(f, "invalid parameters: {s}"),
            HashError::Malformed(s) => write!(f, "malformed hash string: {s}"),
        }
    }
}

impl std::error::Error for HashError {}

// ---------------------------------------------------------------------------------------------
// Vetted hash functions
// ---------------------------------------------------------------------------------------------

/// The four standardized hash functions shown in the lab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashAlg {
    /// SHA-256 (FIPS 180-4) — TLS certificates, Bitcoin, code signing.
    Sha256,
    /// SHA-512 (FIPS 180-4) — faster than SHA-256 on 64-bit CPUs, Ed25519 internals.
    Sha512,
    /// SHA3-256 (FIPS 202, Keccak sponge) — a structurally different backup to SHA-2.
    Sha3_256,
    /// SHA3-512 (FIPS 202).
    Sha3_512,
}

impl HashAlg {
    /// All algorithms, in display order.
    pub const ALL: [HashAlg; 4] = [HashAlg::Sha256, HashAlg::Sha512, HashAlg::Sha3_256, HashAlg::Sha3_512];

    /// Human-readable name.
    pub fn name(self) -> &'static str {
        match self {
            HashAlg::Sha256 => "SHA-256",
            HashAlg::Sha512 => "SHA-512",
            HashAlg::Sha3_256 => "SHA3-256",
            HashAlg::Sha3_512 => "SHA3-512",
        }
    }

    /// Output size in bits.
    pub fn output_bits(self) -> usize {
        match self {
            HashAlg::Sha256 | HashAlg::Sha3_256 => 256,
            HashAlg::Sha512 | HashAlg::Sha3_512 => 512,
        }
    }

    /// The standard that defines it.
    pub fn standard(self) -> &'static str {
        match self {
            HashAlg::Sha256 | HashAlg::Sha512 => "FIPS 180-4",
            HashAlg::Sha3_256 | HashAlg::Sha3_512 => "FIPS 202",
        }
    }

    /// Generic collision resistance in bits (birthday bound = half the output size).
    pub fn collision_bits(self) -> usize {
        self.output_bits() / 2
    }
}

/// Hash `data` with `alg` and return the digest bytes.
pub fn digest(alg: HashAlg, data: &[u8]) -> Vec<u8> {
    match alg {
        HashAlg::Sha256 => Sha256::digest(data).to_vec(),
        HashAlg::Sha512 => Sha512::digest(data).to_vec(),
        HashAlg::Sha3_256 => Sha3_256::digest(data).to_vec(),
        HashAlg::Sha3_512 => Sha3_512::digest(data).to_vec(),
    }
}

/// Hash `data` and return lowercase hex.
pub fn digest_hex(alg: HashAlg, data: &[u8]) -> String {
    hex::encode(digest(alg, data))
}

// ---------------------------------------------------------------------------------------------
// Avalanche effect
// ---------------------------------------------------------------------------------------------

/// Return a copy of `data` with bit number `bit` flipped (bit 0 = most significant bit of byte 0).
///
/// # Errors
///
/// [`HashError::EmptyMessage`] for empty `data`; [`HashError::BitOutOfRange`] if `bit` is past
/// the end.
pub fn flip_bit(data: &[u8], bit: usize) -> Result<Vec<u8>, HashError> {
    if data.is_empty() {
        return Err(HashError::EmptyMessage);
    }
    let len_bits = data.len() * 8;
    if bit >= len_bits {
        return Err(HashError::BitOutOfRange { bit, len_bits });
    }
    let mut out = data.to_vec();
    out[bit / 8] ^= 0x80 >> (bit % 8);
    Ok(out)
}

/// Per-bit difference of two equal-length byte strings (`true` = this bit differs).
/// If the lengths differ, only the common prefix is compared.
pub fn bit_diff(a: &[u8], b: &[u8]) -> Vec<bool> {
    a.iter()
        .zip(b)
        .flat_map(|(x, y)| {
            let d = x ^ y;
            (0..8).map(move |i| d & (0x80 >> i) != 0)
        })
        .collect()
}

/// For two hex strings: which hex characters differ (`true` = different). Used to highlight digests.
pub fn hex_char_diff(a: &str, b: &str) -> Vec<bool> {
    a.chars().zip(b.chars()).map(|(x, y)| x != y).collect()
}

/// Result of a one-bit-flip experiment.
#[derive(Debug, Clone, PartialEq)]
pub struct AvalancheDemo {
    /// Algorithm used.
    pub alg: HashAlg,
    /// Which input bit was flipped.
    pub flipped_bit: usize,
    /// The message after flipping.
    pub flipped_message: Vec<u8>,
    /// Digest of the original message.
    pub digest_a: Vec<u8>,
    /// Digest of the flipped message.
    pub digest_b: Vec<u8>,
    /// Per-output-bit difference (`true` = changed).
    pub diff: Vec<bool>,
    /// Number of output bits that changed.
    pub changed: usize,
    /// `changed / output bits` — ideal ≈ 0.5.
    pub fraction: f64,
}

/// Hash `message`, flip input bit `bit`, hash again and compare the two digests.
///
/// # Errors
///
/// Same as [`flip_bit`].
pub fn avalanche(alg: HashAlg, message: &[u8], bit: usize) -> Result<AvalancheDemo, HashError> {
    let flipped = flip_bit(message, bit)?;
    let digest_a = digest(alg, message);
    let digest_b = digest(alg, &flipped);
    let diff = bit_diff(&digest_a, &digest_b);
    let changed = diff.iter().filter(|&&d| d).count();
    let fraction = changed as f64 / diff.len().max(1) as f64;
    Ok(AvalancheDemo {
        alg,
        flipped_bit: bit,
        flipped_message: flipped,
        digest_a,
        digest_b,
        diff,
        changed,
        fraction,
    })
}

/// Flip `n` randomly chosen, **distinct** input bits (one at a time) and return the fraction of
/// output bits changed for each. `n` is capped at the message length in bits (flipping the same bit
/// twice would just repeat a result). For a good hash the values cluster tightly around 0.5.
///
/// # Errors
///
/// [`HashError::EmptyMessage`] if `message` is empty.
pub fn avalanche_samples<R: Rng + ?Sized>(
    alg: HashAlg,
    message: &[u8],
    n: usize,
    rng: &mut R,
) -> Result<Vec<f64>, HashError> {
    if message.is_empty() {
        return Err(HashError::EmptyMessage);
    }
    let len_bits = message.len() * 8;
    let base = digest(alg, message);
    let out_bits = (base.len() * 8) as f64;
    rand::seq::index::sample(rng, len_bits, n.min(len_bits))
        .into_iter()
        .map(|bit| {
            let d = digest(alg, &flip_bit(message, bit)?);
            let changed = bit_diff(&base, &d).iter().filter(|&&x| x).count();
            Ok(changed as f64 / out_bits)
        })
        .collect()
}

/// Mean of a slice (0.0 when empty).
pub fn mean(xs: &[f64]) -> f64 {
    if xs.is_empty() {
        0.0
    } else {
        xs.iter().sum::<f64>() / xs.len() as f64
    }
}

// ---------------------------------------------------------------------------------------------
// Weak hashes and the birthday paradox (EXPERIMENTAL)
// ---------------------------------------------------------------------------------------------

/// Short hashes used to demonstrate collisions. **EXPERIMENTAL — educational only, not for production.**
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WeakHash {
    /// The classic "multiply by 31 and add" string hash (as in Java's `String.hashCode`),
    /// truncated to n bits. Not cryptographic at all: "Aa" and "BB" collide by construction.
    Poly31,
    /// Real SHA-256, but only the first n bits are kept. Shows that even a perfect hash
    /// collides quickly when its output is short.
    TruncatedSha256,
}

impl WeakHash {
    /// Both variants, in display order.
    pub const ALL: [WeakHash; 2] = [WeakHash::TruncatedSha256, WeakHash::Poly31];

    /// Human-readable name.
    pub fn name(self) -> &'static str {
        match self {
            WeakHash::Poly31 => "Toy poly-31 string hash",
            WeakHash::TruncatedSha256 => "SHA-256 truncated to n bits",
        }
    }
}

/// Mask keeping the low `bits` bits of a `u64` (`bits` must be 1..=64).
fn low_mask(bits: u32) -> u64 {
    if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 }
}

/// Compute an n-bit weak hash of `data` (`bits` in 1..=64). **EXPERIMENTAL.**
///
/// # Errors
///
/// [`HashError::BadBits`] if `bits` is outside 1..=64.
pub fn toy_hash(kind: WeakHash, bits: u32, data: &[u8]) -> Result<u64, HashError> {
    if !(1..=64).contains(&bits) {
        return Err(HashError::BadBits(bits));
    }
    let full = match kind {
        WeakHash::Poly31 => {
            // h = h*31 + byte, wrapping at 32 bits (exactly Java's String.hashCode for ASCII).
            let h = data
                .iter()
                .fold(0u32, |h, &b| h.wrapping_mul(31).wrapping_add(u32::from(b)));
            u64::from(h)
        }
        WeakHash::TruncatedSha256 => {
            // Take the FIRST 64 bits of SHA-256 as a big-endian integer, then keep the top `bits`.
            let d = Sha256::digest(data);
            let mut first = [0u8; 8];
            first.copy_from_slice(&d[..8]);
            let v = u64::from_be_bytes(first);
            return Ok(if bits >= 64 { v } else { v >> (64 - bits) });
        }
    };
    Ok(full & low_mask(bits))
}

/// Outcome of one birthday-collision search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BirthdayResult {
    /// Which weak hash was attacked.
    pub kind: WeakHash,
    /// Hash width in bits.
    pub bits: u32,
    /// How many different messages were hashed before two matched.
    pub tries: u64,
    /// First colliding message.
    pub message_a: String,
    /// Second colliding message (different from the first).
    pub message_b: String,
    /// The shared hash value.
    pub hash: u64,
}

/// Expected number of tries until the first collision for an ideal n-bit hash: √(π/2 · 2ⁿ) ≈ 1.25·2^(n/2).
pub fn birthday_expected_tries(bits: u32) -> f64 {
    (std::f64::consts::FRAC_PI_2 * 2f64.powi(bits as i32)).sqrt()
}

/// The rule-of-thumb birthday bound √(2ⁿ) = 2^(n/2).
pub fn birthday_sqrt_bound(bits: u32) -> f64 {
    2f64.powf(f64::from(bits) / 2.0)
}

/// A random, realistic-looking payment instruction (so collisions are visibly dangerous).
fn random_payment<R: Rng + ?Sized>(rng: &mut R) -> String {
    const NAMES: [&str; 8] = ["Alice", "Bob", "Carol", "Dave", "Eve", "Mallory", "Trent", "Peggy"];
    let name = NAMES[rng.random_range(0..NAMES.len())];
    format!(
        "PAY ${}.{:02} TO {name} ACCT {:010}",
        rng.random_range(1..100_000u32),
        rng.random_range(0..100u32),
        rng.random_range(0..10_000_000_000u64)
    )
}

/// Hash random payment messages until two *different* ones share the same n-bit hash.
///
/// `bits` must be 1..=40 so the search always ends quickly (expected ≤ ~1.3 million tries).
/// **EXPERIMENTAL — educational only.**
///
/// # Errors
///
/// [`HashError::BadBits`] if `bits` is outside 1..=40.
pub fn birthday_search<R: Rng + ?Sized>(kind: WeakHash, bits: u32, rng: &mut R) -> Result<BirthdayResult, HashError> {
    if !(1..=40).contains(&bits) {
        return Err(HashError::BadBits(bits));
    }
    // hash value -> the message that produced it
    let mut seen: HashMap<u64, String> = HashMap::new();
    let mut tries = 0u64;
    loop {
        let msg = random_payment(rng);
        tries += 1;
        let h = toy_hash(kind, bits, msg.as_bytes())?;
        match seen.get(&h) {
            Some(prev) if *prev != msg => {
                return Ok(BirthdayResult {
                    kind,
                    bits,
                    tries,
                    message_a: prev.clone(),
                    message_b: msg,
                    hash: h,
                });
            }
            Some(_) => {} // exact same message generated twice — not a real collision, keep going
            None => {
                seen.insert(h, msg);
            }
        }
    }
}

/// Run [`birthday_search`] `runs` times (fresh random messages each run).
///
/// # Errors
///
/// Same as [`birthday_search`].
pub fn birthday_runs<R: Rng + ?Sized>(
    kind: WeakHash,
    bits: u32,
    runs: usize,
    rng: &mut R,
) -> Result<Vec<BirthdayResult>, HashError> {
    (0..runs).map(|_| birthday_search(kind, bits, rng)).collect()
}

/// A *targeted* collision for the toy poly-31 hash, found with zero search:
/// "Aa" and "BB" hash the same because `'A'·31 + 'a' = 65·31 + 97 = 2112 = 66·31 + 66`.
/// Any string made of such blocks collides too (`"AaAa"`, `"BBBB"`, `"AaBB"`, ...).
pub const POLY31_COLLISION: (&str, &str) = ("Transfer $100 to Alice, ref Aa", "Transfer $100 to Alice, ref BB");

// ---------------------------------------------------------------------------------------------
// Password storage
// ---------------------------------------------------------------------------------------------

/// Four ways a website can store a password, from worst to best.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PasswordScheme {
    /// `SHA-256(password)` — identical passwords give identical hashes; rainbow tables work. BAD.
    PlainSha256,
    /// `SHA-256(salt ‖ password)` — salt stops precomputation, but each guess costs ~nothing. STILL BAD.
    SaltedSha256,
    /// PBKDF2-HMAC-SHA256 with many iterations (NIST SP 800-132) — slow, but GPUs love it. OK-ish.
    Pbkdf2Sha256,
    /// Argon2id (RFC 9106) — slow AND memory-hard, so GPUs/ASICs gain little. RECOMMENDED.
    Argon2id,
}

impl PasswordScheme {
    /// All schemes, worst first.
    pub const ALL: [PasswordScheme; 4] = [
        PasswordScheme::PlainSha256,
        PasswordScheme::SaltedSha256,
        PasswordScheme::Pbkdf2Sha256,
        PasswordScheme::Argon2id,
    ];

    /// Short display name.
    pub fn name(self) -> &'static str {
        match self {
            PasswordScheme::PlainSha256 => "SHA-256 (unsalted)",
            PasswordScheme::SaltedSha256 => "SHA-256 + salt",
            PasswordScheme::Pbkdf2Sha256 => "PBKDF2-HMAC-SHA256",
            PasswordScheme::Argon2id => "Argon2id",
        }
    }

    /// One-line verdict for the UI.
    pub fn verdict(self) -> &'static str {
        match self {
            PasswordScheme::PlainSha256 => "BAD: same password = same hash, rainbow tables, billions of guesses/s",
            PasswordScheme::SaltedSha256 => "BAD: salt stops rainbow tables, but guessing is still billions/s",
            PasswordScheme::Pbkdf2Sha256 => "ACCEPTABLE: slow per guess, but GPUs still run it in parallel",
            PasswordScheme::Argon2id => "RECOMMENDED: slow and memory-hard, GPUs gain little",
        }
    }
}

/// Cost parameters for the slow schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordParams {
    /// PBKDF2 iteration count (OWASP 2023+: 600 000 for HMAC-SHA256).
    pub pbkdf2_iterations: u32,
    /// Argon2 memory in KiB (OWASP minimum: 19 456 KiB = 19 MiB).
    pub argon2_m_kib: u32,
    /// Argon2 passes over memory (OWASP minimum with 19 MiB: 2).
    pub argon2_t: u32,
    /// Argon2 lanes / parallelism.
    pub argon2_p: u32,
}

impl Default for PasswordParams {
    /// OWASP Password Storage Cheat Sheet minimums — modest enough to keep the demo quick.
    fn default() -> Self {
        Self {
            pbkdf2_iterations: 600_000,
            argon2_m_kib: 19_456,
            argon2_t: 2,
            argon2_p: 1,
        }
    }
}

/// One stored-password result.
#[derive(Debug, Clone, PartialEq)]
pub struct PasswordHashResult {
    /// Which scheme produced it.
    pub scheme: PasswordScheme,
    /// What the database would store (hex, or a PHC string for Argon2id).
    pub stored: String,
    /// Wall-clock time to compute ONE hash on this machine.
    pub elapsed: Duration,
}

/// PBKDF2-HMAC-SHA256 into `out_len` bytes (thin wrapper over the vetted `pbkdf2` crate).
///
/// # Errors
///
/// [`HashError::BadParams`] if `iterations` or `out_len` is zero.
pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32, out_len: usize) -> Result<Vec<u8>, HashError> {
    if iterations == 0 {
        return Err(HashError::BadParams("PBKDF2 needs at least 1 iteration".into()));
    }
    if out_len == 0 {
        return Err(HashError::BadParams("output length must be > 0".into()));
    }
    let mut out = vec![0u8; out_len];
    pbkdf2::pbkdf2::<pbkdf2::hmac::Hmac<Sha256>>(password, salt, iterations, &mut out)
        .map_err(|e| HashError::BadParams(format!("PBKDF2: {e}")))?;
    Ok(out)
}

/// Wrap an `argon2` crate error as [`HashError::BadParams`].
fn argon2_err(e: impl fmt::Display) -> HashError {
    HashError::BadParams(format!("Argon2: {e}"))
}

/// Build an Argon2id hasher from our params.
fn argon2_hasher(params: &PasswordParams) -> Result<Argon2<'static>, HashError> {
    let p = Params::new(params.argon2_m_kib, params.argon2_t, params.argon2_p, None).map_err(argon2_err)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, p))
}

/// Hash `password` with `scheme`. `salt` is ignored for the unsalted scheme and should be
/// 16 random bytes for the others (unique per user!). The password is never stored or logged.
///
/// # Errors
///
/// [`HashError::BadParams`] if the PBKDF2/Argon2 parameters or the salt are rejected.
pub fn hash_password(
    scheme: PasswordScheme,
    password: &[u8],
    salt: &[u8],
    params: &PasswordParams,
) -> Result<PasswordHashResult, HashError> {
    let t0 = Instant::now();
    let stored = match scheme {
        PasswordScheme::PlainSha256 => hex::encode(Sha256::digest(password)),
        PasswordScheme::SaltedSha256 => {
            let mut h = Sha256::new();
            h.update(salt);
            h.update(password);
            format!("{}${}", hex::encode(salt), hex::encode(h.finalize()))
        }
        PasswordScheme::Pbkdf2Sha256 => {
            let dk = pbkdf2_sha256(password, salt, params.pbkdf2_iterations, 32)?;
            format!(
                "pbkdf2-sha256${}${}${}",
                params.pbkdf2_iterations,
                hex::encode(salt),
                hex::encode(dk)
            )
        }
        PasswordScheme::Argon2id => argon2_hasher(params)?
            .hash_password_with_salt(password, salt)
            .map_err(argon2_err)?
            .to_string(),
    };
    Ok(PasswordHashResult {
        scheme,
        stored,
        elapsed: t0.elapsed(),
    })
}

/// Run all four schemes with a fresh random 16-byte salt each (as a real site would per user).
///
/// # Errors
///
/// Same as [`hash_password`].
pub fn hash_password_all<R: Rng + ?Sized>(
    password: &[u8],
    params: &PasswordParams,
    rng: &mut R,
) -> Result<Vec<PasswordHashResult>, HashError> {
    PasswordScheme::ALL
        .iter()
        .map(|&s| {
            let mut salt = [0u8; 16];
            rng.fill_bytes(&mut salt);
            hash_password(s, password, &salt, params)
        })
        .collect()
}

/// Check `password` against an Argon2 PHC string (`$argon2id$v=19$m=...`), using the parameters
/// stored inside the string. `Ok(false)` = wrong password.
///
/// # Errors
///
/// [`HashError::Malformed`] if `phc` is not a valid PHC string.
pub fn verify_argon2(password: &[u8], phc: &str) -> Result<bool, HashError> {
    // Parse first so a malformed string is reported as an error, not as "wrong password".
    let parsed = argon2::PasswordHash::new(phc).map_err(|e| HashError::Malformed(e.to_string()))?;
    Ok(Argon2::default().verify_password(password, &parsed).is_ok())
}

// ---------------------------------------------------------------------------------------------
// Crack-time estimates (ILLUSTRATIVE)
// ---------------------------------------------------------------------------------------------

/// Illustrative speed of an attacker's GPU rig on plain SHA-256: 10 billion guesses per second.
/// (A single modern high-end GPU is in the 10¹⁰ range; this is a round number, not a benchmark.)
pub const GPU_SHA256_PER_SEC: f64 = 1e10;

/// Illustrative: how many times faster than ONE core of this machine an attacker's rig runs Argon2id.
/// Memory-hardness limits GPU gains, so the factor is small compared with SHA-256.
pub const ARGON2_ATTACKER_SPEEDUP: f64 = 100.0;

/// Illustrative attacker speeds for the reference table: (what, guesses per second, note).
pub const ATTACKER_SPEEDS: [(&str, f64, &str); 5] = [
    (
        "Online login form",
        10.0,
        "rate limits + lockouts; why MFA and throttling matter",
    ),
    ("One CPU core, SHA-256", 2e7, "a laptop"),
    (
        "GPU rig, SHA-256 / salted SHA-256",
        GPU_SHA256_PER_SEC,
        "after a database leak",
    ),
    (
        "GPU rig, PBKDF2 600k iterations",
        GPU_SHA256_PER_SEC / 1.2e6,
        "≈ 2 SHA-256 per iteration",
    ),
    (
        "GPU rig, Argon2id 19 MiB t=2",
        1e3,
        "memory-bound; order of magnitude only",
    ),
];

/// Estimated attacker guesses/second against `scheme` (ILLUSTRATIVE model, see the constants):
///
/// * plain / salted SHA-256: [`GPU_SHA256_PER_SEC`].
/// * PBKDF2: GPU SHA-256 speed ÷ (2 SHA-256 calls per iteration × iterations).
/// * Argon2id: (1 ÷ measured local seconds per hash) × [`ARGON2_ATTACKER_SPEEDUP`].
pub fn attacker_rate(scheme: PasswordScheme, params: &PasswordParams, measured: Duration) -> f64 {
    match scheme {
        PasswordScheme::PlainSha256 | PasswordScheme::SaltedSha256 => GPU_SHA256_PER_SEC,
        PasswordScheme::Pbkdf2Sha256 => GPU_SHA256_PER_SEC / (2.0 * f64::from(params.pbkdf2_iterations.max(1))),
        PasswordScheme::Argon2id => {
            let secs = measured.as_secs_f64().max(1e-6);
            ARGON2_ATTACKER_SPEEDUP / secs
        }
    }
}

/// Seconds to try EVERY candidate in `keyspace` at `hashes_per_second` (on average an attacker
/// finds the password after half of that). Returns `f64::INFINITY` for a zero/negative rate.
pub fn crack_time_estimate(hashes_per_second: f64, keyspace: f64) -> f64 {
    if hashes_per_second <= 0.0 || hashes_per_second.is_nan() {
        return f64::INFINITY;
    }
    keyspace.max(1.0) / hashes_per_second
}

/// Turn seconds into words: "instant", "3.2 hours", "4.1e12 years", ...
pub fn format_duration(secs: f64) -> String {
    const MIN: f64 = 60.0;
    const HOUR: f64 = 3600.0;
    const DAY: f64 = 86_400.0;
    const YEAR: f64 = 365.25 * DAY;
    const UNIVERSE_YEARS: f64 = 1.38e10;
    if !secs.is_finite() {
        return "forever".into();
    }
    if secs < 1e-3 {
        return "instant".into();
    }
    if secs < 1.0 {
        return format!("{:.0} ms", secs * 1e3);
    }
    if secs < MIN {
        return format!("{secs:.1} seconds");
    }
    if secs < HOUR {
        return format!("{:.1} minutes", secs / MIN);
    }
    if secs < DAY {
        return format!("{:.1} hours", secs / HOUR);
    }
    if secs < YEAR {
        return format!("{:.1} days", secs / DAY);
    }
    let years = secs / YEAR;
    if years < 1e4 {
        format!("{years:.1} years")
    } else if years < UNIVERSE_YEARS {
        format!("{years:.1e} years")
    } else {
        format!("{years:.1e} years (> age of universe)")
    }
}

/// Character classes found in a password and the resulting brute-force keyspace.
#[derive(Debug, Clone, PartialEq)]
pub struct PasswordAnalysis {
    /// Length in characters.
    pub length: usize,
    /// Contains a–z.
    pub lower: bool,
    /// Contains A–Z.
    pub upper: bool,
    /// Contains 0–9.
    pub digits: bool,
    /// Contains printable ASCII symbols (space included).
    pub symbols: bool,
    /// Contains non-ASCII characters (é, ñ, emoji, ...).
    pub other: bool,
    /// Size of the alphabet an attacker must try (sum of the classes present).
    pub charset_size: u32,
    /// log₂ of the brute-force keyspace = length × log₂(charset). An UPPER bound on strength.
    pub keyspace_bits: f64,
    /// True if the password is in our small list of the most common passwords.
    pub common: bool,
}

impl PasswordAnalysis {
    /// Number of candidates in the brute-force keyspace (2^bits; may be huge, capped at 2^1000).
    pub fn keyspace(&self) -> f64 {
        2f64.powf(self.keyspace_bits.min(1000.0))
    }

    /// Candidates an attacker realistically needs: tiny if the password is in a dictionary.
    pub fn effective_keyspace(&self) -> f64 {
        if self.common {
            COMMON_PASSWORDS.len() as f64
        } else {
            self.keyspace()
        }
    }
}

/// A few of the most common leaked passwords (every cracking dictionary starts with these).
pub const COMMON_PASSWORDS: [&str; 30] = [
    "123456",
    "password",
    "123456789",
    "12345678",
    "12345",
    "qwerty",
    "1234567",
    "111111",
    "123123",
    "abc123",
    "password1",
    "1234567890",
    "000000",
    "iloveyou",
    "admin",
    "welcome",
    "monkey",
    "dragon",
    "letmein",
    "football",
    "baseball",
    "sunshine",
    "princess",
    "qwerty123",
    "master",
    "shadow",
    "superman",
    "trustno1",
    "passw0rd",
    "p@ssw0rd",
];

/// Character-class analysis + keyspace estimate. Real passwords are NOT random: attackers try
/// dictionaries, leaked lists and patterns ("Summer2024!") first, so this is an optimistic bound.
pub fn analyze_password(password: &str) -> PasswordAnalysis {
    let mut a = PasswordAnalysis {
        length: password.chars().count(),
        lower: false,
        upper: false,
        digits: false,
        symbols: false,
        other: false,
        charset_size: 0,
        keyspace_bits: 0.0,
        common: COMMON_PASSWORDS.contains(&password.to_lowercase().as_str()),
    };
    for c in password.chars() {
        match c {
            'a'..='z' => a.lower = true,
            'A'..='Z' => a.upper = true,
            '0'..='9' => a.digits = true,
            ' '..='~' => a.symbols = true, // remaining printable ASCII: 33 symbols incl. space
            _ => a.other = true,
        }
    }
    let classes = [
        (a.lower, 26),
        (a.upper, 26),
        (a.digits, 10),
        (a.symbols, 33),
        (a.other, 100),
    ];
    a.charset_size = classes.iter().filter(|(on, _)| *on).map(|(_, n)| n).sum();
    a.keyspace_bits = if a.charset_size > 1 {
        a.length as f64 * f64::from(a.charset_size).log2()
    } else {
        0.0
    };
    a
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    /// Tiny Argon2 params so tests are fast even in debug builds.
    fn fast_params() -> PasswordParams {
        PasswordParams {
            pbkdf2_iterations: 1_000,
            argon2_m_kib: 64,
            argon2_t: 1,
            argon2_p: 1,
        }
    }

    // ---- Known-answer tests: "abc" (FIPS 180-4 / FIPS 202 example values) ----

    #[test]
    fn kat_sha256_abc() {
        assert_eq!(
            digest_hex(HashAlg::Sha256, b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn kat_sha512_abc() {
        assert_eq!(
            digest_hex(HashAlg::Sha512, b"abc"),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn kat_sha3_256_abc() {
        assert_eq!(
            digest_hex(HashAlg::Sha3_256, b"abc"),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
    }

    #[test]
    fn kat_sha3_512_abc() {
        assert_eq!(
            digest_hex(HashAlg::Sha3_512, b"abc"),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
             10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
    }

    #[test]
    fn digest_lengths_match_alg() {
        for alg in HashAlg::ALL {
            assert_eq!(digest(alg, b"x").len() * 8, alg.output_bits());
            assert_eq!(alg.collision_bits() * 2, alg.output_bits());
            assert!(!alg.name().is_empty() && !alg.standard().is_empty());
        }
    }

    // ---- Avalanche ----

    #[test]
    fn flip_bit_flips_exactly_one_bit() {
        let m = b"Transfer $100 to Alice";
        let f = flip_bit(m, 3).unwrap();
        assert_eq!(bit_diff(m, &f).iter().filter(|&&d| d).count(), 1);
        assert_eq!(f[0], m[0] ^ 0x10);
        assert_eq!(flip_bit(b"", 0), Err(HashError::EmptyMessage));
        assert!(matches!(flip_bit(b"a", 8), Err(HashError::BitOutOfRange { .. })));
    }

    #[test]
    fn bit_and_hex_diff() {
        assert_eq!(
            bit_diff(&[0b1010_0000], &[0b0010_0001]),
            vec![true, false, false, false, false, false, false, true]
        );
        assert_eq!(hex_char_diff("abcd", "abzd"), vec![false, false, true, false]);
    }

    #[test]
    fn avalanche_changes_about_half_the_bits() {
        let d = avalanche(HashAlg::Sha256, b"Transfer $100 to Alice", 0).unwrap();
        assert_eq!(d.diff.len(), 256);
        assert_ne!(d.digest_a, d.digest_b);
        // A single flip: changed bits are Binomial(256, 1/2): mean 128, sd 8. 80..176 is ±6 sd.
        assert!((80..=176).contains(&d.changed), "changed = {}", d.changed);
        assert!((d.fraction - d.changed as f64 / 256.0).abs() < 1e-12);
        assert!(avalanche(HashAlg::Sha256, b"", 0).is_err());
    }

    #[test]
    fn averaged_avalanche_is_near_half_for_all_algs() {
        let mut rng = StdRng::seed_from_u64(7);
        for alg in HashAlg::ALL {
            let s = avalanche_samples(alg, b"Transfer $100 to Alice", 500, &mut rng).unwrap();
            assert_eq!(s.len(), 176, "capped at the 176 message bits");
            let m = mean(&s);
            assert!((m - 0.5).abs() < 0.02, "{} mean {m}", alg.name());
        }
        assert!(avalanche_samples(HashAlg::Sha256, b"", 5, &mut rng).is_err());
        assert_eq!(avalanche_samples(HashAlg::Sha256, b"ab", 3, &mut rng).unwrap().len(), 3);
        assert_eq!(mean(&[]), 0.0);
    }

    // ---- Weak hashes & birthday ----

    #[test]
    fn poly31_matches_java_hashcode_and_collides() {
        // Java: "abc".hashCode() == 96354
        assert_eq!(toy_hash(WeakHash::Poly31, 32, b"abc").unwrap(), 96_354);
        assert_eq!(
            toy_hash(WeakHash::Poly31, 32, b"Aa").unwrap(),
            toy_hash(WeakHash::Poly31, 32, b"BB").unwrap()
        );
        let (a, b) = POLY31_COLLISION;
        assert_ne!(a, b);
        assert_eq!(
            toy_hash(WeakHash::Poly31, 32, a.as_bytes()).unwrap(),
            toy_hash(WeakHash::Poly31, 32, b.as_bytes()).unwrap()
        );
    }

    #[test]
    fn truncated_sha256_is_prefix_of_sha256() {
        // SHA-256("abc") starts ba7816bf...
        assert_eq!(toy_hash(WeakHash::TruncatedSha256, 32, b"abc").unwrap(), 0xba78_16bf);
        assert_eq!(toy_hash(WeakHash::TruncatedSha256, 8, b"abc").unwrap(), 0xba);
        assert_eq!(
            toy_hash(WeakHash::TruncatedSha256, 64, b"abc").unwrap(),
            0xba78_16bf_8f01_cfea
        );
        assert!(toy_hash(WeakHash::TruncatedSha256, 0, b"abc").is_err());
        assert!(toy_hash(WeakHash::Poly31, 65, b"abc").is_err());
        // Poly31 truncation keeps the low bits.
        assert_eq!(toy_hash(WeakHash::Poly31, 8, b"abc").unwrap(), 96_354 & 0xff);
    }

    #[test]
    fn birthday_finds_real_collisions() {
        let mut rng = StdRng::seed_from_u64(1);
        for kind in WeakHash::ALL {
            for bits in [8u32, 16, 24] {
                let r = birthday_search(kind, bits, &mut rng).unwrap();
                assert_ne!(r.message_a, r.message_b);
                assert_eq!(toy_hash(kind, bits, r.message_a.as_bytes()).unwrap(), r.hash);
                assert_eq!(toy_hash(kind, bits, r.message_b.as_bytes()).unwrap(), r.hash);
                assert!(r.tries >= 2);
            }
        }
        assert!(birthday_search(WeakHash::Poly31, 0, &mut rng).is_err());
        assert!(birthday_search(WeakHash::Poly31, 41, &mut rng).is_err());
    }

    #[test]
    fn birthday_average_matches_sqrt_prediction() {
        let mut rng = StdRng::seed_from_u64(42);
        let bits = 20;
        let runs = birthday_runs(WeakHash::TruncatedSha256, bits, 60, &mut rng).unwrap();
        let avg = runs.iter().map(|r| r.tries as f64).sum::<f64>() / runs.len() as f64;
        let expected = birthday_expected_tries(bits); // ≈ 1283
        // Sd of one run ≈ 0.52·expected; over 60 runs the mean's sd ≈ 7 % -> allow ±30 %.
        assert!((avg / expected - 1.0).abs() < 0.3, "avg {avg} vs {expected}");
        assert!((birthday_sqrt_bound(20) - 1024.0).abs() < 1e-9);
        assert!((birthday_expected_tries(20) / 1024.0 - 1.2533).abs() < 1e-3);
    }

    // ---- Password hashing ----

    #[test]
    fn kat_pbkdf2_rfc7914() {
        // RFC 7914 §11: PBKDF2-HMAC-SHA256, P="passwd", S="salt", c=1, dkLen=64
        let dk = pbkdf2_sha256(b"passwd", b"salt", 1, 64).unwrap();
        assert_eq!(
            hex::encode(dk),
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc\
             49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
        );
        assert!(pbkdf2_sha256(b"p", b"s", 0, 32).is_err());
        assert!(pbkdf2_sha256(b"p", b"s", 1, 0).is_err());
    }

    #[test]
    fn plain_and_salted_sha256() {
        let p = fast_params();
        let a = hash_password(PasswordScheme::PlainSha256, b"abc", &[], &p).unwrap();
        assert_eq!(
            a.stored,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Salted: SHA-256(salt || password) with salt "ab" and password "c" == SHA-256("abc").
        let s = hash_password(PasswordScheme::SaltedSha256, b"c", b"ab", &p).unwrap();
        assert_eq!(s.stored, format!("{}${}", hex::encode(b"ab"), a.stored));
    }

    #[test]
    fn same_password_different_salts_differ() {
        let mut rng = StdRng::seed_from_u64(3);
        let p = fast_params();
        let r1 = hash_password_all(b"hunter2", &p, &mut rng).unwrap();
        let r2 = hash_password_all(b"hunter2", &p, &mut rng).unwrap();
        assert_eq!(r1.len(), 4);
        // Unsalted: identical (that's the problem). Salted schemes: different.
        assert_eq!(r1[0].stored, r2[0].stored);
        for i in 1..4 {
            assert_ne!(r1[i].stored, r2[i].stored, "{}", r1[i].scheme.name());
        }
        assert!(r1[2].stored.starts_with("pbkdf2-sha256$1000$"));
        assert!(r1[3].stored.starts_with("$argon2id$v=19$m=64,t=1,p=1$"));
    }

    #[test]
    fn argon2_verify_accepts_right_and_rejects_wrong() {
        let p = fast_params();
        let r = hash_password(PasswordScheme::Argon2id, b"correct horse", b"0123456789abcdef", &p).unwrap();
        assert_eq!(verify_argon2(b"correct horse", &r.stored), Ok(true));
        assert_eq!(verify_argon2(b"correct horsE", &r.stored), Ok(false));
        assert_eq!(verify_argon2(b"", &r.stored), Ok(false));
        assert!(matches!(
            verify_argon2(b"x", "not a phc string"),
            Err(HashError::Malformed(_))
        ));
        // Deterministic for a fixed salt.
        let r2 = hash_password(PasswordScheme::Argon2id, b"correct horse", b"0123456789abcdef", &p).unwrap();
        assert_eq!(r.stored, r2.stored);
    }

    #[test]
    fn argon2_bad_params_are_errors() {
        let p = PasswordParams {
            argon2_m_kib: 1, // below the minimum 8·p KiB
            ..fast_params()
        };
        assert!(matches!(
            hash_password(PasswordScheme::Argon2id, b"x", b"0123456789abcdef", &p),
            Err(HashError::BadParams(_))
        ));
        let p0 = PasswordParams {
            pbkdf2_iterations: 0,
            ..fast_params()
        };
        assert!(hash_password(PasswordScheme::Pbkdf2Sha256, b"x", b"salt", &p0).is_err());
    }

    #[test]
    fn default_params_are_owasp_minimums() {
        let p = PasswordParams::default();
        assert_eq!(
            (p.pbkdf2_iterations, p.argon2_m_kib, p.argon2_t, p.argon2_p),
            (600_000, 19_456, 2, 1)
        );
    }

    // ---- Estimates ----

    #[test]
    fn attacker_rates_order_correctly() {
        let p = PasswordParams::default();
        let fast = attacker_rate(PasswordScheme::PlainSha256, &p, Duration::from_nanos(100));
        let pb = attacker_rate(PasswordScheme::Pbkdf2Sha256, &p, Duration::from_millis(200));
        let ar = attacker_rate(PasswordScheme::Argon2id, &p, Duration::from_millis(50));
        assert_eq!(fast, GPU_SHA256_PER_SEC);
        assert!((pb - 1e10 / 1.2e6).abs() < 1e-6);
        assert!((ar - 2000.0).abs() < 1e-6);
        assert!(fast > pb && pb > ar);
        // Zero duration doesn't divide by zero.
        assert!(attacker_rate(PasswordScheme::Argon2id, &p, Duration::ZERO).is_finite());
        assert_eq!(ATTACKER_SPEEDS.len(), 5);
    }

    #[test]
    fn crack_time_and_formatting() {
        assert_eq!(crack_time_estimate(10.0, 100.0), 10.0);
        assert!(crack_time_estimate(0.0, 100.0).is_infinite());
        assert_eq!(format_duration(f64::INFINITY), "forever");
        assert_eq!(format_duration(1e-6), "instant");
        assert_eq!(format_duration(0.25), "250 ms");
        assert_eq!(format_duration(30.0), "30.0 seconds");
        assert_eq!(format_duration(120.0), "2.0 minutes");
        assert_eq!(format_duration(7200.0), "2.0 hours");
        assert_eq!(format_duration(86_400.0 * 3.0), "3.0 days");
        assert!(format_duration(1e9).ends_with("years"));
        assert!(format_duration(1e30).contains("age of universe"));
    }

    #[test]
    fn password_analysis() {
        let a = analyze_password("Tr0ub4dor&3");
        assert!(a.lower && a.upper && a.digits && a.symbols && !a.other);
        assert_eq!(a.charset_size, 95);
        assert_eq!(a.length, 11);
        assert!((a.keyspace_bits - 11.0 * 95f64.log2()).abs() < 1e-9);
        assert!(!a.common);

        let c = analyze_password("Password");
        assert!(c.common);
        assert_eq!(c.effective_keyspace(), COMMON_PASSWORDS.len() as f64);

        let d = analyze_password("1234");
        assert_eq!(d.charset_size, 10);
        assert!((d.keyspace() - 10_000.0).abs() < 1e-6);

        let e = analyze_password("");
        assert_eq!(e.keyspace_bits, 0.0);
        assert_eq!(e.keyspace(), 1.0);

        let u = analyze_password("contraseña");
        assert!(u.other && u.lower);
        assert_eq!(u.length, 10);
    }
}
