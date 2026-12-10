//! Algorithm Benchmark — times REAL, vetted implementations of standard algorithms.
//!
//! Nothing in this module is homemade crypto: every operation calls an audited `RustCrypto` crate
//! (`rsa`, `p256`, `x25519-dalek`, `aes-gcm`, `sha2`, `sha3`, `ml-kem`, `ml-dsa`).
//! We only add a stopwatch around them.
//!
//! How timing works:
//! * Each operation runs `N` times; every run is timed with [`std::time::Instant`].
//! * We report the **median** run (robust against the odd slow run caused by the OS scheduler),
//!   plus min and max.
//! * [`std::hint::black_box`] stops the compiler from optimising the work away.
//!
//! IMPORTANT: debug builds (`cargo run`) are 10–100× slower than release builds for crypto code.
//! Use `cargo run --release` for numbers you want to quote.
//!
//! Random numbers: the `RustCrypto` crates used here are built on `rand_core` 0.10, which is a
//! different major version from the `rand 0.8` used elsewhere in `CryptoLab`. Instead of mixing
//! them, we use each crate's built-in "operating-system RNG" feature (`getrandom`), which reads
//! randomness straight from the OS. For RSA key generation we pass the OS RNG (`SysRng`) in
//! explicitly.

use std::hint::black_box;
use std::time::Instant;

// The OS random number generator, re-exported through p256 -> elliptic-curve -> crypto-common.
use p256::elliptic_curve::common::getrandom::SysRng;

/// 1 KiB buffer size for the symmetric/hash throughput tests.
pub const KIB: usize = 1024;
/// 1 MiB buffer size for the symmetric/hash throughput tests.
pub const MIB: usize = 1024 * 1024;

// ---------------------------------------------------------------------------------------------
// Algorithms and operations
// ---------------------------------------------------------------------------------------------

/// Every algorithm the benchmark knows how to run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algo {
    /// RSA with a 2048-bit modulus (OAEP + PSS).
    Rsa2048,
    /// RSA with a 3072-bit modulus (OAEP + PSS).
    Rsa3072,
    /// ECDSA over NIST P-256.
    EcdsaP256,
    /// X25519 Diffie–Hellman.
    X25519,
    /// AES-256 in GCM mode.
    Aes256Gcm,
    /// SHA-256.
    Sha256,
    /// SHA3-256.
    Sha3_256,
    /// ML-KEM-512 (FIPS 203, category 1).
    MlKem512,
    /// ML-KEM-768 (FIPS 203, category 3).
    MlKem768,
    /// ML-KEM-1024 (FIPS 203, category 5).
    MlKem1024,
    /// ML-DSA-44 (FIPS 204, category 2).
    MlDsa44,
    /// ML-DSA-65 (FIPS 204, category 3).
    MlDsa65,
    /// ML-DSA-87 (FIPS 204, category 5).
    MlDsa87,
}

/// What *kind* of primitive an algorithm is — decides which operations it has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Public-key encryption (RSA-OAEP) — also does signatures (RSA-PSS).
    Rsa,
    /// Digital signature (ECDSA, ML-DSA).
    Signature,
    /// Key agreement (X25519 Diffie–Hellman).
    KeyAgreement,
    /// Key encapsulation mechanism (ML-KEM).
    Kem,
    /// Symmetric authenticated encryption (AES-GCM).
    Aead,
    /// Hash function (SHA-2, SHA-3).
    Hash,
}

impl Algo {
    /// All algorithms, in the order they are shown in the GUI.
    pub const ALL: [Algo; 13] = [
        Algo::Rsa2048,
        Algo::Rsa3072,
        Algo::EcdsaP256,
        Algo::X25519,
        Algo::Aes256Gcm,
        Algo::Sha256,
        Algo::Sha3_256,
        Algo::MlKem512,
        Algo::MlKem768,
        Algo::MlKem1024,
        Algo::MlDsa44,
        Algo::MlDsa65,
        Algo::MlDsa87,
    ];

    /// Human-readable name.
    pub fn name(self) -> &'static str {
        match self {
            Algo::Rsa2048 => "RSA-2048",
            Algo::Rsa3072 => "RSA-3072",
            Algo::EcdsaP256 => "ECDSA P-256",
            Algo::X25519 => "X25519",
            Algo::Aes256Gcm => "AES-256-GCM",
            Algo::Sha256 => "SHA-256",
            Algo::Sha3_256 => "SHA3-256",
            Algo::MlKem512 => "ML-KEM-512",
            Algo::MlKem768 => "ML-KEM-768",
            Algo::MlKem1024 => "ML-KEM-1024",
            Algo::MlDsa44 => "ML-DSA-44",
            Algo::MlDsa65 => "ML-DSA-65",
            Algo::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Which family of primitive this is.
    pub fn kind(self) -> Kind {
        match self {
            Algo::Rsa2048 | Algo::Rsa3072 => Kind::Rsa,
            Algo::EcdsaP256 | Algo::MlDsa44 | Algo::MlDsa65 | Algo::MlDsa87 => Kind::Signature,
            Algo::X25519 => Kind::KeyAgreement,
            Algo::MlKem512 | Algo::MlKem768 | Algo::MlKem1024 => Kind::Kem,
            Algo::Aes256Gcm => Kind::Aead,
            Algo::Sha256 | Algo::Sha3_256 => Kind::Hash,
        }
    }

    /// Is this a public-key (asymmetric) algorithm? Those get the keygen/sign/verify charts.
    pub fn is_asymmetric(self) -> bool {
        !matches!(self.kind(), Kind::Aead | Kind::Hash)
    }

    /// The security-table row for this algorithm (matched by [`Self::name`]).
    pub fn security(self) -> &'static SecurityInfo {
        let wanted = self.name();
        SECURITY_TABLE
            .iter()
            .find(|s| s.name == wanted)
            // Every Algo has a row (checked by a unit test), so this fallback is never used.
            .unwrap_or(&SECURITY_TABLE[0])
    }

    /// Is the algorithm believed to resist a large quantum computer?
    pub fn quantum_safe(self) -> bool {
        self.security().quantum_safe
    }
}

/// One measured operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Op {
    /// Key-pair generation.
    KeyGen,
    /// Public-key encryption (RSA-OAEP) of a short message.
    Encrypt,
    /// Private-key decryption (RSA-OAEP).
    Decrypt,
    /// Signature generation.
    Sign,
    /// Signature verification.
    Verify,
    /// KEM encapsulation.
    Encaps,
    /// KEM decapsulation.
    Decaps,
    /// Diffie–Hellman shared-secret computation.
    Dh,
    /// AEAD encryption of a 1 KiB buffer.
    Encrypt1K,
    /// AEAD decryption of a 1 KiB buffer.
    Decrypt1K,
    /// AEAD encryption of a 1 MiB buffer.
    Encrypt1M,
    /// AEAD decryption of a 1 MiB buffer.
    Decrypt1M,
    /// Hashing a 1 KiB buffer.
    Hash1K,
    /// Hashing a 1 MiB buffer.
    Hash1M,
}

impl Op {
    /// Short display label.
    pub fn label(self) -> &'static str {
        match self {
            Op::KeyGen => "keygen",
            Op::Encrypt => "encrypt (OAEP)",
            Op::Decrypt => "decrypt (OAEP)",
            Op::Sign => "sign",
            Op::Verify => "verify",
            Op::Encaps => "encaps",
            Op::Decaps => "decaps",
            Op::Dh => "DH",
            Op::Encrypt1K => "encrypt 1 KiB",
            Op::Decrypt1K => "decrypt 1 KiB",
            Op::Encrypt1M => "encrypt 1 MiB",
            Op::Decrypt1M => "decrypt 1 MiB",
            Op::Hash1K => "hash 1 KiB",
            Op::Hash1M => "hash 1 MiB",
        }
    }

    /// Group used by the "grouped bar chart":
    /// 0 = key generation, 1 = encaps / sign / encrypt / DH ("sender side"),
    /// 2 = decaps / verify / decrypt ("receiver side"), `None` = symmetric throughput op.
    pub fn group(self) -> Option<usize> {
        match self {
            Op::KeyGen => Some(0),
            Op::Encaps | Op::Sign | Op::Dh => Some(1),
            Op::Decaps | Op::Verify => Some(2),
            // RSA encryption is shown in the table only; the chart uses RSA sign/verify so all
            // public-key algorithms are compared on the same "sign or encaps" axis. The buffer
            // operations are throughput numbers, not part of the chart either.
            Op::Encrypt
            | Op::Decrypt
            | Op::Encrypt1K
            | Op::Decrypt1K
            | Op::Encrypt1M
            | Op::Decrypt1M
            | Op::Hash1K
            | Op::Hash1M => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------------------------

/// Timing of one operation of one algorithm.
#[derive(Clone, Debug)]
pub struct BenchResult {
    /// Algorithm measured.
    pub algo: Algo,
    /// Operation measured.
    pub op: Op,
    /// Median wall-clock time of one call, in nanoseconds.
    pub median_ns: u64,
    /// Fastest run, in nanoseconds.
    pub min_ns: u64,
    /// Slowest run, in nanoseconds.
    pub max_ns: u64,
    /// How many timed runs the median was taken over.
    pub iterations: usize,
    /// For buffer operations (AES, SHA): bytes processed per call.
    pub bytes: Option<usize>,
}

impl BenchResult {
    /// Throughput in MB/s (`10^6` bytes per second) for buffer operations.
    pub fn throughput_mb_s(&self) -> Option<f64> {
        let bytes = self.bytes? as f64;
        if self.median_ns == 0 {
            return None;
        }
        Some(bytes / (self.median_ns as f64 / 1e9) / 1e6)
    }

    /// Operations per second implied by the median.
    pub fn ops_per_sec(&self) -> f64 {
        if self.median_ns == 0 {
            0.0
        } else {
            1e9 / self.median_ns as f64
        }
    }
}

/// Sizes in bytes of keys and outputs. `None` = "not applicable to this algorithm".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SizeInfo {
    /// Algorithm these sizes belong to.
    pub algo: Algo,
    /// Public key size.
    pub public_key: Option<usize>,
    /// Secret (private / symmetric) key size.
    pub secret_key: Option<usize>,
    /// RSA-OAEP ciphertext, or ML-KEM ciphertext ("encapsulated key").
    pub ciphertext: Option<usize>,
    /// Signature size.
    pub signature: Option<usize>,
    /// Shared secret size (KEM / key agreement).
    pub shared_secret: Option<usize>,
    /// Short explanation of the encodings used.
    pub note: &'static str,
}

/// Known (standardised) sizes, available instantly without running anything.
/// RSA sizes use PKCS#1 DER encoding for keys (the secret key can vary by a byte or two).
pub fn static_sizes(algo: Algo) -> SizeInfo {
    let s = |pk, sk, ct, sig, ss, note| SizeInfo {
        algo,
        public_key: pk,
        secret_key: sk,
        ciphertext: ct,
        signature: sig,
        shared_secret: ss,
        note,
    };
    match algo {
        Algo::Rsa2048 => s(
            Some(270),
            Some(1192),
            Some(256),
            Some(256),
            None,
            "keys: PKCS#1 DER; sk ≈",
        ),
        Algo::Rsa3072 => s(
            Some(398),
            Some(1767),
            Some(384),
            Some(384),
            None,
            "keys: PKCS#1 DER; sk ≈",
        ),
        Algo::EcdsaP256 => s(
            Some(65),
            Some(32),
            None,
            Some(64),
            None,
            "pk: uncompressed SEC1 (33 compressed)",
        ),
        Algo::X25519 => s(Some(32), Some(32), None, None, Some(32), "RFC 7748"),
        Algo::Aes256Gcm => s(None, Some(32), None, None, None, "+12 B nonce, +16 B tag per message"),
        Algo::Sha256 | Algo::Sha3_256 => s(None, None, None, None, None, "32-byte digest"),
        Algo::MlKem512 => s(
            Some(800),
            Some(1632),
            Some(768),
            None,
            Some(32),
            "FIPS 203; sk expanded (64 B seed form)",
        ),
        Algo::MlKem768 => s(
            Some(1184),
            Some(2400),
            Some(1088),
            None,
            Some(32),
            "FIPS 203; sk expanded (64 B seed form)",
        ),
        Algo::MlKem1024 => s(
            Some(1568),
            Some(3168),
            Some(1568),
            None,
            Some(32),
            "FIPS 203; sk expanded (64 B seed form)",
        ),
        Algo::MlDsa44 => s(
            Some(1312),
            Some(2560),
            None,
            Some(2420),
            None,
            "FIPS 204; sk expanded (32 B seed form)",
        ),
        Algo::MlDsa65 => s(
            Some(1952),
            Some(4032),
            None,
            Some(3309),
            None,
            "FIPS 204; sk expanded (32 B seed form)",
        ),
        Algo::MlDsa87 => s(
            Some(2592),
            Some(4896),
            None,
            Some(4627),
            None,
            "FIPS 204; sk expanded (32 B seed form)",
        ),
    }
}

// ---------------------------------------------------------------------------------------------
// Security levels / quantum safety (static knowledge table)
// ---------------------------------------------------------------------------------------------

/// One row of the security-level table.
#[derive(Clone, Debug)]
pub struct SecurityInfo {
    /// Algorithm name (matches [`Algo::name`] for benchmarked rows).
    pub name: &'static str,
    /// Underlying hard problem or primitive family.
    pub family: &'static str,
    /// Approximate security against classical computers, in bits.
    pub classical_bits: u32,
    /// Approximate security against a large quantum computer; 0 = broken (polynomial time).
    pub quantum_bits: u32,
    /// Believed to resist a large quantum computer.
    pub quantum_safe: bool,
    /// NIST PQC security category (1, 3 or 5) where applicable.
    pub nist_category: Option<u8>,
    /// Defining standard (FIPS / RFC / SP).
    pub standard: &'static str,
    /// One-line comment for the table.
    pub note: &'static str,
    /// True for rows that are listed for information only (not benchmarked here).
    pub info_only: bool,
}

/// Security levels of the benchmarked algorithms (plus SLH-DSA for reference).
/// Numbers are the commonly quoted estimates (NIST SP 800-57, FIPS 203/204/205).
pub static SECURITY_TABLE: &[SecurityInfo] = &[
    SecurityInfo {
        name: "RSA-2048",
        family: "Integer factoring",
        classical_bits: 112,
        quantum_bits: 0,
        quantum_safe: false,
        nist_category: None,
        standard: "RFC 8017",
        note: "Broken by Shor's algorithm",
        info_only: false,
    },
    SecurityInfo {
        name: "RSA-3072",
        family: "Integer factoring",
        classical_bits: 128,
        quantum_bits: 0,
        quantum_safe: false,
        nist_category: None,
        standard: "RFC 8017",
        note: "Broken by Shor's algorithm",
        info_only: false,
    },
    SecurityInfo {
        name: "ECDSA P-256",
        family: "Elliptic-curve DLP",
        classical_bits: 128,
        quantum_bits: 0,
        quantum_safe: false,
        nist_category: None,
        standard: "FIPS 186-5",
        note: "Broken by Shor's algorithm",
        info_only: false,
    },
    SecurityInfo {
        name: "X25519",
        family: "Elliptic-curve DLP",
        classical_bits: 128,
        quantum_bits: 0,
        quantum_safe: false,
        nist_category: None,
        standard: "RFC 7748",
        note: "Broken by Shor's algorithm",
        info_only: false,
    },
    SecurityInfo {
        name: "AES-256-GCM",
        family: "Symmetric AEAD",
        classical_bits: 256,
        quantum_bits: 128,
        quantum_safe: true,
        nist_category: Some(5),
        standard: "FIPS 197 / SP 800-38D",
        note: "Grover halves it to ~128 bit: still fine",
        info_only: false,
    },
    SecurityInfo {
        name: "SHA-256",
        family: "Hash",
        classical_bits: 128,
        quantum_bits: 128,
        quantum_safe: true,
        nist_category: None,
        standard: "FIPS 180-4",
        note: "Collision 128 bit; preimage 256 → ~128 (Grover)",
        info_only: false,
    },
    SecurityInfo {
        name: "SHA3-256",
        family: "Hash",
        classical_bits: 128,
        quantum_bits: 128,
        quantum_safe: true,
        nist_category: None,
        standard: "FIPS 202",
        note: "Collision 128 bit; preimage 256 → ~128 (Grover)",
        info_only: false,
    },
    SecurityInfo {
        name: "ML-KEM-512",
        family: "Module lattice (KEM)",
        classical_bits: 128,
        quantum_bits: 128,
        quantum_safe: true,
        nist_category: Some(1),
        standard: "FIPS 203",
        note: "Post-quantum KEM",
        info_only: false,
    },
    SecurityInfo {
        name: "ML-KEM-768",
        family: "Module lattice (KEM)",
        classical_bits: 192,
        quantum_bits: 192,
        quantum_safe: true,
        nist_category: Some(3),
        standard: "FIPS 203",
        note: "Post-quantum KEM (recommended default)",
        info_only: false,
    },
    SecurityInfo {
        name: "ML-KEM-1024",
        family: "Module lattice (KEM)",
        classical_bits: 256,
        quantum_bits: 256,
        quantum_safe: true,
        nist_category: Some(5),
        standard: "FIPS 203",
        note: "Post-quantum KEM",
        info_only: false,
    },
    SecurityInfo {
        name: "ML-DSA-44",
        family: "Module lattice (signature)",
        classical_bits: 128,
        quantum_bits: 128,
        quantum_safe: true,
        nist_category: Some(2),
        standard: "FIPS 204",
        note: "Post-quantum signature",
        info_only: false,
    },
    SecurityInfo {
        name: "ML-DSA-65",
        family: "Module lattice (signature)",
        classical_bits: 192,
        quantum_bits: 192,
        quantum_safe: true,
        nist_category: Some(3),
        standard: "FIPS 204",
        note: "Post-quantum signature (recommended default)",
        info_only: false,
    },
    SecurityInfo {
        name: "ML-DSA-87",
        family: "Module lattice (signature)",
        classical_bits: 256,
        quantum_bits: 256,
        quantum_safe: true,
        nist_category: Some(5),
        standard: "FIPS 204",
        note: "Post-quantum signature",
        info_only: false,
    },
    SecurityInfo {
        name: "SLH-DSA-128s",
        family: "Hash-based signature",
        classical_bits: 128,
        quantum_bits: 128,
        quantum_safe: true,
        nist_category: Some(1),
        standard: "FIPS 205",
        note: "Info only (not benchmarked): pk 32 B, sig 7856 B; very conservative",
        info_only: true,
    },
];

// ---------------------------------------------------------------------------------------------
// Configuration and the timing helper
// ---------------------------------------------------------------------------------------------

/// How many times to repeat each operation.
#[derive(Clone, Copy, Debug)]
pub struct BenchConfig {
    /// Runs for fast operations (sign, encaps, small buffers, ...).
    pub iterations: usize,
    /// Runs for RSA key generation (very slow, especially in debug builds).
    pub rsa_keygen_iterations: usize,
    /// Runs for the 1 MiB buffer operations.
    pub large_iterations: usize,
}

impl BenchConfig {
    /// A configuration derived from a single "iterations" number (what the GUI slider sets).
    pub fn with_iterations(iterations: usize) -> Self {
        let iterations = iterations.max(1);
        BenchConfig {
            iterations,
            rsa_keygen_iterations: (iterations / 10).clamp(1, 10),
            large_iterations: (iterations / 5).clamp(1, 30),
        }
    }

    /// Very few iterations — for unit tests and the GUI's automatic first run.
    pub fn quick() -> Self {
        BenchConfig {
            iterations: 3,
            rsa_keygen_iterations: 1,
            large_iterations: 1,
        }
    }
}

impl Default for BenchConfig {
    fn default() -> Self {
        Self::with_iterations(50)
    }
}

/// Run `f` `iters` times, timing each run, and return `(median, min, max)` in nanoseconds.
/// `black_box` makes sure the compiler can't skip the work because the result is unused.
fn time_it<T>(iters: usize, mut f: impl FnMut() -> T) -> (u64, u64, u64) {
    let iters = iters.max(1);
    let mut samples: Vec<u64> = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        black_box(f());
        // At least 1 ns so a "zero" never shows up for extremely fast operations.
        samples.push((start.elapsed().as_nanos() as u64).max(1));
    }
    samples.sort_unstable();
    let median = samples[samples.len() / 2];
    (median, samples[0], samples[samples.len() - 1])
}

/// Helper that builds a [`BenchResult`] from a timing closure.
fn measure<T>(algo: Algo, op: Op, iters: usize, bytes: Option<usize>, f: impl FnMut() -> T) -> BenchResult {
    let (median_ns, min_ns, max_ns) = time_it(iters, f);
    BenchResult {
        algo,
        op,
        median_ns,
        min_ns,
        max_ns,
        iterations: iters.max(1),
        bytes,
    }
}

/// Output of benchmarking one algorithm.
#[derive(Clone, Debug)]
pub struct AlgoReport {
    /// Algorithm benchmarked.
    pub algo: Algo,
    /// One timing per operation, in the order they ran.
    pub results: Vec<BenchResult>,
    /// Sizes measured from the real objects produced during the run.
    pub sizes: SizeInfo,
}

/// Benchmark one algorithm.
///
/// # Errors
///
/// Returns a message if key generation fails or a correctness check (round trip, signature
/// verification, shared-secret agreement) fails before timing.
pub fn run_algo(algo: Algo, cfg: &BenchConfig) -> Result<AlgoReport, String> {
    match algo {
        Algo::Rsa2048 => bench_rsa(algo, 2048, cfg),
        Algo::Rsa3072 => bench_rsa(algo, 3072, cfg),
        Algo::EcdsaP256 => bench_p256(cfg),
        Algo::X25519 => bench_x25519(cfg),
        Algo::Aes256Gcm => bench_aes_gcm(cfg),
        Algo::Sha256 => Ok(bench_hash::<sha2::Sha256>(algo, cfg)),
        Algo::Sha3_256 => Ok(bench_hash::<sha3::Sha3_256>(algo, cfg)),
        Algo::MlKem512 => bench_ml_kem!(algo, cfg, ml_kem::MlKem512),
        Algo::MlKem768 => bench_ml_kem!(algo, cfg, ml_kem::MlKem768),
        Algo::MlKem1024 => bench_ml_kem!(algo, cfg, ml_kem::MlKem1024),
        Algo::MlDsa44 => bench_ml_dsa!(algo, cfg, ml_dsa::MlDsa44),
        Algo::MlDsa65 => bench_ml_dsa!(algo, cfg, ml_dsa::MlDsa65),
        Algo::MlDsa87 => bench_ml_dsa!(algo, cfg, ml_dsa::MlDsa87),
    }
}

/// Benchmark several algorithms one after another, calling `progress(done, total, current)`
/// before each one so a GUI can show a progress bar. Failures are collected, not fatal.
pub fn run_many(
    algos: &[Algo],
    cfg: &BenchConfig,
    mut progress: impl FnMut(usize, usize, Algo),
) -> (Vec<AlgoReport>, Vec<String>) {
    let mut reports = Vec::new();
    let mut errors = Vec::new();
    for (i, &algo) in algos.iter().enumerate() {
        progress(i, algos.len(), algo);
        match run_algo(algo, cfg) {
            Ok(r) => reports.push(r),
            Err(e) => errors.push(format!("{}: {e}", algo.name())),
        }
    }
    (reports, errors)
}

// ---------------------------------------------------------------------------------------------
// Individual benchmarks
// ---------------------------------------------------------------------------------------------

/// The fixed message that gets signed / encrypted.
const MSG: &[u8] = b"CryptoLab benchmark message: 32B";

/// RSA with OAEP (encryption) and PSS (signatures), SHA-256. `bits` is a parameter so the unit
/// tests can use a small (insecure, but fast) 1024-bit key.
///
/// # Errors
///
/// Returns a message if key generation, the OAEP round trip, or PSS verification fails.
pub fn bench_rsa(algo: Algo, bits: usize, cfg: &BenchConfig) -> Result<AlgoReport, String> {
    use rsa::PrivateKey;
    use rsa::pkcs1::{EncodeRsaPrivateKey, EncodeRsaPublicKey};
    use rsa::sha2::Sha256;

    let mut rng = SysRng;
    let mut results = Vec::new();

    // Key generation: time several keygens, keep the last key for the other operations.
    let mut key: Option<PrivateKey> = None;
    let mut keygen_err: Option<String> = None;
    results.push(measure(
        algo,
        Op::KeyGen,
        cfg.rsa_keygen_iterations,
        None,
        || match PrivateKey::new(&mut rng, bits) {
            Ok(k) => key = Some(k),
            Err(e) => keygen_err = Some(e.to_string()),
        },
    ));
    if let Some(e) = keygen_err {
        return Err(format!("key generation failed: {e}"));
    }
    let sk = key.ok_or("key generation produced no key")?;
    let pk = sk.to_public_key();

    // Correctness first (outside the timed loops).
    let ct = pk
        .oaep_encrypt::<Sha256>(MSG)
        .map_err(|e| format!("OAEP encrypt: {e}"))?;
    let pt = sk
        .oaep_decrypt::<Sha256>(&ct)
        .map_err(|e| format!("OAEP decrypt: {e}"))?;
    if pt != MSG {
        return Err("OAEP round-trip mismatch".into());
    }
    let sig = sk.pss_sign::<Sha256>(MSG).map_err(|e| format!("PSS sign: {e}"))?;
    pk.pss_verify::<Sha256>(MSG, &sig)
        .map_err(|e| format!("PSS verify: {e}"))?;

    let n = cfg.iterations;
    results.push(measure(algo, Op::Encrypt, n, None, || pk.oaep_encrypt::<Sha256>(MSG)));
    results.push(measure(algo, Op::Decrypt, n, None, || sk.oaep_decrypt::<Sha256>(&ct)));
    results.push(measure(algo, Op::Sign, n, None, || sk.pss_sign::<Sha256>(MSG)));
    results.push(measure(algo, Op::Verify, n, None, || {
        pk.pss_verify::<Sha256>(MSG, &sig)
    }));

    let pk_der = pk.to_pkcs1_der().map(|d| d.as_bytes().len()).ok();
    let sk_der = sk.to_pkcs1_der().map(|d| d.as_bytes().len()).ok();
    let sizes = SizeInfo {
        algo,
        public_key: pk_der,
        secret_key: sk_der,
        ciphertext: Some(ct.len()),
        signature: Some(sig.len()),
        shared_secret: None,
        note: "keys: PKCS#1 DER (measured)",
    };
    Ok(AlgoReport { algo, results, sizes })
}

/// ECDSA over NIST P-256 with SHA-256 (deterministic RFC 6979 nonces).
fn bench_p256(cfg: &BenchConfig) -> Result<AlgoReport, String> {
    use p256::ecdsa::signature::{Signer, Verifier};
    use p256::ecdsa::{Signature, SigningKey};
    use p256::elliptic_curve::Generate;

    let algo = Algo::EcdsaP256;
    let n = cfg.iterations;
    let mut results = vec![measure(algo, Op::KeyGen, n, None, SigningKey::generate)];

    let sk = SigningKey::generate();
    let vk = *sk.verifying_key();
    let sig: Signature = sk.sign(MSG);
    vk.verify(MSG, &sig).map_err(|e| format!("ECDSA verify: {e}"))?;

    results.push(measure(algo, Op::Sign, n, None, || -> Signature { sk.sign(MSG) }));
    results.push(measure(algo, Op::Verify, n, None, || vk.verify(MSG, &sig)));

    let sizes = SizeInfo {
        algo,
        public_key: Some(vk.to_sec1_point(false).as_bytes().len()),
        secret_key: Some(sk.to_bytes().len()),
        ciphertext: None,
        signature: Some(sig.to_bytes().len()),
        shared_secret: None,
        note: "pk: uncompressed SEC1 (measured)",
    };
    Ok(AlgoReport { algo, results, sizes })
}

/// X25519 Diffie–Hellman (RFC 7748).
fn bench_x25519(cfg: &BenchConfig) -> Result<AlgoReport, String> {
    use x25519_dalek::{PublicKey, StaticSecret};

    let algo = Algo::X25519;
    let n = cfg.iterations;
    // "Keygen" = random secret + computing the public key (a scalar multiplication).
    let mut results = vec![measure(algo, Op::KeyGen, n, None, || {
        let s = StaticSecret::random();
        PublicKey::from(&s)
    })];

    let alice = StaticSecret::random();
    let bob = StaticSecret::random();
    let alice_pub = PublicKey::from(&alice);
    let bob_pub = PublicKey::from(&bob);
    let ss_a = alice.diffie_hellman(&bob_pub);
    let ss_b = bob.diffie_hellman(&alice_pub);
    if ss_a.as_bytes() != ss_b.as_bytes() {
        return Err("X25519 shared secrets differ".into());
    }
    results.push(measure(algo, Op::Dh, n, None, || alice.diffie_hellman(&bob_pub)));

    let sizes = SizeInfo {
        algo,
        public_key: Some(alice_pub.as_bytes().len()),
        secret_key: Some(alice.as_bytes().len()),
        ciphertext: None,
        signature: None,
        shared_secret: Some(ss_a.as_bytes().len()),
        note: "RFC 7748 (measured)",
    };
    Ok(AlgoReport { algo, results, sizes })
}

/// AES-256-GCM on 1 KiB and 1 MiB buffers. A fresh random nonce is used for every encryption
/// (nonce reuse is catastrophic for GCM — even in a benchmark we do it right).
fn bench_aes_gcm(cfg: &BenchConfig) -> Result<AlgoReport, String> {
    use aes_gcm::aead::{Aead, Generate, Key, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};

    let algo = Algo::Aes256Gcm;
    let key = Key::<Aes256Gcm>::generate();
    let cipher = Aes256Gcm::new(&key);
    let mut results = Vec::new();

    for (size, iters, enc_op, dec_op) in [
        (KIB, cfg.iterations, Op::Encrypt1K, Op::Decrypt1K),
        (MIB, cfg.large_iterations, Op::Encrypt1M, Op::Decrypt1M),
    ] {
        let data = vec![0x5au8; size];
        // Round-trip check.
        let nonce = Nonce::generate();
        let ct = cipher
            .encrypt(&nonce, data.as_slice())
            .map_err(|_| "AES-GCM encrypt failed")?;
        let pt = cipher
            .decrypt(&nonce, ct.as_slice())
            .map_err(|_| "AES-GCM decrypt failed")?;
        if pt != data {
            return Err("AES-GCM round-trip mismatch".into());
        }
        results.push(measure(algo, enc_op, iters, Some(size), || {
            let nonce = Nonce::generate();
            cipher.encrypt(&nonce, data.as_slice())
        }));
        results.push(measure(algo, dec_op, iters, Some(size), || {
            cipher.decrypt(&nonce, ct.as_slice())
        }));
    }

    let sizes = SizeInfo {
        note: "+12 B nonce, +16 B tag per message",
        ..static_sizes(algo)
    };
    Ok(AlgoReport { algo, results, sizes })
}

/// Hash throughput for any `RustCrypto` `Digest` (SHA-256, SHA3-256).
fn bench_hash<D: sha2::Digest>(algo: Algo, cfg: &BenchConfig) -> AlgoReport {
    let small = vec![0xa5u8; KIB];
    let large = vec![0xa5u8; MIB];
    let results = vec![
        measure(algo, Op::Hash1K, cfg.iterations, Some(KIB), || D::digest(&small)),
        measure(algo, Op::Hash1M, cfg.large_iterations, Some(MIB), || D::digest(&large)),
    ];
    AlgoReport {
        algo,
        results,
        sizes: static_sizes(algo),
    }
}

/// ML-KEM (FIPS 203). Written as a macro so the same code works for 512/768/1024 without
/// complicated generic trait bounds — the macro is simply pasted in three times.
macro_rules! bench_ml_kem {
    ($algo:expr, $cfg:expr, $K:ty) => {{
        use ml_kem::{Decapsulate, Encapsulate, Kem, KeyExport};
        let algo: Algo = $algo;
        let n = $cfg.iterations;
        let mut results = vec![measure(algo, Op::KeyGen, n, None, <$K>::generate_keypair)];

        let (dk, ek) = <$K>::generate_keypair();
        let (ct, k_send) = ek.encapsulate();
        let k_recv = dk.decapsulate(&ct);
        if k_send == k_recv {
            results.push(measure(algo, Op::Encaps, n, None, || ek.encapsulate()));
            results.push(measure(algo, Op::Decaps, n, None, || dk.decapsulate(&ct)));
            let sizes = SizeInfo {
                public_key: Some(ek.to_bytes().len()),
                ciphertext: Some(ct.len()),
                shared_secret: Some(k_send.len()),
                // secret key: the standard expanded size (the crate stores a 64-byte seed).
                ..static_sizes(algo)
            };
            Ok::<AlgoReport, String>(AlgoReport { algo, results, sizes })
        } else {
            Err("ML-KEM decapsulated secret != encapsulated secret".into())
        }
    }};
}
use bench_ml_kem;

/// ML-DSA (FIPS 204), same macro trick as ML-KEM.
macro_rules! bench_ml_dsa {
    ($algo:expr, $cfg:expr, $P:ty) => {{
        use ml_dsa::{Generate, KeyExport, Keypair, Signer, SigningKey, Verifier};
        let algo: Algo = $algo;
        let n = $cfg.iterations;
        let mut results = vec![measure(algo, Op::KeyGen, n, None, SigningKey::<$P>::generate)];

        let sk = SigningKey::<$P>::generate();
        let vk = sk.verifying_key();
        let sig = sk.sign(MSG);
        match vk.verify(MSG, &sig) {
            Err(e) => Err::<AlgoReport, String>(format!("ML-DSA verify: {e}")),
            Ok(()) => {
                results.push(measure(algo, Op::Sign, n, None, || sk.sign(MSG)));
                results.push(measure(algo, Op::Verify, n, None, || vk.verify(MSG, &sig)));
                let sizes = SizeInfo {
                    public_key: Some(vk.to_bytes().len()),
                    signature: Some(sig.encode().len()),
                    // secret key: the standard expanded size (the crate stores a 32-byte seed).
                    ..static_sizes(algo)
                };
                Ok(AlgoReport { algo, results, sizes })
            }
        }
    }};
}
use bench_ml_dsa;

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn op(r: &AlgoReport, op: Op) -> &BenchResult {
        r.results.iter().find(|x| x.op == op).expect("operation missing")
    }

    #[test]
    fn every_algo_has_security_row() {
        for a in Algo::ALL {
            assert_eq!(a.security().name, a.name());
        }
        assert!(!Algo::Rsa2048.quantum_safe());
        assert!(!Algo::X25519.quantum_safe());
        assert!(Algo::MlKem768.quantum_safe());
        assert_eq!(Algo::MlDsa65.security().nist_category, Some(3));
        assert!(
            SECURITY_TABLE
                .iter()
                .any(|s| s.name.starts_with("SLH-DSA") && s.info_only)
        );
    }

    #[test]
    fn median_timer_works() {
        let (med, min, max) = time_it(5, || (0..1000u64).sum::<u64>());
        assert!(min <= med && med <= max && min > 0);
    }

    #[test]
    fn ml_kem_all_levels_correct_and_sizes_match_fips203() {
        for a in [Algo::MlKem512, Algo::MlKem768, Algo::MlKem1024] {
            let r = run_algo(a, &BenchConfig::quick()).expect("ML-KEM run failed");
            assert_eq!(
                r.sizes,
                SizeInfo {
                    note: r.sizes.note,
                    ..static_sizes(a)
                },
                "{}",
                a.name()
            );
            for o in [Op::KeyGen, Op::Encaps, Op::Decaps] {
                assert!(op(&r, o).median_ns > 0);
            }
        }
    }

    #[test]
    fn ml_kem_decaps_equals_encaps_secret() {
        use ml_kem::{Decapsulate, Encapsulate, Kem, MlKem768};
        let (dk, ek) = MlKem768::generate_keypair();
        let (ct, k1) = ek.encapsulate();
        assert_eq!(dk.decapsulate(&ct), k1);
        // A different key pair must NOT recover the same secret.
        let (dk2, _) = MlKem768::generate_keypair();
        assert_ne!(dk2.decapsulate(&ct), k1);
    }

    #[test]
    fn ml_dsa_all_levels_verify_and_sizes_match_fips204() {
        for a in [Algo::MlDsa44, Algo::MlDsa65, Algo::MlDsa87] {
            let r = run_algo(a, &BenchConfig::quick()).expect("ML-DSA run failed");
            assert_eq!(
                r.sizes,
                SizeInfo {
                    note: r.sizes.note,
                    ..static_sizes(a)
                },
                "{}",
                a.name()
            );
            assert!(op(&r, Op::Sign).median_ns > 0);
        }
    }

    #[test]
    fn ml_dsa_rejects_tampered_message() {
        use ml_dsa::{Generate, Keypair, MlDsa65, Signer, SigningKey, Verifier};
        let sk = SigningKey::<MlDsa65>::generate();
        let sig = sk.sign(b"hello");
        assert!(sk.verifying_key().verify(b"hello", &sig).is_ok());
        assert!(sk.verifying_key().verify(b"hellO", &sig).is_err());
    }

    #[test]
    fn p256_and_x25519_quick_run() {
        let r = run_algo(Algo::EcdsaP256, &BenchConfig::quick()).expect("P-256 failed");
        assert_eq!(
            r.sizes,
            SizeInfo {
                note: r.sizes.note,
                ..static_sizes(Algo::EcdsaP256)
            }
        );
        assert!(op(&r, Op::Verify).median_ns > 0);
        let r = run_algo(Algo::X25519, &BenchConfig::quick()).expect("X25519 failed");
        assert_eq!(
            r.sizes,
            SizeInfo {
                note: r.sizes.note,
                ..static_sizes(Algo::X25519)
            }
        );
        assert!(op(&r, Op::Dh).median_ns > 0);
    }

    #[test]
    fn aes_gcm_roundtrip_and_tamper_detection() {
        use aes_gcm::aead::{Aead, Generate, Key, KeyInit};
        use aes_gcm::{Aes256Gcm, Nonce};
        let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::generate());
        let nonce = Nonce::generate();
        let mut ct = cipher.encrypt(&nonce, b"attack at dawn".as_ref()).expect("encrypt");
        assert_eq!(cipher.decrypt(&nonce, ct.as_ref()).expect("decrypt"), b"attack at dawn");
        ct[0] ^= 1; // flip one bit -> authentication must fail
        assert!(cipher.decrypt(&nonce, ct.as_ref()).is_err());
    }

    #[test]
    fn symmetric_quick_run_reports_throughput() {
        for a in [Algo::Aes256Gcm, Algo::Sha256, Algo::Sha3_256] {
            let r = run_algo(a, &BenchConfig::quick()).expect("run failed");
            for res in &r.results {
                assert!(res.median_ns > 0);
                assert!(
                    res.throughput_mb_s().unwrap_or(0.0) > 0.0,
                    "{} {}",
                    a.name(),
                    res.op.label()
                );
            }
        }
    }

    #[test]
    fn rsa_1024_correctness_quick() {
        // 1024-bit RSA is INSECURE; used here only because 2048-bit keygen is slow in debug builds.
        let r = bench_rsa(Algo::Rsa2048, 1024, &BenchConfig::quick()).expect("RSA failed");
        assert_eq!(r.sizes.ciphertext, Some(128));
        assert_eq!(r.sizes.signature, Some(128));
        for o in [Op::KeyGen, Op::Encrypt, Op::Decrypt, Op::Sign, Op::Verify] {
            assert!(op(&r, o).median_ns > 0);
        }
    }

    #[test]
    fn rsa_2048_full() {
        let r = run_algo(Algo::Rsa2048, &BenchConfig::quick()).expect("RSA-2048 failed");
        assert_eq!(r.sizes.ciphertext, Some(256));
        assert_eq!(r.sizes.public_key, static_sizes(Algo::Rsa2048).public_key);
    }

    #[test]
    fn run_many_reports_progress() {
        let mut calls = 0;
        let (reports, errors) = run_many(&[Algo::Sha256, Algo::X25519], &BenchConfig::quick(), |_, total, _| {
            calls += 1;
            assert_eq!(total, 2);
        });
        assert_eq!(calls, 2);
        assert_eq!(reports.len(), 2);
        assert!(errors.is_empty());
    }
}
