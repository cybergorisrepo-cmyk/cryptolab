//! `CryptoLab` core: the math engine behind the GUI (no GUI code in here).
//!
//! * [`chain`] — Hippo Coins: a pretend, in-memory blockchain lesson (mint, send, mine, attack)
//! * [`nt`] — number theory (gcd, inverses, modpow, primes, factoring, discrete log)
//! * [`toy`] — step-by-step textbook RSA and Diffie–Hellman (EXPERIMENTAL — educational only)
//! * [`notebook`] — the MATLAB-style expression evaluator
//! * [`cipher`] — toy block-cipher builder + statistical tests (EXPERIMENTAL)
//! * [`bench`](mod@bench) — benchmarks of vetted algorithms (AES-GCM, SHA-2/3, RSA, P-256, X25519, ML-KEM, ML-DSA)
//! * [`emu`] — Algorithm Emulator: sandboxed VM + assembler + test bench for user-designed ciphers (EXPERIMENTAL)
//! * [`ec`] — elliptic curves over the reals and small finite fields
//! * [`lattice`] — 2D lattices and Learning With Errors (LWE) toys
//! * [`hash`] — hash functions and password hashing for the Hash & Password Lab
//! * [`threats`] — threat-model knowledge base for the Threat Map

#![warn(missing_docs)]

pub mod bench;
pub mod chain;
pub mod cipher;
pub mod ec;
pub mod emu;
pub mod hash;
pub mod lattice;
pub mod notebook;
pub mod nt;
pub mod threats;
pub mod toy;

/// Banner shown wherever toy/user-designed crypto appears.
pub const EXPERIMENTAL: &str = "EXPERIMENTAL — educational only, not for production.";
