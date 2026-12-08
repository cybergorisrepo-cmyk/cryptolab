//! # REAL FAILURE: ECDSA with a repeated nonce (the 2010 PlayStation 3 bug)
//!
//! **Real-world scenario.** In 2010 the fail0verflow team showed that Sony signed PS3 software
//! with ECDSA using the *same* per-signature nonce `k` every time. From two signatures anyone
//! could compute Sony's private signing key. Similar bugs (weak or repeated `k` from broken RNGs)
//! later drained Bitcoin wallets, e.g. the 2013 Android `SecureRandom` flaw.
//!
//! **The threat.** Signatures are public: anyone can scan blockchains, package registries or
//! firmware images for repeated `r` values, and automated (AI-assisted) scanners do exactly that.
//! One repeat = the private key is gone.
//!
//! **The theory (textbook ECDSA, group order n, base point G, private key d, Q = d·G).**
//! - Sign hash z: pick secret k, r = (k·G).x mod n, s = k⁻¹·(z + r·d) mod n.
//! - Same k for z1, z2 ⇒ same r and s1 − s2 = k⁻¹·(z1 − z2), so k = (z1 − z2)/(s1 − s2) mod n.
//! - Then d = (s1·k − z1)/r mod n. Game over.
//! - Fix: RFC 6979 deterministic nonces, k = HMAC-DRBG(d, z) — unique per message, no RNG
//!   needed. Vetted libraries (e.g. the `p256` crate used at the end) already do this.
//!
//! **EXPERIMENTAL — educational only, not for production.** The curve below has a 17-bit group
//! order so the numbers are readable; it can be broken by brute force. Real ECDSA uses P-256 or
//! better through a vetted library.
//!
//! **Run:** `cargo run -p cryptolab-core --example ecdsa_nonce_reuse`
//!
//! **What NOT to do.**
//! - Never implement ECDSA yourself; never pick k from a weak, seeded or shared RNG.
//! - Never let k depend on predictable data (time, counters) or leak even a few bits of it
//!   (lattice attacks recover d from partial nonce leaks across many signatures).

use cryptolab_core::ec::{FpCurve, FpPoint, fmt_point, is_prime_u64, mul_mod, pow_mod};
use rand::Rng;
use sha2::{Digest, Sha256};

/// Toy curve y² = x³ + 2x + 7 over F_65539, found by search: its group order is the prime 65731.
const P: u64 = 65_539;
const A: u64 = 2;
const B: u64 = 7;
const N: u64 = 65_731;
const G: (u64, u64) = (2, 35_708);

/// Modular inverse via Fermat's little theorem (n is prime): a⁻¹ = a^(n−2) mod n.
fn inv(a: u64, n: u64) -> u64 {
    pow_mod(a % n, n - 2, n)
}

/// (a − b) mod n without underflow.
fn sub_mod(a: u64, b: u64, n: u64) -> u64 {
    (a % n + n - b % n) % n
}

/// Hash a message and reduce it to an integer mod n (toy version of ECDSA's truncation).
fn hash_to_z(msg: &[u8]) -> u64 {
    let h = Sha256::digest(msg);
    let mut first8 = [0u8; 8];
    first8.copy_from_slice(&h[..8]);
    u64::from_be_bytes(first8) % N
}

/// Textbook ECDSA signature with an explicitly supplied nonce `k` (THE dangerous part).
fn sign(c: &FpCurve, d: u64, z: u64, k: u64) -> Option<(u64, u64)> {
    let (x, _) = c.scalar_mul(k, Some(G))?;
    let r = x % N;
    let s = mul_mod(inv(k, N), (z + mul_mod(r, d, N)) % N, N);
    (r != 0 && s != 0).then_some((r, s))
}

/// Textbook ECDSA verification: accept if (u1·G + u2·Q).x ≡ r (mod n).
fn verify(c: &FpCurve, q: FpPoint, z: u64, (r, s): (u64, u64)) -> bool {
    if r == 0 || s == 0 || r >= N || s >= N {
        return false;
    }
    let w = inv(s, N);
    let x = c.add(
        c.scalar_mul(mul_mod(z, w, N), Some(G)),
        c.scalar_mul(mul_mod(r, w, N), q),
    );
    matches!(x, Some((x, _)) if x % N == r)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("== REAL FAILURE: ECDSA nonce reuse (PS3-style) on an EXPERIMENTAL toy curve ==");
    let curve = FpCurve::new(P, A, B)?;
    assert!(
        is_prime_u64(N) && curve.group_order() == N,
        "group order must be the prime n"
    );
    assert!(curve.is_on_curve(Some(G)) && curve.scalar_mul(N, Some(G)).is_none());
    println!("curve: y² = x³ + {A}x + {B} over F_{P}, #E = n = {N} (prime), G = {G:?}");

    let mut rng = rand::thread_rng();
    let d: u64 = rng.gen_range(1..N); // the victim's private key
    let q = curve.scalar_mul(d, Some(G)); // public key
    println!("victim public key Q = {}", fmt_point(q));

    let (m1, m2) = (b"firmware 3.55 update".as_slice(), b"game: Homebrew Loader".as_slice());
    let (z1, z2) = (hash_to_z(m1), hash_to_z(m2));
    assert_ne!(z1, z2, "demo needs two different message hashes");

    // THE BUG: one k for both signatures. (Retry only if this k gives r = 0 or s = 0.)
    let (k, sig1, sig2) = loop {
        let k = rng.gen_range(1..N);
        if let (Some(a), Some(b)) = (sign(&curve, d, z1, k), sign(&curve, d, z2, k)) {
            break (k, a, b);
        }
    };
    assert!(verify(&curve, q, z1, sig1) && verify(&curve, q, z2, sig2));
    println!(
        "sig1 = (r={}, s={}), sig2 = (r={}, s={})  ✔ both verify",
        sig1.0, sig1.1, sig2.0, sig2.1
    );
    println!("same r in both signatures → red flag visible to anyone");

    // --- The attack: only public data (z1, z2, sig1, sig2) is used from here on ----------------
    let (r, s1, s2) = (sig1.0, sig1.1, sig2.1);
    let k_rec = mul_mod(sub_mod(z1, z2, N), inv(sub_mod(s1, s2, N), N), N);
    let d_rec = mul_mod(sub_mod(mul_mod(s1, k_rec, N), z1, N), inv(r, N), N);
    println!("recovered k = {k_rec}   (real k = {k})");
    println!("recovered d = {d_rec}   (real d = {d})");
    assert_eq!(k_rec, k, "nonce recovery failed");
    assert_eq!(d_rec, d, "private-key recovery failed");

    // With d the attacker signs anything — e.g. malicious "official" firmware.
    let z_evil = hash_to_z(b"malicious firmware");
    let forged = sign(&curve, d_rec, z_evil, 4242).ok_or("pick another k")?;
    assert!(verify(&curve, q, z_evil, forged));
    println!("✔ attacker's forged signature on 'malicious firmware' verifies under Q");

    // --- The fix: deterministic nonces (RFC 6979) in a vetted library ----------------------
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{Signature, SigningKey};
    use p256::elliptic_curve::Generate;
    let sk = SigningKey::generate();
    let a: Signature = sk.sign(m1);
    let b: Signature = sk.sign(m1);
    let c: Signature = sk.sign(m2);
    assert_eq!(a, b, "RFC 6979: same key + same message → same signature");
    assert_ne!(a.r(), c.r(), "different messages → different nonces → different r");
    println!("\n✔ P-256 (p256 crate, RFC 6979): same message → identical signature, new message → new r");
    println!("  k is derived from (d, hash) — no RNG to fail, no repeated nonce across messages.");
    Ok(())
}
