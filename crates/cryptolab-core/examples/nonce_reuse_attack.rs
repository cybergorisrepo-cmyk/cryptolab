//! # REAL FAILURE: reusing an AES-GCM nonce
//!
//! **Real-world scenario.** A service encrypts messages with AES-256-GCM, but a bug makes the
//! nonce repeat: a counter that resets on restart, a nonce hard-coded "for testing", two servers
//! sharing a key and a counter, or a tiny random nonce space. Nonce-reuse bugs of this kind have
//! been found in deployed TLS servers, IoT firmware and application code.
//!
//! **The threat.** The attacker only needs to *observe* traffic. Known or guessable plaintext
//! (HTTP headers, JSON field names, file headers) is everywhere, and AI-assisted analysis makes
//! guessing the rest (crib-dragging) faster. Reuse also breaks *integrity*, not just secrecy.
//!
//! **The theory.**
//! - GCM encrypts with a keystream: `C = P ⊕ AES-CTR(key, nonce)`.
//! - Same key + same nonce ⇒ same keystream ⇒ `C1 ⊕ C2 = P1 ⊕ P2` (the keystream cancels out).
//! - Knowing P1 then reveals P2 = C1 ⊕ C2 ⊕ P1 — no key needed.
//! - The tag is a polynomial in the secret hash key H = AES(key, 0¹²⁸). Two tags under one nonce
//!   give an equation in H that can be solved ("forbidden attack", Joux 2006), letting the
//!   attacker forge valid tags for messages of their choice. (This part is explained, not run.)
//!
//! **Run:** `cargo run -p cryptolab-core --example nonce_reuse_attack`
//!
//! **What NOT to do.**
//! - Never use a fixed, hard-coded or user-supplied nonce.
//! - Don't rely on counters that can reset (restarts, VM snapshots, multiple writers).
//! - If you can't guarantee uniqueness, use a misuse-resistant AEAD (AES-GCM-SIV, RFC 8452) or
//!   XChaCha20-Poly1305 with random 192-bit nonces — and still rotate keys.

use aes_gcm::aead::{Aead, Generate, Key, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};

/// GCM appends a 16-byte authentication tag to the ciphertext.
const TAG_LEN: usize = 16;

/// XOR two byte slices (up to the shorter length).
fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("== REAL FAILURE: AES-256-GCM with a repeated nonce ==");
    let key = Key::<Aes256Gcm>::generate();
    let cipher = Aes256Gcm::new(&key);

    // THE BUG: one nonce used for two messages (e.g. a counter that reset after a restart).
    let nonce = Nonce::generate();

    // Message 1 is predictable (a standard API response the attacker can also request).
    let p1 = b"{\"status\":\"ok\",\"user\":\"guest\",\"note\":\"nothing to see..\"}";
    // Message 2 is the secret the attacker wants.
    let p2 = b"{\"status\":\"ok\",\"user\":\"admin\",\"otp_seed\":\"JBSWY3DPEHPK\"}";

    let c1 = cipher.encrypt(&nonce, p1.as_slice()).map_err(|_| "encrypt 1 failed")?;
    let c2 = cipher.encrypt(&nonce, p2.as_slice()).map_err(|_| "encrypt 2 failed")?;

    // The attacker sees only c1, c2 (and the nonce, which is public). Strip the tags.
    let body1 = &c1[..c1.len() - TAG_LEN];
    let body2 = &c2[..c2.len() - TAG_LEN];

    // Step 1: C1 ⊕ C2 equals P1 ⊕ P2 — the keystream has cancelled out.
    let c_xor = xor(body1, body2);
    let p_xor = xor(p1, p2);
    assert_eq!(c_xor, p_xor, "C1⊕C2 must equal P1⊕P2 under nonce reuse");
    println!("✔ C1 ⊕ C2 == P1 ⊕ P2  (keystream cancelled, key never touched)");

    // Step 2: known-plaintext recovery of message 2.
    let recovered = xor(&c_xor, p1);
    assert_eq!(p1.len(), p2.len(), "demo messages have equal length");
    assert_eq!(recovered.as_slice(), p2.as_slice());
    println!("attacker knew P1 : {}", String::from_utf8_lossy(p1));
    println!("recovered P2     : {}", String::from_utf8_lossy(&recovered));
    println!("✔ secret message recovered without the key");

    // Step 3: the keystream itself is now known and can be reused to forge *ciphertext bytes*.
    let keystream = xor(body1, p1);
    let evil = b"{\"status\":\"ok\",\"user\":\"admin\",\"note\":\"pwned!!!!!!!!!!!\"}";
    let forged_body = xor(evil, &keystream);
    println!(
        "forged ciphertext body: {} bytes encrypt the attacker's text",
        forged_body.len()
    );
    // The tag still fails here because we did not recover GHASH key H, so GCM rejects it.
    let mut forged = forged_body.clone();
    forged.extend_from_slice(&c1[c1.len() - TAG_LEN..]);
    assert!(cipher.decrypt(&nonce, forged.as_slice()).is_err());
    println!("(with the old tag it is rejected — but two tags under one nonce let an attacker");
    println!(" solve for GHASH key H and compute a valid tag: the Joux 'forbidden attack'.)");

    // Contrast: the correct way — a fresh nonce per message.
    let n1 = Nonce::generate();
    let n2 = Nonce::generate();
    let d1 = cipher.encrypt(&n1, p1.as_slice()).map_err(|_| "encrypt failed")?;
    let d2 = cipher.encrypt(&n2, p2.as_slice()).map_err(|_| "encrypt failed")?;
    let leak = xor(&d1[..p1.len()], &d2[..p2.len()]);
    assert_ne!(leak, p_xor);
    println!("\n✔ with fresh nonces, C1 ⊕ C2 no longer equals P1 ⊕ P2 — nothing leaks.");
    Ok(())
}
