//! # Storing user passwords with Argon2id (vetted standard, RFC 9106)
//!
//! **Real-world scenario.** A web shop keeps login passwords. One day its user table leaks.
//! What is stored decides whether attackers get 5% or 95% of the passwords back.
//!
//! **The threat.** Leaked hashes are cracked offline on GPUs at billions of SHA-256 guesses per
//! second, guided by huge leaked-password lists and AI models that generate human-like guesses.
//! Recovered passwords then feed credential-stuffing bots that try them on other sites.
//!
//! **The theory.**
//! - A password hash must be *slow* and *memory-hard*, so each guess costs the attacker real
//!   time and RAM (GPUs have little memory per core). Argon2id is the current recommendation.
//! - OWASP minimum for Argon2id: m = 19456 KiB (19 MiB), t = 2 iterations, p = 1 lane.
//! - A random 16-byte salt per user makes identical passwords hash differently and kills
//!   precomputed (rainbow) tables. The PHC string stores algorithm, params, salt and hash.
//! - Pepper (defence in depth): HMAC the password with a server secret kept in a KMS/HSM before
//!   hashing; a DB-only leak then cannot be cracked at all.
//!
//! **Run:** `cargo run -p cryptolab-core --example password_storage`
//!
//! **What NOT to do.**
//! - Never store plaintext, encrypted (reversible) passwords, or fast hashes (MD5, SHA-1, SHA-256).
//! - Never reuse one salt for all users; never compare hashes with `==` on secret data you built
//!   yourself (use the library's verify function).
//! - Hashing alone is not enough against bots: add rate limiting, breached-password checks,
//!   MFA, and preferably passkeys (WebAuthn), which leave nothing reusable to steal.

use std::time::Instant;

use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use pbkdf2::hmac::{Hmac, KeyInit, Mac};
use rand::TryRng;
use rand::rngs::SysRng;
use sha2::{Digest, Sha256};

/// OWASP Password Storage Cheat Sheet minimum for Argon2id.
const M_KIB: u32 = 19_456;
const T_COST: u32 = 2;
const P_LANES: u32 = 1;

/// Build the Argon2id hasher with the OWASP parameters.
fn hasher() -> Result<Argon2<'static>, argon2::Error> {
    let params = Params::new(M_KIB, T_COST, P_LANES, None)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Pepper the password: HMAC-SHA256(pepper, password). In production the pepper lives in a
/// KMS/HSM or secrets manager, never in the same database as the hashes.
fn pepper(pepper_key: &[u8], password: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(pepper_key)?;
    mac.update(password);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("== Argon2id password storage (m={M_KIB} KiB, t={T_COST}, p={P_LANES}) ==");
    let argon = hasher()?;
    let password = b"correct horse battery staple";

    // 1. Registration: fresh random salt per user, store the PHC string.
    let mut salt = [0u8; 16];
    SysRng.try_fill_bytes(&mut salt)?;
    let t0 = Instant::now();
    let phc = argon.hash_password_with_salt(password, &salt)?.to_string();
    let argon_time = t0.elapsed();
    println!("stored PHC string: {phc}");
    println!("Argon2id took {argon_time:.2?} (depends on CPU and build profile; aim for ~50-500 ms in production)");

    // 2. Login: parse the stored string (it carries its own params + salt) and verify.
    let parsed = PasswordHash::new(&phc)?;
    assert!(argon.verify_password(password, &parsed).is_ok());
    assert!(argon.verify_password(b"correct horse battery stapl3", &parsed).is_err());
    println!("✔ right password accepted, wrong password rejected");

    // 3. Same password, different user → different salt → different hash.
    let mut salt2 = [0u8; 16];
    SysRng.try_fill_bytes(&mut salt2)?;
    let phc2 = argon.hash_password_with_salt(password, &salt2)?.to_string();
    assert_ne!(phc, phc2);
    println!("✔ same password for two users gives two different hashes (unique salts)");

    // 4. Contrast with plain SHA-256: how many guesses fit in the same time?
    let t0 = Instant::now();
    let mut n: u64 = 0;
    while t0.elapsed() < argon_time {
        let _ = Sha256::digest(n.to_le_bytes());
        n += 1;
    }
    println!("\nIn the time of ONE Argon2id hash, this CPU did ~{n} SHA-256 hashes.");
    println!("A GPU rig does billions of SHA-256/s, but Argon2id's 19 MiB per guess caps it hard.");

    // 5. Pepper (defence in depth): hash HMAC(pepper, password) instead of the raw password.
    let mut pepper_key = [0u8; 32];
    SysRng.try_fill_bytes(&mut pepper_key)?; // SIMULATION: in production, fetched from the KMS
    let peppered = pepper(&pepper_key, password)?;
    let phc_p = argon.hash_password_with_salt(&peppered, &salt)?.to_string();
    let parsed_p = PasswordHash::new(&phc_p)?;
    assert!(
        argon
            .verify_password(&pepper(&pepper_key, password)?, &parsed_p)
            .is_ok()
    );
    // An attacker with the DB but not the pepper cannot even test guesses:
    let wrong_pepper = [0u8; 32];
    assert!(
        argon
            .verify_password(&pepper(&wrong_pepper, password)?, &parsed_p)
            .is_err()
    );
    println!("\n✔ peppered hash verifies only with the server-side pepper key");

    println!("\nAgainst AI credential-stuffing bots also use: per-account + per-IP rate limits,");
    println!("breached-password screening, MFA, and passkeys (phishing-resistant, nothing to reuse).");
    Ok(())
}
