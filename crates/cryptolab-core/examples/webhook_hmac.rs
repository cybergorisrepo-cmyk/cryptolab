//! # Verifying payment-provider webhooks with HMAC-SHA256
//!
//! **Real-world scenario.** A payment provider calls `POST /webhooks/payments` on your shop to
//! say "order 1001 is paid". Anyone on the Internet can call that URL, so your server must check
//! that the request really came from the provider and is fresh. Providers such as Stripe, GitHub
//! and Shopify use this exact pattern (a shared secret + HMAC header + timestamp).
//!
//! **The threat.** Forged webhooks mark unpaid orders as paid; replayed old webhooks re-trigger
//! refunds or deliveries. Automated (increasingly AI-driven) scanners find webhook endpoints
//! quickly and probe them with crafted and replayed requests.
//!
//! **The theory.**
//! - HMAC-SHA256 (RFC 2104) = a keyed hash: only holders of the secret can compute the tag.
//! - Sign `timestamp ‖ "." ‖ body`, so the timestamp cannot be swapped independently.
//! - Compare tags in *constant time* (`verify_slice`); a byte-by-byte `==` that stops early leaks
//!   timing information that lets an attacker guess the tag one byte at a time.
//! - Reject timestamps outside a 5-minute window (replay protection); for stronger guarantees
//!   also remember recently seen event ids.
//!
//! **Run:** `cargo run -p cryptolab-core --example webhook_hmac`
//!
//! **What NOT to do.**
//! - Don't parse or act on the JSON before the signature check succeeds.
//! - Don't compare signatures with `==` on strings; don't log the secret or valid tags.
//! - Don't use plain SHA-256(secret ‖ body) — it is vulnerable to length-extension; use HMAC.

use pbkdf2::hmac::{Hmac, KeyInit, Mac};
use rand::TryRng;
use rand::rngs::SysRng;
use sha2::Sha256;

/// HMAC with SHA-256.
type HmacSha256 = Hmac<Sha256>;

/// Maximum accepted age (or clock skew) of a webhook, in seconds.
const TOLERANCE_SECS: u64 = 5 * 60;

/// Why a webhook was rejected.
#[derive(Debug, PartialEq, Eq)]
enum Reject {
    /// The timestamp is too old or too far in the future.
    Stale,
    /// The signature header was not valid hex or the tag did not match.
    BadSignature,
}

/// Provider side: compute the hex signature header for `timestamp` and `body`.
fn sign(secret: &[u8], timestamp: u64, body: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
    let mut mac = HmacSha256::new_from_slice(secret)?;
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Your server: check freshness first (cheap), then the HMAC in constant time.
fn verify(secret: &[u8], timestamp: u64, body: &[u8], sig_hex: &str, now: u64) -> Result<(), Reject> {
    if now.abs_diff(timestamp) > TOLERANCE_SECS {
        return Err(Reject::Stale);
    }
    let tag = hex::decode(sig_hex).map_err(|_| Reject::BadSignature)?;
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| Reject::BadSignature)?;
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    mac.verify_slice(&tag).map_err(|_| Reject::BadSignature) // constant-time comparison
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("== Webhook verification: HMAC-SHA256 + 5-minute replay window ==");
    // Shared secret, generated once by the provider and stored in your secrets manager.
    let mut secret = [0u8; 32];
    SysRng.try_fill_bytes(&mut secret)?;

    let now: u64 = 1_765_000_000; // a fixed "current time" keeps the demo deterministic
    let body = br#"{"event":"payment.succeeded","order":1001,"amount_cents":4999}"#;
    let sig = sign(&secret, now, body)?;
    println!("header: t={now}, v1={sig}");

    // 1. Genuine webhook, delivered 3 seconds later.
    assert_eq!(verify(&secret, now, body, &sig, now + 3), Ok(()));
    println!("✔ genuine webhook                    → accepted");

    // 2. Forged body: attacker changes the amount but cannot recompute the tag.
    let forged = br#"{"event":"payment.succeeded","order":1001,"amount_cents":1}"#;
    assert_eq!(verify(&secret, now, forged, &sig, now + 3), Err(Reject::BadSignature));
    println!("✔ body edited (amount changed)       → rejected: bad signature");

    // 3. Attacker signs with a guessed secret.
    let guess_sig = sign(b"password123", now, forged)?;
    assert_eq!(
        verify(&secret, now, forged, &guess_sig, now + 3),
        Err(Reject::BadSignature)
    );
    println!("✔ signed with a guessed secret       → rejected: bad signature");

    // 4. Replay: the genuine request captured and re-sent 2 hours later.
    assert_eq!(verify(&secret, now, body, &sig, now + 7200), Err(Reject::Stale));
    println!("✔ genuine request replayed 2 h later → rejected: stale timestamp");

    // 5. Replay with a fresh timestamp: changing t breaks the tag, because t is signed.
    assert_eq!(
        verify(&secret, now + 7200, body, &sig, now + 7200),
        Err(Reject::BadSignature)
    );
    println!("✔ replay with a refreshed timestamp  → rejected: bad signature (t is signed)");

    // 6. Garbage header.
    assert_eq!(verify(&secret, now, body, "zz-not-hex", now), Err(Reject::BadSignature));
    println!("✔ malformed signature header         → rejected");

    println!("\nWithin the 5-minute window an exact replay still passes: store processed event ids");
    println!("(idempotency keys) so each event is acted on once.");
    Ok(())
}
