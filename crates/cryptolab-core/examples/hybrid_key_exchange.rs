//! # Hybrid post-quantum key exchange: X25519 + ML-KEM-768
//!
//! **Real-world scenario.** A client and a server agree on a session key over the Internet —
//! like TLS 1.3 with the `X25519MLKEM768` group now enabled by default in major browsers and CDNs.
//!
//! **The threat: "harvest now, decrypt later".** Adversaries record encrypted traffic today and
//! store it until a large quantum computer can break X25519/ECDH (Shor's algorithm). Data that
//! must stay secret for 10+ years (health, finance, state secrets) is already at risk.
//!
//! **The theory.**
//! - X25519 (RFC 7748): classical elliptic-curve Diffie-Hellman, well studied, broken by quantum.
//! - ML-KEM-768 (FIPS 203): lattice-based KEM believed quantum-safe, but much younger.
//! - Hybrid: derive the session key from BOTH shared secrets. If either one stays secret, the
//!   session key stays secret — a hedge against quantum computers AND against a flaw in ML-KEM.
//! - Combiner here is modelled on X-Wing (draft-connolly-cfrg-xwing-kem):
//!   `key = SHA3-256(label ‖ ss_mlkem ‖ ss_x25519 ‖ ct_x25519 ‖ pk_x25519)`.
//!   ILLUSTRATION ONLY: real X-Wing also fixes key generation and encodings; use a vetted
//!   implementation (TLS library, `x-wing` crate, HPKE) in production.
//!
//! **Run:** `cargo run -p cryptolab-core --example hybrid_key_exchange`
//!
//! **What NOT to do.**
//! - Don't just XOR or concatenate-without-hashing the two secrets; hash them with the transcript.
//! - Don't invent your own protocol around this — authentication (certificates/signatures) is
//!   still required, or a man-in-the-middle simply runs two exchanges.
//! - Don't use the raw shared secret as an AES key for many purposes; derive separate keys (HKDF).

use ml_kem::{Decapsulate, Encapsulate, EncapsulationKey768, Kem, KeyExport, MlKem768, TryKeyInit};
use sha3::{Digest, Sha3_256};
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};

/// The 6-byte X-Wing label `\.//^\` (ASCII art), as in the draft.
const LABEL: &[u8] = b"\\.//^\\";

/// Combine both shared secrets with the X25519 transcript into one 32-byte key.
fn combine(ss_mlkem: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(LABEL);
    h.update(ss_mlkem);
    h.update(ss_x);
    h.update(ct_x); // the client's ephemeral X25519 public key
    h.update(pk_x); // the server's X25519 public key
    h.finalize().into()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("== Hybrid key exchange: X25519 + ML-KEM-768 (X-Wing-style combiner) ==");

    // --- Server: long-term (or per-handshake) key pairs for both algorithms -----------------
    let server_x_sk = StaticSecret::random();
    let server_x_pk = PublicKey::from(&server_x_sk);
    let (server_kem_dk, server_kem_ek) = MlKem768::generate_keypair();

    // Server → client: both public keys, as bytes on the wire.
    let ek_bytes = server_kem_ek.to_bytes();
    let pk_x_bytes = *server_x_pk.as_bytes();
    println!(
        "server → client : X25519 pk {} B + ML-KEM-768 ek {} B",
        pk_x_bytes.len(),
        ek_bytes.len()
    );

    // --- Client: parse the keys, encapsulate to both -------------------------------------
    let ek = EncapsulationKey768::new_from_slice(&ek_bytes).map_err(|_| "bad ML-KEM key")?;
    let (kem_ct, ss_kem_client) = ek.encapsulate();
    let client_eph = EphemeralSecret::random();
    let client_eph_pk = PublicKey::from(&client_eph);
    let ss_x_client = client_eph.diffie_hellman(&PublicKey::from(pk_x_bytes));
    let key_client = combine(
        &ss_kem_client,
        ss_x_client.as_bytes(),
        client_eph_pk.as_bytes(),
        &pk_x_bytes,
    );
    println!(
        "client → server : X25519 eph pk {} B + ML-KEM-768 ct {} B",
        client_eph_pk.as_bytes().len(),
        kem_ct.len()
    );

    // --- Server: decapsulate and run DH, then the same combiner ---------------------------
    let ss_kem_server = server_kem_dk
        .decapsulate_slice(&kem_ct)
        .map_err(|_| "bad ciphertext length")?;
    let ss_x_server = server_x_sk.diffie_hellman(&client_eph_pk);
    let key_server = combine(
        &ss_kem_server,
        ss_x_server.as_bytes(),
        client_eph_pk.as_bytes(),
        &pk_x_bytes,
    );

    assert_eq!(ss_kem_client, ss_kem_server, "ML-KEM secrets must agree");
    assert_eq!(
        ss_x_client.as_bytes(),
        ss_x_server.as_bytes(),
        "X25519 secrets must agree"
    );
    assert_eq!(key_client, key_server, "hybrid session keys must agree");
    println!(
        "ML-KEM shared secret : {} B, X25519 shared secret: {} B",
        ss_kem_client.len(),
        32
    );
    println!("session key (client): {}", hex::encode(key_client));
    println!("session key (server): {}", hex::encode(key_server));
    println!("✔ both sides derived the same 32-byte session key");

    // --- Why hybrid: break one half, the key still changes completely ---------------------
    // Pretend a quantum attacker learned the X25519 secret but not the ML-KEM one: they would
    // have to guess ss_mlkem (2^256 options). Show that a wrong ML-KEM secret gives a wrong key.
    let wrong = combine(
        &[0u8; 32],
        ss_x_client.as_bytes(),
        client_eph_pk.as_bytes(),
        &pk_x_bytes,
    );
    assert_ne!(wrong, key_client);
    println!("✔ knowing only the X25519 half (quantum break) is not enough to get the key");
    let wrong = combine(&ss_kem_client, &[0u8; 32], client_eph_pk.as_bytes(), &pk_x_bytes);
    assert_ne!(wrong, key_client);
    println!("✔ knowing only the ML-KEM half (hypothetical lattice break) is not enough either");

    let total = pk_x_bytes.len() + ek_bytes.len() + client_eph_pk.as_bytes().len() + kem_ct.len();
    println!("\nBandwidth: {total} B total vs 64 B for X25519 alone — the price of quantum safety.");
    Ok(())
}
