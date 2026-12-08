//! # Signing a software release with ML-DSA-65 (post-quantum signature, FIPS 204)
//!
//! **Real-world scenario.** A vendor publishes `app-v2.3.1.tar.gz` plus an SBOM (Software Bill
//! of Materials). Customers' update systems must install it only if the vendor really built it
//! and nobody changed a byte on the mirror, CDN or package registry in between.
//!
//! **The threat.** Supply-chain attacks (SolarWinds-style build compromise, hijacked package
//! accounts, poisoned mirrors) hit thousands of downstream victims at once, and AI tooling makes
//! it cheaper to craft convincing malicious updates. Signatures checked by the *installer* stop
//! tampering in transit; firmware/update keys also live for decades, so they should resist
//! future quantum computers — hence ML-DSA.
//!
//! **The theory.**
//! - Sign: `sig = Sign(sk, message)`; verify: `Verify(pk, message, sig)` → ok / error.
//! - The message here is a SHA3-256 *manifest* covering the artifact and the SBOM, so one
//!   signature vouches for both (the idea behind SLSA provenance and Sigstore attestations).
//! - ML-DSA-65 (NIST category 3): public key 1952 B, signature 3309 B — big, but fine for releases.
//! - Verification must use a public key obtained out-of-band (pinned in the installer, a
//!   transparency log, or a certificate) — never the key shipped next to the download.
//!
//! **Run:** `cargo run -p cryptolab-core --example sign_release_mldsa`
//!
//! **What NOT to do.**
//! - Don't publish only a checksum on the same server as the file — an attacker swaps both.
//! - Don't keep the signing key on the build server in plain files; use an HSM / KMS / Sigstore
//!   keyless signing, and protect the build pipeline itself (SLSA levels).
//! - Don't skip verification "temporarily" when it fails.

use ml_dsa::{Generate, KeyExport, Keypair, MlDsa65, Signer, SigningKey, Verifier};
use sha3::{Digest, Sha3_256};

/// Build the signed manifest: a small text listing each file's SHA3-256 hash.
/// Signing a manifest (instead of each file) is how many real release systems work.
fn manifest(artifact: &[u8], sbom: &str) -> String {
    format!(
        "cryptolab-release-manifest v1\napp-v2.3.1.tar.gz sha3-256={}\nsbom.spdx.json sha3-256={}\n",
        hex::encode(Sha3_256::digest(artifact)),
        hex::encode(Sha3_256::digest(sbom.as_bytes())),
    )
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("== Signing a release with ML-DSA-65 ==");
    // A fake release: some bytes standing in for a tarball, and an SPDX-style SBOM.
    let artifact: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
    let sbom = r#"{"spdxVersion":"SPDX-2.3","name":"app-v2.3.1","packages":[{"name":"openssl","versionInfo":"3.3.2"},{"name":"zlib","versionInfo":"1.3.1"}]}"#;

    // 1. Vendor: key generation (done once, in an HSM in real life) and signing.
    let sk = SigningKey::<MlDsa65>::generate();
    let vk = sk.verifying_key();
    let m = manifest(&artifact, sbom);
    let sig = sk.sign(m.as_bytes());
    println!("manifest:\n{m}");
    println!(
        "public key: {} B, signature: {} B",
        vk.to_bytes().len(),
        sig.encode().len()
    );

    // 2. Customer's installer: recompute the manifest from what was downloaded and verify.
    let downloaded = artifact.clone();
    let m2 = manifest(&downloaded, sbom);
    vk.verify(m2.as_bytes(), &sig)?;
    println!("✔ genuine release verifies");

    // 3. Attack A: a backdoor is injected into the tarball on a compromised mirror.
    let mut trojan = artifact.clone();
    trojan[1000] ^= 0x80;
    let bad = vk.verify(manifest(&trojan, sbom).as_bytes(), &sig);
    assert!(bad.is_err(), "tampered artifact must fail verification");
    println!("✔ tarball with 1 flipped bit         → signature INVALID, install refused");

    // 4. Attack B: the SBOM is edited to hide a vulnerable dependency.
    let sbom_edit = sbom.replace("3.3.2", "3.3.3");
    let bad = vk.verify(manifest(&artifact, &sbom_edit).as_bytes(), &sig);
    assert!(bad.is_err(), "tampered SBOM must fail verification");
    println!("✔ SBOM with an edited version string → signature INVALID");

    // 5. Attack C: the attacker signs the trojan with their OWN key and ships that key too.
    let attacker = SigningKey::<MlDsa65>::generate();
    let evil_sig = attacker.sign(manifest(&trojan, sbom).as_bytes());
    let bad = vk.verify(manifest(&trojan, sbom).as_bytes(), &evil_sig);
    assert!(
        bad.is_err(),
        "signature from another key must fail under the pinned key"
    );
    println!("✔ trojan signed by attacker's key   → rejected (installer pins the vendor key)");

    println!("\nReal pipelines add: Sigstore/cosign signing with a public transparency log,");
    println!("SLSA provenance (who built what, from which commit), and reproducible builds.");
    Ok(())
}
