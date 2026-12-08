# Real-world example code

> **CryptoLab is an open workbench where people learn, design and attack cryptography — so we can
> defend our infrastructure against AI-accelerated attacks.**

The CryptoLab app lets you *explore* the theory. These examples show defenders how to *use*
vetted cryptography correctly in real Rust code, and they reproduce two real-world failures so
you can see exactly why the rules exist.

Every example is a small, standalone program in
[`crates/cryptolab-core/examples/`](../crates/cryptolab-core/examples/). Each one:

- starts with a doc comment covering the scenario, the threat, the theory in a few lines, how to
  run it, and **what NOT to do**;
- uses only vetted, audited crates (RustCrypto, dalek). The one exception is the toy curve in
  `ecdsa_nonce_reuse`, which is labelled **EXPERIMENTAL — educational only, not for production**;
- checks its own results with `assert!`, so `cargo run` fails loudly if anything is wrong;
- runs in well under a second in a debug build.

Related reading: [CRYPTO_PRIMER.md](CRYPTO_PRIMER.md) (the concepts),
[CASE_STUDIES.md](CASE_STUDIES.md) (real incidents in depth),
[DEFENDER_PLAYBOOK.md](DEFENDER_PLAYBOOK.md) (what to deploy, step by step).

## Overview

| Example | Real-world scenario | Threat | Standard / crate | Explore the theory in |
|---|---|---|---|---|
| `aead_encrypt_record` | Encrypting bank customer records at rest | DB dump, stolen backup, silent record edits | AES-256-GCM (SP 800-38D) / `aes-gcm` | ⚙ Cipher Sandbox, ⏱ Benchmark |
| `nonce_reuse_attack` | **Failure:** a repeated GCM nonce | Passive eavesdropper with known plaintext; tag forgery | AES-256-GCM misused / `aes-gcm` | ⚙ Cipher Sandbox (XOR / stream ciphers) |
| `password_storage` | Storing login passwords | Offline GPU cracking, AI-guided guessing, credential stuffing | Argon2id (RFC 9106, OWASP params) / `argon2`, HMAC pepper | # Hash Lab (password storage) |
| `hybrid_key_exchange` | TLS-style session key setup | "Harvest now, decrypt later" by future quantum computers | X25519 (RFC 7748) + ML-KEM-768 (FIPS 203), X-Wing-style combiner / `x25519-dalek`, `ml-kem`, `sha3` | ⏱ Benchmark (sizes), ⊞ Lattice Lab, ∿ Elliptic Curves |
| `sign_release_mldsa` | Signing a software release + SBOM | Supply-chain tampering (SolarWinds-style), malicious mirrors | ML-DSA-65 (FIPS 204), SHA3-256 / `ml-dsa`, `sha3` | ⏱ Benchmark, ⊞ Lattice Lab |
| `webhook_hmac` | Verifying payment-provider webhooks | Forged and replayed requests from automated scanners | HMAC-SHA256 (RFC 2104) / `hmac` (via `pbkdf2::hmac`) | # Hash Lab |
| `ecdsa_nonce_reuse` | **Failure:** PS3-style ECDSA nonce reuse | Private key recovered from two public signatures | Textbook ECDSA on an EXPERIMENTAL toy curve; fix: RFC 6979 via `p256` | ∿ Elliptic Curves, ∑ Number Theory |

All the threats are also mapped in the app's 🛡 Threat Map tab.

## How to run

One example:

```sh
cargo run -p cryptolab-core --example aead_encrypt_record
```

All of them:

```sh
for e in aead_encrypt_record nonce_reuse_attack password_storage hybrid_key_exchange \
         sign_release_mldsa webhook_hmac ecdsa_nonce_reuse; do
  echo "===== $e"; cargo run -q -p cryptolab-core --example "$e" || break
done
```

The outputs below were captured from debug builds. Random keys, salts and nonces differ on
every run.

---

## 1. `aead_encrypt_record`: AES-256-GCM for data at rest

**Key lesson:** use an AEAD with a **fresh random 96-bit nonce per message**, put the nonce in
front of the ciphertext, and bind the ciphertext to its context (here the customer id) as
*associated data*. Any changed bit, or a blob moved onto another row, makes decryption fail.
Keep the data key wrapped by a master key in a KMS/HSM (envelope encryption). The KMS step in
this example is a **simulation** that uses a second local AES-GCM key.

```text
== AES-256-GCM: encrypting a customer record ==
plaintext  : 79 bytes
stored blob: 107 bytes = 12 nonce + 79 ciphertext + 16 tag
✔ decrypted record matches the original
✔ flipped 1 bit in the ciphertext   → decryption error (tamper detected)
✔ same blob under customer:43 (AAD) → decryption error (row swap detected)
✔ encrypting the same record twice gives different blobs (random nonces)

== Envelope encryption (SIMULATED KMS) ==
wrapped data key: 60 bytes (stored next to the data; useless without the KMS)
✔ unwrapped data key decrypts the record
```

**What NOT to do**
- Reuse a (key, nonce) pair, or keep using one key for more than ~2³² random-nonce messages.
- Hard-code keys in source code or config files, or store them next to the data.
- Use ECB, or CBC/CTR without authentication.
- Ignore a decryption error and return the bytes anyway.

## 2. `nonce_reuse_attack`: real failure, a repeated GCM nonce

**Key lesson:** with the same key and nonce, `C1 ⊕ C2 = P1 ⊕ P2`. An attacker who knows or
guesses one message reads the other **without the key**. Two tags under the same nonce also
leak the GHASH key H (Joux's "forbidden attack"), which allows forgeries. The example
demonstrates the confidentiality break and explains the forgery without running it.

```text
== REAL FAILURE: AES-256-GCM with a repeated nonce ==
✔ C1 ⊕ C2 == P1 ⊕ P2  (keystream cancelled, key never touched)
attacker knew P1 : {"status":"ok","user":"guest","note":"nothing to see.."}
recovered P2     : {"status":"ok","user":"admin","otp_seed":"JBSWY3DPEHPK"}
✔ secret message recovered without the key
...
✔ with fresh nonces, C1 ⊕ C2 no longer equals P1 ⊕ P2 — nothing leaks.
```

**What NOT to do**
- Use fixed, hard-coded or user-supplied nonces.
- Use counters that can reset (restarts, VM snapshots, several writers sharing one key).
- If you cannot guarantee unique nonces, switch to AES-GCM-SIV (RFC 8452) or
  XChaCha20-Poly1305.

## 3. `password_storage`: Argon2id with OWASP parameters

**Key lesson:** hash passwords with a **slow, memory-hard** function: Argon2id with
m = 19456 KiB, t = 2, p = 1, a random 16-byte salt per user, and the PHC string stored. For
defence in depth, add a **pepper**: HMAC the password with a server secret kept in a KMS before
hashing. The example also counts how many SHA-256 hashes fit in the time of one Argon2id hash.

```text
== Argon2id password storage (m=19456 KiB, t=2, p=1) ==
stored PHC string: $argon2id$v=19$m=19456,t=2,p=1$lBlpmvpEvReloMIJVkZYLg$0ZSa+tRH...
✔ right password accepted, wrong password rejected
✔ same password for two users gives two different hashes (unique salts)
In the time of ONE Argon2id hash, this CPU did ~33680 SHA-256 hashes.
✔ peppered hash verifies only with the server-side pepper key
```

**What NOT to do**
- Store plaintext passwords, reversibly encrypted passwords, or fast hashes (MD5, SHA-1,
  SHA-256).
- Use one salt for every user, or compare hashes yourself instead of using the library's
  verify function.
- Rely on hashing alone against bots. Add rate limiting, breached-password checks, MFA, and
  ideally passkeys.

## 4. `hybrid_key_exchange`: X25519 + ML-KEM-768

**Key lesson:** derive the session key from **both** a classical secret and a post-quantum
secret, hashed together with the transcript. If either primitive stays unbroken, the key stays
secret. This protects recorded traffic against "harvest now, decrypt later". The combiner is
modelled on X-Wing (`SHA3-256(label ‖ ss_mlkem ‖ ss_x25519 ‖ ct_x25519 ‖ pk_x25519)`, from
draft-connolly-cfrg-xwing-kem). It is **an illustration, not a conforming X-Wing
implementation**. Real X-Wing also fixes key generation and encodings. In production, use your
TLS library's `X25519MLKEM768` group or a vetted X-Wing/HPKE crate.

```text
== Hybrid key exchange: X25519 + ML-KEM-768 (X-Wing-style combiner) ==
server → client : X25519 pk 32 B + ML-KEM-768 ek 1184 B
client → server : X25519 eph pk 32 B + ML-KEM-768 ct 1088 B
✔ both sides derived the same 32-byte session key
✔ knowing only the X25519 half (quantum break) is not enough to get the key
✔ knowing only the ML-KEM half (hypothetical lattice break) is not enough either
Bandwidth: 2336 B total vs 64 B for X25519 alone — the price of quantum safety.
```

**What NOT to do**
- XOR or concatenate the secrets without hashing them together with the transcript.
- Skip authentication. Without certificates or signatures, a man-in-the-middle simply runs two
  key exchanges.
- Use one raw shared secret for several purposes. Derive separate keys with HKDF.

## 5. `sign_release_mldsa`: post-quantum release signing

**Key lesson:** sign a **manifest** of SHA3-256 hashes that covers the artifact *and* its SBOM
with ML-DSA-65. The installer verifies against a **pinned** public key. A changed bit in the
tarball, an edited SBOM, or a trojan signed with the attacker's own key is rejected.

```text
== Signing a release with ML-DSA-65 ==
public key: 1952 B, signature: 3309 B
✔ genuine release verifies
✔ tarball with 1 flipped bit         → signature INVALID, install refused
✔ SBOM with an edited version string → signature INVALID
✔ trojan signed by attacker's key   → rejected (installer pins the vendor key)
```

**What NOT to do**
- Publish only a checksum on the same server as the file. An attacker replaces both.
- Keep signing keys as plain files on the build server. Use an HSM, a KMS, or Sigstore keyless
  signing, and harden the pipeline itself (SLSA).
- Skip verification "temporarily" when it fails.

## 6. `webhook_hmac`: authenticating webhooks

**Key lesson:** compute HMAC-SHA256 over `timestamp.body` and compare tags with the library's
**constant-time** `verify_slice`. Reject timestamps more than 5 minutes off. Because the
timestamp is signed, an attacker cannot refresh it, and an old request replayed later fails.

```text
== Webhook verification: HMAC-SHA256 + 5-minute replay window ==
✔ genuine webhook                    → accepted
✔ body edited (amount changed)       → rejected: bad signature
✔ signed with a guessed secret       → rejected: bad signature
✔ genuine request replayed 2 h later → rejected: stale timestamp
✔ replay with a refreshed timestamp  → rejected: bad signature (t is signed)
✔ malformed signature header         → rejected
```

**What NOT to do**
- Parse or act on the body before the signature check passes.
- Compare signatures with `==`, or log the secret or valid tags.
- Use `SHA-256(secret ‖ body)`, which is open to length-extension attacks. Use HMAC.
- Forget idempotency. Inside the window an exact replay still passes, so record processed
  event ids.

## 7. `ecdsa_nonce_reuse`: real failure, PS3-style key recovery

**Key lesson:** ECDSA signing with the **same nonce k twice** reveals the private key. From two
public signatures: `k = (z1 − z2)/(s1 − s2) mod n`, then `d = (s1·k − z1)/r mod n`. This
example runs textbook ECDSA on an **EXPERIMENTAL** toy curve, y² = x³ + 2x + 7 over F₆₅₅₃₉,
whose group has prime order 65731. It uses CryptoLab's own `ec` module, recovers k and d, and
forges a signature. It then shows the fix: P-256 in the `p256` crate uses RFC 6979
deterministic nonces, so the same message always gives the same signature and a new message
gets a new `r`.

```text
== REAL FAILURE: ECDSA nonce reuse (PS3-style) on an EXPERIMENTAL toy curve ==
curve: y² = x³ + 2x + 7 over F_65539, #E = n = 65731 (prime), G = (2, 35708)
sig1 = (r=24758, s=20948), sig2 = (r=24758, s=24205)  ✔ both verify
same r in both signatures → red flag visible to anyone
recovered k = 39526   (real k = 39526)
recovered d = 56777   (real d = 56777)
✔ attacker's forged signature on 'malicious firmware' verifies under Q
✔ P-256 (p256 crate, RFC 6979): same message → identical signature, new message → new r
```

**What NOT to do**
- Implement ECDSA yourself for real use, or take k from a weak, seeded or shared RNG.
- Let k depend on predictable data, or leak even a few bits of it. Lattice attacks recover d
  from partial nonce leaks spread across many signatures.

---

## The common thread

1. **Use vetted standards through vetted libraries.** All of the real protection above is
   AES-GCM, Argon2id, HMAC, X25519, ML-KEM, ML-DSA or P-256 from audited crates.
2. **Most real breaks are misuse, not maths.** A repeated nonce, a fast password hash, a
   missing timestamp check, or a checksum stored next to the file.
3. **Keys belong in a KMS or HSM**, rotate them, and assume the attacker will get your data.
4. **Plan for quantum now** for long-lived secrets and signing keys: hybrid KEMs, then ML-DSA.
