# Defender playbook

Practical checklists for putting **vetted** cryptography to work (for exact parameters — Argon2id settings, nonce
limits, session cookies, token rules — see [BEST_PRACTICES.md](BEST_PRACTICES.md)) against today's — increasingly AI-accelerated —
attacks. Each item links to the lab in CryptoLab where you can see *why* it matters, and to a runnable example in
[`crates/cryptolab-core/examples/`](../crates/cryptolab-core/examples/) (walkthroughs in [EXAMPLES.md](EXAMPLES.md))
that shows the right way to do it with established crates.

> [!IMPORTANT]
> This playbook is **educational guidance, not a compliance standard or professional advice.** For real systems,
> follow your regulator's requirements and current guidance from NIST, CISA, ENISA, your national CERT and OWASP,
> and get an expert review. Nothing you design in CryptoLab belongs in production — only the vetted standards named
> here do.

## Contents

- [1. The baseline everyone needs](#1-the-baseline-everyone-needs)
- [2. Sector checklists](#2-sector-checklists)
  - [Banks and fintech](#banks-and-fintech)
  - [E-commerce and payments](#e-commerce-and-payments)
  - [Healthcare](#healthcare)
  - [Government, utilities and critical infrastructure](#government-utilities-and-critical-infrastructure)
  - [Software vendors and SaaS](#software-vendors-and-saas)
  - [Small organisations and individuals](#small-organisations-and-individuals)
- [3. AI-accelerated threats → defences](#3-ai-accelerated-threats--defences)
- [4. Post-quantum migration plan](#4-post-quantum-migration-plan)
- [5. Runnable examples](#5-runnable-examples)

## 1. The baseline everyone needs

| Need | Use | Avoid | See it in CryptoLab |
|---|---|---|---|
| Encrypt data at rest / in messages | **AES-256-GCM** or ChaCha20-Poly1305, unique nonces, keys in a KMS/HSM | ECB, unauthenticated CBC/CTR, home-made ciphers, reused nonces | `aead_encrypt_record`, `nonce_reuse_attack`; Cipher Sandbox; Emulator test bench |
| Store passwords | **Argon2id** (OWASP minimum m = 19 MiB, t = 2, p = 1), unique salt, optional pepper in a KMS | plaintext, reversible encryption, MD5/SHA-1/SHA-256 alone | `password_storage`; Hash & Password Lab → Password storage |
| Log in | **Passkeys (WebAuthn/FIDO2)**; otherwise MFA resistant to phishing | SMS codes or push approvals alone for high-value accounts | Threat Map; [primer § 14](CRYPTO_PRIMER.md#14-passkeys) |
| Transport | **TLS 1.3**, hybrid **X25519MLKEM768** where supported | TLS ≤ 1.1, export/weak DH, RSA key transport | `hybrid_key_exchange`; Benchmark; [case 6](CASE_STUDIES.md#6-logjam-export-grade-diffiehellman-2015) |
| Integrity of messages between services | **HMAC-SHA256** with timestamps and constant-time comparison, or signatures | `SHA-256(secret ‖ body)`, `==` on secrets | `webhook_hmac` |
| Sign software and documents | **ML-DSA** (FIPS 204) or SLH-DSA (FIPS 205) for long-lived keys; Ed25519/ECDSA P-256 today; RFC 6979 nonces | reused or biased ECDSA nonces; keys in plain files on build servers | `sign_release_mldsa`, `ecdsa_nonce_reuse` |
| Hashing | **SHA-256/512, SHA-3** | MD5, SHA-1 | Hash & Password Lab; [case 7](CASE_STUDIES.md#7-shattered-the-first-sha-1-collision-2017) |
| Randomness | OS CSPRNG via the library | `rand()`, time-seeded or patched RNGs | [case 1](CASE_STUDIES.md#1-debian-openssl-predictable-random-numbers-20062008) |

Cross-cutting rules:

- **Use vetted libraries; don't implement algorithms yourself.** CryptoLab's [EXPERIMENTAL policy](adr/0006-experimental-labelling-policy.md)
  exists for exactly this reason.
- **Keys matter more than algorithms:** keep them in a KMS/HSM, rotate them, know who can use them, and have a
  revocation plan ([Heartbleed](CASE_STUDIES.md#5-heartbleed-2014), [ROCA](CASE_STUDIES.md#8-roca-factorable-rsa-keys-from-smart-cards-2017)).
- **Be crypto-agile:** keep an inventory of where you use which algorithm, and make algorithms configurable so a
  break ([Rainbow](CASE_STUDIES.md#9-rainbow-a-pqc-finalist-broken-in-a-weekend-2022),
  [SIKE](CASE_STUDIES.md#10-sike-a-pqc-candidate-broken-in-about-an-hour-2022)) is a configuration change, not a
  rewrite.

## 2. Sector checklists

Each checklist is a starting point. Tick what you have; the gaps are your roadmap. Open the CryptoLab **Threat Map**
for the matching target to see the attacks behind each item and their risk scores.

### Banks and fintech

Threat Map target: **Bank**.

- [ ] Customer and employee login uses **passkeys**; high-risk actions require step-up authentication.
- [ ] Payment approvals use **out-of-band verification and two-person rules** — a video call is not proof of
      identity ([Arup case](CASE_STUDIES.md#11-arup-deepfake-video-call-fraud-2024)).
- [ ] Customer records are encrypted with **AES-256-GCM** using envelope encryption; master keys live in an HSM
      (`aead_encrypt_record`).
- [ ] Inter-service and partner callbacks are authenticated with **HMAC** or mutual TLS, with replay protection
      (`webhook_hmac`).
- [ ] Bot and credential-stuffing defences: rate limiting, breached-password checks, device signals.
- [ ] TLS 1.3 everywhere; **hybrid PQ key exchange** enabled where the stack supports it; long-lived confidential data
      prioritised for PQ migration ("harvest now, decrypt later").
- [ ] Code-signing and firmware keys for cards/ATMs/apps are in HSMs and planned for **ML-DSA** (`sign_release_mldsa`).
- [ ] Cryptographic inventory exists and is reviewed yearly.

### E-commerce and payments

Threat Map target: **E-commerce**.

- [ ] Passwords stored with **Argon2id** + unique salts (`password_storage`); login protected against credential
      stuffing (rate limits, breached-password checks, passkeys offered).
- [ ] Payment-provider webhooks verified with **HMAC-SHA256**, timestamp window and constant-time comparison before
      acting on them (`webhook_hmac`).
- [ ] Card data handled only by the payment provider (tokenisation); nothing card-related in logs.
- [ ] Customer PII encrypted at rest with an AEAD; backups encrypted with separate keys (`aead_encrypt_record`).
- [ ] Admin and staff accounts use phishing-resistant MFA.
- [ ] Third-party scripts and dependencies are inventoried (SBOM) and updated.

### Healthcare

- [ ] Patient records encrypted at rest and in transit (**AES-256-GCM**, TLS 1.3); keys separated from data.
- [ ] Data with decades-long confidentiality needs (genomics, records of minors) is prioritised for **post-quantum**
      protection ([§ 4](#4-post-quantum-migration-plan)).
- [ ] Staff log in with passkeys or smart cards; shared accounts are removed.
- [ ] Medical-device firmware and software updates are **signed** and verified on the device (`sign_release_mldsa`).
- [ ] Offline, encrypted, tested backups against ransomware.

### Government, utilities and critical infrastructure

- [ ] Inventory of all public-key cryptography (VPNs, PKI, SCADA/OT protocols, smart cards) as the basis for PQ
      migration; follow NIST's FIPS 203/204/205 and national transition timelines.
- [ ] VPN and remote-access gateways use modern key exchange; legacy Diffie–Hellman groups and IKEv1 are retired
      ([Logjam](CASE_STUDIES.md#6-logjam-export-grade-diffiehellman-2015)).
- [ ] Hardware security modules and smart cards can be **tested and replaced** at scale if a key-generation flaw
      appears ([ROCA](CASE_STUDIES.md#8-roca-factorable-rsa-keys-from-smart-cards-2017)).
- [ ] Firmware for field devices is signed; long-lived roots of trust are planned for **ML-DSA or SLH-DSA**.
- [ ] Operators use phishing-resistant authentication; out-of-band verification for emergency or financial requests.

### Software vendors and SaaS

Threat Map targets: **E-commerce**, **Email**.

- [ ] Releases are **signed**, with an SBOM and build provenance; customers verify signatures with keys obtained
      out-of-band (`sign_release_mldsa`; CryptoLab's own [release process](RELEASING.md) is an example).
- [ ] Dependencies pinned and audited (lock files, `cargo deny`-style checks, Dependabot).
- [ ] Memory-safe languages for parsers and network code; fuzzing for every input format
      ([Heartbleed](CASE_STUDIES.md#5-heartbleed-2014)).
- [ ] Tenant data encrypted with per-tenant data keys under KMS master keys; nonces never reused
      (`nonce_reuse_attack`).
- [ ] Webhooks you send are HMAC-signed; webhooks you receive are verified (`webhook_hmac`).
- [ ] TLS endpoints offer hybrid PQ key exchange as your libraries and CDNs support it (`hybrid_key_exchange`).

### Small organisations and individuals

Threat Map targets: **Laptop**, **Phone**, **Email**.

- [ ] Use a password manager and **passkeys** wherever offered; turn on phishing-resistant MFA for email first.
- [ ] Full-disk encryption on laptops and phones; automatic updates on.
- [ ] Verify unusual payment or password-reset requests through a second channel — voices and faces can be faked.
- [ ] Back up important data offline or to an encrypted cloud backup.
- [ ] Download software only from official sources and check signatures or checksums when offered
      ([how CryptoLab does it](RELEASING.md#verifying-a-release)).

## 3. AI-accelerated threats → defences

| Threat | How AI changes it | Cryptographic / technical defence | In CryptoLab |
|---|---|---|---|
| Phishing and deepfakes | personalised lures, cloned voices and video at scale | passkeys (origin-bound, phishing-resistant), signed requests, out-of-band approval | Threat Map; [case 11](CASE_STUDIES.md#11-arup-deepfake-video-call-fraud-2024) |
| Credential stuffing | bots adapt to defences, solve simple challenges | Argon2id storage, breached-password checks, rate limits, passkeys | Hash & Password Lab; `password_storage` |
| Password cracking | models generate human-like guesses | slow, memory-hard hashing (Argon2id), long passphrases or passkeys | Hash & Password Lab crack-time estimates |
| Vulnerability discovery | faster discovery of bugs in parsers and crypto code | memory safety, fuzzing, patch speed, forward secrecy, key rotation | [SECURITY_MODEL.md](SECURITY_MODEL.md) |
| Signature scanning | automated scans for reused nonces or weak keys | deterministic nonces (RFC 6979), vetted libraries, key testing | `ecdsa_nonce_reuse` |
| Harvest now, decrypt later | (quantum, not AI) — but cheaper storage and analysis raise the value of recorded traffic | hybrid X25519 + ML-KEM TLS now; PQ signatures for long-lived keys | `hybrid_key_exchange`; Benchmark; Lattice Lab |

## 4. Post-quantum migration plan

1. **Inventory** every use of RSA, Diffie–Hellman and elliptic curves: TLS, VPNs, SSH, code signing, PKI, smart
   cards, stored encrypted data.
2. **Prioritise** data that must stay secret for many years and keys that live for many years (roots of trust,
   firmware signing).
3. **Key exchange first:** enable hybrid **X25519MLKEM768** in TLS as your libraries, load balancers and CDNs support
   it (`hybrid_key_exchange` explains the hybrid idea).
4. **Signatures next:** plan **ML-DSA** (FIPS 204) for general signing and **SLH-DSA** (FIPS 205) where conservative,
   hash-only assumptions matter; expect larger keys and signatures (`sign_release_mldsa`; Benchmark size charts).
5. **Stay agile:** prefer hybrids during the transition and keep algorithms configurable — new attacks on young
   designs do happen ([SIKE](CASE_STUDIES.md#10-sike-a-pqc-candidate-broken-in-about-an-hour-2022)).
6. **Track guidance:** NIST's PQC transition guidance (NIST IR 8547: deprecated after 2030, disallowed after 2035), and your sector's and country's
   timelines. See [primer § 12](CRYPTO_PRIMER.md#12-post-quantum-migration).

## 5. Runnable examples

Each example is a small, heavily commented program in
[`crates/cryptolab-core/examples/`](../crates/cryptolab-core/examples/), explained step by step in
[EXAMPLES.md](EXAMPLES.md). Run one with `cargo run -p cryptolab-core --example <name>` (add `--release` for speed).

| Example | Shows | Kind |
|---|---|---|
| [`aead_encrypt_record`](../crates/cryptolab-core/examples/aead_encrypt_record.rs) | encrypting a bank record with AES-256-GCM, associated data, envelope encryption | vetted |
| [`nonce_reuse_attack`](../crates/cryptolab-core/examples/nonce_reuse_attack.rs) | what goes wrong when an AES-GCM nonce repeats | real failure |
| [`password_storage`](../crates/cryptolab-core/examples/password_storage.rs) | storing and verifying passwords with Argon2id | vetted |
| [`webhook_hmac`](../crates/cryptolab-core/examples/webhook_hmac.rs) | verifying payment webhooks with HMAC-SHA256, timestamps, constant-time comparison | vetted |
| [`ecdsa_nonce_reuse`](../crates/cryptolab-core/examples/ecdsa_nonce_reuse.rs) | recovering a private key from two signatures with a repeated nonce (toy curve) | real failure, EXPERIMENTAL toy |
| [`hybrid_key_exchange`](../crates/cryptolab-core/examples/hybrid_key_exchange.rs) | combining X25519 and ML-KEM-768 into one session key | vetted building blocks, illustrative combiner |
| [`sign_release_mldsa`](../crates/cryptolab-core/examples/sign_release_mldsa.rs) | signing a release manifest and SBOM with ML-DSA-65 | vetted |

Related reading: [CASE_STUDIES.md](CASE_STUDIES.md) (what went wrong in the real world), [MISSION.md](MISSION.md) (why
this matters now), [CRYPTO_PRIMER.md](CRYPTO_PRIMER.md) (the concepts).
