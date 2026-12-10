# Best practices: how it should work

This is the "how it *should* work" companion to CryptoLab. The labs show how cryptography works and how it breaks;
this page gives **current, concrete practices with exact parameters** for real systems. Each section has
**✔ Do** / **✖ Don't** lists, a short **why**, the matching **runnable example** in
[`crates/cryptolab-core/examples/`](../crates/cryptolab-core/examples/) (walkthroughs in [EXAMPLES.md](EXAMPLES.md)),
the **CryptoLab tab** where you can see the idea, and **sources**.

> [!IMPORTANT]
> Parameters were checked against the primary sources linked in each section in December 2026. Standards change, so
> check the sources again before you rely on a number. This is educational guidance, not professional advice or a
> compliance checklist. And the golden rule still applies: **use vetted libraries — never your own algorithms or
> implementations** for real data. Anything you design in CryptoLab is EXPERIMENTAL until it has survived years of
> open cryptanalysis ([MISSION.md](MISSION.md)).

## Contents

1. [Password storage](#1-password-storage)
2. [Randomness and keys](#2-randomness-and-keys)
3. [Symmetric encryption](#3-symmetric-encryption)
4. [Hashing and MACs](#4-hashing-and-macs)
5. [Signatures and software supply chain](#5-signatures-and-software-supply-chain)
6. [Key exchange and TLS](#6-key-exchange-and-tls)
7. [Tokens and sessions](#7-tokens-and-sessions)
8. [Post-quantum migration](#8-post-quantum-migration)
9. [Defending against AI and AI agents](#9-defending-against-ai-and-ai-agents)
10. [Quick reference](#10-quick-reference)

---

## 1. Password storage

**Example:** [`password_storage`](../crates/cryptolab-core/examples/password_storage.rs) ·
**Tab:** Hash & Password Lab → *Password storage* ·
**Case studies:** [LinkedIn](CASE_STUDIES.md#3-linkedin-unsalted-sha-1-password-hashes-2012),
[Adobe](CASE_STUDIES.md#4-adobe-passwords-encrypted-with-3des-in-ecb-mode-2013)

### Algorithm choice, in order of preference (OWASP Password Storage Cheat Sheet)

| Choice | Parameters (minimums) | Notes |
|---|---|---|
| **1. Argon2id** | `m = 19456 KiB (19 MiB), t = 2, p = 1` — or an equivalent trade-off: `m = 47104 (46 MiB), t = 1`; `m = 12288, t = 3`; `m = 9216, t = 4`; `m = 7168, t = 5` (all `p = 1`) | memory-hard; the default choice. RFC 9106's own recommendations are stronger where hardware allows: `t = 1, p = 4, m = 2 GiB`, or `t = 3, p = 4, m = 64 MiB`, with a 128-bit salt and 256-bit tag |
| **2. scrypt** | `N = 2^17 (128 MiB), r = 8, p = 1` (or `2^16, 8, 2`; `2^15, 8, 3`; …) | when Argon2id isn't available |
| **3. bcrypt** | work factor ≥ 10 (as high as your servers allow) | legacy systems only; inputs are limited to **72 bytes** — enforce that limit |
| **4. PBKDF2** | HMAC-SHA256: **600,000** iterations; HMAC-SHA512: 220,000 | when FIPS-140 validated algorithms are required (NIST SP 800-132) |

### ✔ Do

- Generate a **unique random salt per password** (≥ 128 bits; NIST requires at least 32). Good libraries do this.
- Store the result as a **PHC string**, which records algorithm, version, parameters, salt and hash:
  `$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>` — so parameters can be raised later.
- Add a **pepper**: a keyed step (e.g. HMAC-SHA256) with a secret kept **outside the database**, ideally in an HSM or
  KMS. NIST SP 800-63B-4 says verifiers SHOULD do this and SHALL store the key separately. Note: rotating a pepper
  requires password resets (or keeping old peppers), so plan for it.
- **Rehash on login:** when a user logs in successfully and the stored parameters (or algorithm) are weaker than your
  current policy, compute a new hash and replace the old one. Hashes of long-inactive users can be expired.
- Follow **NIST SP 800-63B-4** for the password rules themselves:
  - minimum **15 characters** if the password is the only factor, **8** if it's part of MFA;
  - allow at least **64 characters**, all printable ASCII, spaces and Unicode (each code point counts as one character);
  - check every new password against a **blocklist** of common, expected and breached passwords;
  - allow **password managers, autofill and paste**;
  - limit consecutive failed attempts per account to **at most 100** (rate limiting / throttling).
- Prefer **passkeys** (or at least phishing-resistant MFA) so passwords matter less ([§ 9](#9-defending-against-ai-and-ai-agents)).
- Use the library's **verify** function, which compares in constant time.

### ✖ Don't

- ✖ Store plaintext, **reversibly encrypted** passwords, or fast hashes (MD5, SHA-1, SHA-256 alone — even salted).
- ✖ Impose **composition rules** (must contain a digit and a symbol …), **periodic forced changes**, password
  **hints** or **security questions** — SP 800-63B-4 forbids them (SHALL NOT). Force a change only on evidence of
  compromise.
- ✖ Truncate passwords silently (except bcrypt's documented 72-byte limit, which you should reject explicitly).
- ✖ Reveal whether the account or the password was wrong.
- ✖ Reuse one salt for all users or derive salts from the username.

### Why

An attacker who steals the database guesses passwords offline as fast as hardware allows. A fast hash lets a GPU try
billions of guesses per second; a salt stops precomputed tables but not guessing; a **slow, memory-hard** function
makes every guess cost time *and* RAM, which GPUs and ASICs have little of per core. A pepper in an HSM means a
database-only leak can't be cracked at all.

### Flow

```mermaid
sequenceDiagram
    participant U as User
    participant S as Server
    participant K as KMS / HSM (pepper key)
    participant D as User database
    Note over U,D: Registration
    U->>S: email + new password (TLS 1.3)
    S->>S: check length (≥ 15 single-factor) and breached-password blocklist
    S->>K: HMAC(pepper, password)
    K-->>S: peppered password
    S->>S: Argon2id(peppered, fresh 16-byte salt) → PHC string
    S->>D: store $argon2id$v=19$m=19456,t=2,p=1$salt$hash
    Note over U,D: Login
    U->>S: email + password
    S->>S: rate limit per account and per IP
    S->>D: load PHC string
    S->>K: HMAC(pepper, password)
    S->>S: Argon2id verify (constant-time compare)
    alt wrong password
        S-->>U: generic "invalid email or password", count failure
    else correct
        opt stored parameters weaker than current policy
            S->>S: re-hash with current parameters
            S->>D: replace PHC string (rehash-on-login)
        end
        S-->>U: new session (fresh random ID, Secure HttpOnly cookie), offer passkey
    end
```

<sub>Source: [`diagrams/password-flow.mmd`](diagrams/password-flow.mmd) · Rendered: [`password-flow.svg`](diagrams/password-flow.svg)</sub>

```text
function login(email, password):
    if rate_limited(email, client_ip): return error("try again later")
    user = db.find(email)                          # may be None
    phc  = user ? user.phc : DUMMY_PHC             # verify anyway: same timing for unknown users
    peppered = kms.hmac_sha256(PEPPER_KEY_ID, password)
    ok = argon2id_verify(phc, peppered)            # library, constant time
    if not ok or user is None:
        record_failure(email, client_ip)           # ≤ 100 consecutive failures, then disable/step-up
        return error("invalid email or password")  # never say which part was wrong
    if params_of(phc) < CURRENT_POLICY:            # e.g. m=19456,t=2,p=1
        db.update(user.id, argon2id_hash(peppered, new_salt(16), CURRENT_POLICY))
    reset_failures(email)
    return new_session(user)                       # fresh 128-bit random ID (§ 7)
```

**Sources:** [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) ·
[NIST SP 800-63B-4, authenticators](https://pages.nist.gov/800-63-4/sp800-63b/authenticators) ·
[RFC 9106 (Argon2), § 4](https://www.rfc-editor.org/rfc/rfc9106.html)

## 2. Randomness and keys

**Example:** [`aead_encrypt_record`](../crates/cryptolab-core/examples/aead_encrypt_record.rs) (envelope encryption) ·
**Case study:** [Debian OpenSSL](CASE_STUDIES.md#1-debian-openssl-predictable-random-numbers-20062008)

### ✔ Do

- Get all keys, nonces, salts and tokens from the **operating system's CSPRNG** (`getrandom` / `rand::rngs::SysRng`,
  `/dev/urandom`, `BCryptGenRandom`), normally through your crypto library. (NIST SP 800-90A/B/C define the
  underlying DRBGs and entropy sources.)
- Use these key sizes: **256-bit** symmetric keys (AES-256, ChaCha20); **X25519 / P-256** or larger for classical
  public keys; **RSA ≥ 3072** for anything new that must stay classical; **ML-KEM-768 / ML-DSA-65** or stronger for
  post-quantum.
- Keep long-term keys in a **KMS or HSM**; applications get *permission to use* a key, not the key itself.
- Use **envelope encryption**: data is encrypted with a per-record or per-tenant *data key*; the data key is stored
  only wrapped by a *master key* in the KMS. Rotating the master key re-wraps data keys without touching the data.
- **Rotate** keys on a schedule and immediately on suspicion; keep a written revocation/rotation runbook.
- Separate keys by purpose (encryption vs MAC vs signing) and by environment (dev/test/prod).

### ✖ Don't

- ✖ `rand()`, `Math.random()`, `random.random()`, time- or PID-seeded generators, or "add more entropy" patches.
- ✖ Keys in source code, config files, container images, logs or chat.
- ✖ Derive keys from passwords with a fast hash — use Argon2id/PBKDF2 as a KDF, or HKDF (RFC 5869) for high-entropy
  input.

### Why

Every guarantee rests on the attacker not being able to predict the key. A perfect cipher with a guessable key is
worthless, and such bugs pass every functional test ([case 1](CASE_STUDIES.md#1-debian-openssl-predictable-random-numbers-20062008)).

## 3. Symmetric encryption

**Examples:** [`aead_encrypt_record`](../crates/cryptolab-core/examples/aead_encrypt_record.rs),
[`nonce_reuse_attack`](../crates/cryptolab-core/examples/nonce_reuse_attack.rs) ·
**Tabs:** Cipher Sandbox, Algorithm Emulator, Benchmark

### ✔ Do

- Use an **AEAD**: **AES-256-GCM** (NIST SP 800-38D) or **ChaCha20-Poly1305** (RFC 8439). Use AES-GCM-SIV
  (RFC 8452) if you can't guarantee unique nonces.
- Never repeat a **(key, nonce)** pair. With GCM's 96-bit nonces:
  - **counter nonces** (as TLS does) are safest, if the counter can never reset;
  - with **random nonces**, SP 800-38D requires rekeying after **2^32 encryptions** under one key.
- Put context into the **associated data** (record id, tenant id, version) so a ciphertext copied elsewhere fails to
  decrypt.
- Treat a failed tag check as an error and **release no plaintext**.
- Use a high-level API (libsodium, Tink, AWS Encryption SDK, RustCrypto AEAD traits, HPKE / RFC 9180 for public-key
  encryption) rather than assembling primitives.

### ✖ Don't

- ✖ ECB mode (equal blocks leak — [Adobe](CASE_STUDIES.md#4-adobe-passwords-encrypted-with-3des-in-ecb-mode-2013)),
  unauthenticated CBC/CTR, "encrypt-and-MAC" home-made combinations.
- ✖ Fixed, hard-coded, user-supplied or reset-on-restart nonces.
- ✖ Home-made ciphers or modes — including anything designed in CryptoLab.

### Why

A repeated GCM nonce reuses the keystream (`C1 ⊕ C2 = P1 ⊕ P2`) and leaks the authentication key, enabling forgeries.
AEAD gives confidentiality *and* integrity in one vetted construction.

**Sources:** [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) ·
[AWS: how KMS handles symmetric encryption bounds](https://aws.amazon.com/blogs/security/how-aws-kms-and-aws-encryption-sdk-overcome-symmetric-encryption-bounds) ·
[RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) · [RFC 8452](https://www.rfc-editor.org/rfc/rfc8452)

## 4. Hashing and MACs

**Example:** [`webhook_hmac`](../crates/cryptolab-core/examples/webhook_hmac.rs) ·
**Tab:** Hash & Password Lab · **Case study:** [SHAttered](CASE_STUDIES.md#7-shattered-the-first-sha-1-collision-2017)

### ✔ Do

- Hash with **SHA-256/SHA-512** (FIPS 180-4), **SHA-3** (FIPS 202), or BLAKE2 (RFC 7693) where FIPS isn't required.
- Authenticate messages with **HMAC-SHA256** (RFC 2104) or KMAC, over a canonical byte string that includes a
  **timestamp** or nonce for replay protection.
- Compare MACs, tokens and hashes of secrets in **constant time** (e.g. `subtle`, `hmac::Mac::verify_slice`,
  `crypto.timingSafeEqual`, `hmac.compare_digest`).
- Verify **before** parsing or acting on the message.

### ✖ Don't

- ✖ MD5 or SHA-1 for anything security-relevant.
- ✖ `SHA-256(secret ‖ message)` as a MAC — SHA-2 is vulnerable to **length extension**, so an attacker can append data
  and compute a valid tag. HMAC (and SHA-3) don't have this problem.
- ✖ `==` on secret byte strings (early-exit comparison leaks timing).
- ✖ A plain hash for passwords ([§ 1](#1-password-storage)).

## 5. Signatures and software supply chain

**Examples:** [`sign_release_mldsa`](../crates/cryptolab-core/examples/sign_release_mldsa.rs),
[`ecdsa_nonce_reuse`](../crates/cryptolab-core/examples/ecdsa_nonce_reuse.rs) ·
**Tabs:** Elliptic Curve Explorer, Benchmark ·
**Case studies:** [PS3](CASE_STUDIES.md#2-playstation-3-ecdsa-nonce-reuse-2010), [ROCA](CASE_STUDIES.md#8-roca-factorable-rsa-keys-from-smart-cards-2017)

### ✔ Do

- Classical: **Ed25519** (RFC 8032), or **ECDSA P-256** with **deterministic nonces (RFC 6979)** or a library that
  handles nonces for you. RSA: **RSA-PSS** with ≥ 3072-bit keys.
- Post-quantum: **ML-DSA** (FIPS 204) for general signing; **SLH-DSA** (FIPS 205) where conservative, hash-based
  assumptions matter (e.g. long-lived roots of trust).
- **Verify before use**, with a public key obtained out-of-band (pinned in the installer, a transparency log, a
  certificate) — never a key downloaded next to the artifact.
- Sign releases and ship an **SBOM** and **build-provenance attestations** (SLSA, Sigstore / GitHub attestations).
  CryptoLab's own [release process](RELEASING.md) does this.
- Keep signing keys in an HSM/KMS or use keyless signing (Sigstore) tied to CI identity.

### ✖ Don't

- ✖ Reuse or bias ECDSA nonces — one repeat reveals the private key.
- ✖ Publish only a checksum on the same server as the file.
- ✖ Textbook RSA signatures (no padding).

## 6. Key exchange and TLS

**Example:** [`hybrid_key_exchange`](../crates/cryptolab-core/examples/hybrid_key_exchange.rs) ·
**Tabs:** Number Theory (Diffie–Hellman), Elliptic Curves, Lattice Lab, Benchmark ·
**Case studies:** [Logjam](CASE_STUDIES.md#6-logjam-export-grade-diffiehellman-2015),
[PQC standards](CASE_STUDIES.md#12-post-quantum-standards-and-hybrid-tls-ship-2024)

### ✔ Do

- **TLS 1.3** (RFC 8446) wherever possible; TLS 1.2 only with ECDHE + AEAD suites while legacy clients need it.
- Enable the hybrid **`X25519MLKEM768`** group (X25519 + ML-KEM-768, specified in the IETF draft
  `draft-ietf-tls-ecdhe-mlkem`; codepoint 0x11EC) where your TLS library, load balancer and CDN support it — it
  protects against "harvest now, decrypt later" and stays secure if either component holds.
- Use **HSTS** (RFC 6797) so browsers never fall back to HTTP.
- Use **mutual TLS** or signed tokens between services; authenticate every key exchange (certificates/signatures).
- For public-key encryption of messages, use **HPKE** (RFC 9180) rather than a home-made scheme.

### ✖ Don't

- ✖ SSL 3.0, TLS 1.0/1.1, export suites, static RSA key transport, finite-field DH below 2048 bits.
- ✖ Hard-pin leaf certificates in apps without a backup pin and a rotation plan — pinning mistakes cause outages; prefer
  Certificate Transparency monitoring and, if you pin, pin CA/intermediate public keys with backups.
- ✖ Unauthenticated Diffie–Hellman (a man in the middle simply runs two exchanges).

**Sources:** [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) ·
[draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/html/draft-ietf-tls-ecdhe-mlkem-03) ·
[RFC 9180 (HPKE)](https://www.rfc-editor.org/rfc/rfc9180) · [RFC 6797 (HSTS)](https://www.rfc-editor.org/rfc/rfc6797)

## 7. Tokens and sessions

**Example:** [`webhook_hmac`](../crates/cryptolab-core/examples/webhook_hmac.rs) (signed, time-limited messages)

### ✔ Do

- Session IDs from a CSPRNG with **≥ 64 bits of entropy** (OWASP minimum); generate **128 bits** if you build your
  own.
- Cookies: **`Secure`, `HttpOnly`, `SameSite=Strict`** (or `Lax`), and the **`__Host-`** name prefix.
- **Regenerate the session ID** on login and every privilege change; destroy the old one.
- Enforce **idle and absolute timeouts** on the server (OWASP examples: 2–5 min idle for high-value apps, 15–30 min
  for low-risk ones; absolute e.g. 4–8 h for an office app).
- JWTs (follow **RFC 8725**, the JWT Best Current Practices): pin the expected algorithm per key, validate `iss`,
  `aud`, `exp`, keep access tokens **short-lived**, and bind them to the client with **DPoP** (RFC 9449) or mTLS
  where possible.

### ✖ Don't

- ✖ Accept `alg: none`, or let the token header choose the algorithm (**algorithm confusion**, e.g. treating an RSA
  public key as an HMAC secret).
- ✖ Put secrets or personal data in unencrypted JWT payloads (they are only base64).
- ✖ Long-lived bearer tokens in `localStorage`, URLs or logs.

**Sources:** [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) ·
[RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html) · [RFC 9449 (DPoP)](https://www.rfc-editor.org/rfc/rfc9449)

## 8. Post-quantum migration

**Examples:** [`hybrid_key_exchange`](../crates/cryptolab-core/examples/hybrid_key_exchange.rs),
[`sign_release_mldsa`](../crates/cryptolab-core/examples/sign_release_mldsa.rs) ·
**Tabs:** Benchmark, Lattice Lab · **Background:** [primer § 12](CRYPTO_PRIMER.md#12-post-quantum-migration)

### ✔ Do

1. **Inventory** all public-key cryptography (TLS, VPN, SSH, PKI, code signing, smart cards, stored ciphertext) —
   a cryptographic bill of materials.
2. **Prioritise "harvest now, decrypt later"**: data that must stay confidential for years, then long-lived signing
   keys and roots of trust.
3. **Hybrid key exchange first** (`X25519MLKEM768`), then **ML-DSA / SLH-DSA** signatures.
4. Build **crypto-agility**: algorithms configurable, protocols negotiable, larger keys and signatures budgeted
   (ML-DSA-65 signatures are about 3.3 KB).
5. Track timelines. **NIST IR 8547** sets the transition: quantum-vulnerable public-key cryptography (RSA- and
   elliptic-curve-based key establishment and signatures) is **deprecated after 2030 and disallowed after 2035**
   under NIST standards; "deprecated" means it may still be used at the data owner's risk. Some sectors and
   governments set earlier dates (for example US federal requirements under OMB M-26-15).

### ✖ Don't

- ✖ Wait for a quantum computer to appear before starting — inventories and migrations take years.
- ✖ Deploy non-standardised PQ candidates in production (see [Rainbow](CASE_STUDIES.md#9-rainbow-a-pqc-finalist-broken-in-a-weekend-2022)
  and [SIKE](CASE_STUDIES.md#10-sike-a-pqc-candidate-broken-in-about-an-hour-2022)).

**Sources:** [NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) ·
[Help Net Security on the final IR 8547 (Oct 2026)](https://www.helpnetsecurity.com/2026/10/28/nist-post-quantum-cryptography-migration-roadmap/) ·
[NIST PQC standards](https://csrc.nist.gov/Projects/post-quantum-cryptography/pqc-standards)

## 9. Defending against AI and AI agents

This is the core of CryptoLab's [mission](MISSION.md). AI lowers the cost of attacks that used to need skill and
time. The defences that hold up are the ones that don't depend on a human spotting a fake: **cryptographic proof of
origin, possession and authority**. Items marked *(evolving)* are areas where standards are still being written.

### 9.1 AI phishing, voice cloning and deepfakes

**Tab:** Threat Map (Bank, Email) · **Case study:** [Arup](CASE_STUDIES.md#11-arup-deepfake-video-call-fraud-2024)

- ✔ **Phishing-resistant authentication: passkeys and FIDO2 security keys (WebAuthn).** The browser binds
  the credential to the real site's origin, so a perfect fake site gets nothing usable.
- ✔ **Out-of-band verification over pre-agreed channels** for payments, password resets and access requests: call
  back on a number from your directory (never one from the message), use pre-agreed code words, require two people
  for high-value transfers.
- ✔ **Signed requests** in business workflows (e.g. payment instructions authenticated with keys, not with voices).
- ✔ **Content provenance (C2PA Content Credentials)** to check where media came from *(evolving)*. Know the limits: the C2PA
  FAQ notes that manifests can be separated from the asset and metadata removed, so a *missing* credential proves
  nothing; and a valid credential attests to origin and integrity (who signed it, and that it wasn't altered) — not
  that the content is true.
- ✖ Don't treat a voice, a face on video, or a writing style as proof of identity.

### 9.2 Bots and credential stuffing

**Example:** [`password_storage`](../crates/cryptolab-core/examples/password_storage.rs) · **Tab:** Hash & Password Lab

- ✔ Rate limiting per account, IP and device; ≤ 100 consecutive failures (SP 800-63B-4); breached-password checks.
- ✔ **Device-bound credentials** (passkeys) and **proof-of-possession tokens** — DPoP (RFC 9449) or mTLS-bound tokens —
  so stolen tokens can't be replayed from another machine.
- ✔ Risk scoring (new device, impossible travel, velocity) with step-up authentication.
- ✖ Don't rely on CAPTCHAs alone; modern bots and AI solve many of them.

### 9.3 AI agents acting for users *(evolving)*

When an AI agent can read mail, browse, call APIs or move money on someone's behalf, it becomes a high-value target:
anyone who can put text in front of it (a web page, an email, a document) can try to instruct it.

- ✔ **Least privilege:** give each agent only the tools and scopes its task needs (OWASP lists *excessive agency* as
  a top LLM risk).
- ✔ **Scoped, short-lived credentials** issued per task (OAuth scopes, token exchange, DPoP-bound tokens); never the
  user's password or long-lived API keys.
- ✔ **Human approval for high-risk actions** — payments, deletions, sending messages, changing permissions — showing
  exactly what will happen.
- ✔ **Signed, attributable tool calls and tamper-evident audit logs** (who/which agent, on whose behalf, which
  inputs), so actions can be reviewed and rolled back.
- ✔ **Prompt-injection defences** (OWASP's #1 LLM risk): treat retrieved content as **data, never instructions**;
  allow-list tools, domains and recipients; validate and encode outputs before they reach other systems; keep
  secrets out of the model's context.
- ✔ **Agent identity:** authenticate agents as workloads (mTLS, workload identity such as SPIFFE-style IDs) separately
  from the users they act for *(evolving — standards for agent identity and delegation are still being developed)*.
- ✖ Don't let an agent act on instructions found in content it processes, or grant it standing access to everything.

### 9.4 AI-assisted cryptanalysis

Machine learning has already found weaknesses in reduced-round ciphers faster than classical methods: Aron Gohr's
neural distinguisher for round-reduced Speck32/64 (CRYPTO 2019) beat a classical distinguisher built from the full
difference distribution table ([case study](CASE_STUDIES.md#13-ai-finds-cipher-weaknesses-gohrs-neural-distinguisher-2019)).

- ✔ Use **vetted standards with conservative parameters and a large security margin** (AES-256, ML-KEM-768/1024,
  SHA-3, full-round designs). Their margins exist precisely so that better attacks — including AI-assisted ones —
  don't break them.
- ✔ When you design something new, **test it with AI-style attacks too**: CryptoLab's Emulator runs a
  machine-learning distinguisher against your cipher ([EMULATOR.md](EMULATOR.md#17-ai-attack-machine-learning-distinguisher)).
  Beating it is necessary, never sufficient.
- ✖ Don't trust a design because "no AI found anything" — absence of a found attack is not proof of security. New
  designs earn trust only through years of open cryptanalysis.

**Sources:** [OWASP Top 10 for LLM Applications 2025 (overview)](https://www.hackerone.com/blog/owasp-top-10-llms-2025-how-genai-risks-are-evolving) ·
[RFC 9449 (DPoP)](https://www.rfc-editor.org/rfc/rfc9449) · [C2PA FAQ](https://www.c2pa.org/faq) ·
[Gohr, IACR ePrint 2019/037](https://eprint.iacr.org/2019/037)

## 10. Quick reference

| Task | Use | Parameters / notes |
|---|---|---|
| Password storage | Argon2id | m = 19 MiB, t = 2, p = 1 minimum; unique salt; pepper in KMS; rehash on login |
| Password rules | NIST SP 800-63B-4 | ≥ 15 chars single-factor (≥ 8 with MFA); allow ≥ 64; no composition rules; blocklist; ≤ 100 failed attempts |
| Data encryption | AES-256-GCM / ChaCha20-Poly1305 | unique nonces; ≤ 2^32 random-nonce messages per key; AAD for context |
| Randomness | OS CSPRNG | via your library; never `rand()` |
| Hash | SHA-256/512, SHA-3 | not MD5/SHA-1 |
| MAC | HMAC-SHA256 | constant-time verify; timestamps |
| Signatures | Ed25519, ECDSA P-256 (RFC 6979), ML-DSA, SLH-DSA | verify with out-of-band keys |
| Key exchange | TLS 1.3 + X25519MLKEM768 | HSTS; authenticate peers |
| Sessions | CSPRNG IDs ≥ 64 bits (128 recommended) | Secure, HttpOnly, SameSite, `__Host-`; regenerate on login |
| Tokens | short-lived, audience-bound, DPoP/mTLS-bound | RFC 8725: no `alg: none`, pinned algorithms |
| Login | passkeys | phishing-resistant; out-of-band checks for high-risk actions |
| AI agents | least privilege, scoped short-lived credentials, human approval, audit logs | treat retrieved content as data |
| PQ migration | inventory → hybrid KEX → PQ signatures | NIST IR 8547: deprecated after 2030, disallowed after 2035 |

See also: [DEFENDER_PLAYBOOK.md](DEFENDER_PLAYBOOK.md) (sector checklists), [CASE_STUDIES.md](CASE_STUDIES.md),
[CRYPTO_PRIMER.md](CRYPTO_PRIMER.md).
