# Cryptography primer

A beginner-friendly tour of the ideas behind every CryptoLab tab. Each section is short, explains one idea, names the
real-world standard where there is one, and ends with a **Try it in CryptoLab** pointer. No prior cryptography is
assumed; school algebra is enough. Unfamiliar words are in the [glossary](GLOSSARY.md).

> [!IMPORTANT]
> The golden rule of practical cryptography: **don't invent your own, and don't implement standard algorithms
> yourself for real use.** CryptoLab lets you build toys precisely so you can see why. Real systems use vetted
> standards from well-reviewed libraries: AES-256-GCM, SHA-3 / SHA-2, X25519, ML-KEM, ML-DSA, SLH-DSA, and Argon2id
> for passwords.

## Contents

1. [What cryptography is for](#1-what-cryptography-is-for)
2. [Modular arithmetic](#2-modular-arithmetic)
3. [Primes and factoring](#3-primes-and-factoring)
4. [RSA](#4-rsa)
5. [Diffie–Hellman and the discrete logarithm](#5-diffiehellman-and-the-discrete-logarithm)
6. [Hash functions](#6-hash-functions)
7. [Symmetric block ciphers (SPN, Feistel, ARX)](#7-symmetric-block-ciphers-spn-feistel-arx)
8. [Avalanche and statistical tests](#8-avalanche-and-statistical-tests)
9. [Symmetric vs asymmetric, and hybrid encryption](#9-symmetric-vs-asymmetric-and-hybrid-encryption)
10. [Elliptic curves](#10-elliptic-curves)
11. [Lattices and Learning With Errors](#11-lattices-and-learning-with-errors)
12. [Post-quantum migration](#12-post-quantum-migration)
13. [Password hashing](#13-password-hashing)
14. [Passkeys](#14-passkeys)
15. [Threat modelling](#15-threat-modelling)
16. [Standards cited](#16-standards-cited)

| Tab | Sections |
|---|---|
| Number Theory Lab | [2](#2-modular-arithmetic), [3](#3-primes-and-factoring), [4](#4-rsa), [5](#5-diffiehellman-and-the-discrete-logarithm) |
| Notebook | [2](#2-modular-arithmetic)–[5](#5-diffiehellman-and-the-discrete-logarithm) (and the [Notebook reference](NOTEBOOK.md)) |
| Cipher Sandbox | [7](#7-symmetric-block-ciphers-spn-feistel-arx), [8](#8-avalanche-and-statistical-tests) |
| Algorithm Emulator | [7](#7-symmetric-block-ciphers-spn-feistel-arx), [8](#8-avalanche-and-statistical-tests) (and the [Emulator reference](EMULATOR.md)) |
| Hash & Password Lab | [6](#6-hash-functions), [13](#13-password-hashing) |
| Algorithm Benchmark | [9](#9-symmetric-vs-asymmetric-and-hybrid-encryption), [12](#12-post-quantum-migration) |
| Elliptic Curve Explorer | [10](#10-elliptic-curves) |
| Lattice Lab | [11](#11-lattices-and-learning-with-errors), [12](#12-post-quantum-migration) |
| Threat Map | [14](#14-passkeys), [15](#15-threat-modelling) |

## 1. What cryptography is for

Cryptography protects information against someone who is actively trying to read or change it. It provides:

- **Confidentiality** — only the intended recipient can read a message (encryption).
- **Integrity** — any change to the message is detected (hashes, MACs, authenticated encryption).
- **Authenticity** — you know who sent it (MACs, digital signatures).
- **Non-repudiation** — the sender can't later deny it (digital signatures).

**Kerckhoffs's principle:** a system must stay secure even if the attacker knows *everything except the key*. That is
why algorithms are published and studied for years, and why "nobody knows how my cipher works" is not security.

**Security level.** "128-bit security" means the best known attack needs about 2¹²⁸ operations — far beyond all
computers on Earth running for the age of the universe. Modern systems aim for at least 128 bits.

## 2. Modular arithmetic

Clock arithmetic: `a mod m` is the remainder after dividing by `m`, so `15 mod 12 = 3`. Numbers "wrap around" at
`m`. Addition, subtraction and multiplication all work modulo `m`; division becomes multiplication by a **modular
inverse**: `x` is the inverse of `a` mod `m` if `a·x ≡ 1 (mod m)`. It exists exactly when `gcd(a, m) = 1`, and the
**extended Euclidean algorithm** finds it.

**Modular exponentiation** `bᵉ mod m` is fast even for 2048-bit numbers thanks to **square-and-multiply**: read the
exponent's bits, square at every step, multiply when the bit is 1 — about `2·log₂(e)` multiplications instead of `e`.

The **Chinese Remainder Theorem (CRT)** says that if you know `x mod 3`, `x mod 5` and `x mod 7`, you know `x mod 105`.
RSA uses it to decrypt about 4× faster.

**Try it in CryptoLab:** Number Theory Lab → *gcd* (Euclid's step table), *modular inverse*, *modpow* (the
square-and-multiply trace). In the Notebook: `egcd(240, 46)`, `modinv(17, 3120)`, `modpow(5, 117, 19)`,
`crt([2, 3, 2], [3, 5, 7])`.

## 3. Primes and factoring

A prime has no divisors except 1 and itself. Two facts make primes the backbone of classical public-key crypto:

- **Testing** whether a 1024-bit number is prime is *easy*. The **Miller–Rabin** test picks random bases and checks a
  property every prime has; a composite number fails for at least 3/4 of bases, so 40 rounds leave an error chance
  below 2⁻⁸⁰. (The simpler Fermat test is fooled by *Carmichael numbers* such as 561.)
- **Factoring** the product of two large primes is *hard*. Methods like Pollard's rho work for small factors; the best
  general algorithm (the number field sieve) still needs on the order of 2¹¹² work for a 2048-bit RSA modulus.

Euler's totient **φ(n)** counts the numbers below `n` that are coprime to `n`. For `n = p·q`, `φ(n) = (p−1)(q−1)` —
easy if you know `p` and `q`, hard if you don't. That asymmetry is RSA's trapdoor.

**Try it in CryptoLab:** Number Theory Lab → *primes* (Miller–Rabin rounds, factoring). Notebook: `isprime(561)`,
`factor(360)`, `phi(36)`, `nextprime(10^20)`, and watch `factor` give up on large semiprimes.

## 4. RSA

RSA (Rivest–Shamir–Adleman, 1977) in five lines:

1. pick two large primes `p`, `q` and compute `n = p·q`;
2. compute `φ(n) = (p−1)(q−1)`;
3. choose a public exponent `e` (usually 65537) with `gcd(e, φ(n)) = 1`;
4. compute the private exponent `d = e⁻¹ mod φ(n)`;
5. encrypt `c = mᵉ mod n`; decrypt `m = cᵈ mod n`. Signing is the reverse: `s = mᵈ mod n`, verify `sᵉ mod n = m`.

It works because of Euler's theorem: `m^(e·d) ≡ m (mod n)`. Anyone can encrypt with `(n, e)`; only the holder of `d`
— equivalently, of the factors of `n` — can decrypt.

**Textbook RSA is insecure.** Without padding it is deterministic (the same message always gives the same
ciphertext) and malleable (`c·2ᵉ` decrypts to `2m`). Real RSA uses **RSA-OAEP** for encryption and **RSA-PSS** for
signatures (PKCS #1 v2.2, RFC 8017) with `n` of at least 2048 bits (≈ 112-bit security) or 3072 bits (≈ 128-bit). RSA
is also broken by a large quantum computer (see [§ 12](#12-post-quantum-migration)).

**Try it in CryptoLab:** Number Theory Lab → *RSA* (keygen, encrypt, decrypt, CRT decryption, sign/verify, step by
step — EXPERIMENTAL). Notebook: the [RSA worked example](NOTEBOOK.md#textbook-rsa-by-hand-experimental) and `rsa(64)`.
Benchmark: real RSA-2048/3072 OAEP and PSS.

## 5. Diffie–Hellman and the discrete logarithm

Diffie–Hellman (1976) lets two people agree on a shared secret over a public channel:

1. public parameters: a prime `p` and a generator `g`;
2. Alice picks secret `a`, sends `A = gᵃ mod p`; Bob picks secret `b`, sends `B = gᵇ mod p`;
3. both compute the same secret: `Bᵃ = Aᵇ = g^(ab) mod p`.

An eavesdropper sees `p, g, A, B`. To get the secret she must solve the **discrete logarithm problem**: find `a` from
`gᵃ mod p`. For a toy `p = 23` that's instant; for a 2048-bit (or larger) prime with a proper group it's infeasible
with classical computers. Algorithms like **baby-step giant-step** need about √p steps, which is why toy groups fall
and real ones don't.

Plain DH does not authenticate anyone: an active attacker in the middle can run one exchange with each side. Real
protocols (TLS 1.3, RFC 8446) sign the exchange. Today the exchange itself usually uses elliptic curves (**X25519**,
RFC 7748) and, increasingly, a post-quantum KEM alongside it.

**Try it in CryptoLab:** Number Theory Lab → *Diffie–Hellman* (with Eve's brute-force attack) and *dlog*. Notebook:
`dlog(5, 8, 23)`, `primroot(23)`. Architecture docs: the [DH sequence diagram](ARCHITECTURE.md#4b-diffiehellman-with-an-eavesdropper--experimental).

## 6. Hash functions

A cryptographic hash function maps any input to a fixed-size **digest** (for SHA-256, 256 bits) such that:

- **Preimage resistance** — given a digest, you can't find an input that produces it.
- **Second-preimage resistance** — given an input, you can't find a different one with the same digest.
- **Collision resistance** — you can't find *any* two inputs with the same digest.

Because of the **birthday paradox**, collisions in an `n`-bit hash appear after about `2^(n/2)` random tries, so a
256-bit hash gives 128-bit collision resistance. A good hash also shows the **avalanche effect**: changing one input
bit flips about half the output bits.

Current standards: **SHA-256/SHA-512** (SHA-2, FIPS 180-4) and **SHA3-256/SHA3-512** (FIPS 202). MD5 and SHA-1 are
broken for collisions and must not be used for signatures or certificates. Hashes are building blocks for MACs
(**HMAC**, RFC 2104), key derivation (**HKDF**, RFC 5869), signatures and password hashing — but a plain fast hash is
*not* a password hash (see [§ 13](#13-password-hashing)).

**Try it in CryptoLab:** Hash & Password Lab → flip one input bit (avalanche), find collisions in a deliberately short
toy hash (birthday search, EXPERIMENTAL). Benchmark: SHA-256 vs SHA3-256 speed.

## 7. Symmetric block ciphers (SPN, Feistel, ARX)

A **block cipher** encrypts a fixed-size block (AES: 128 bits) under a secret key; the same key decrypts. Good ciphers
combine two ingredients that Claude Shannon named in 1949:

- **Confusion** — the relationship between key and ciphertext is complicated (non-linear parts such as S-boxes,
  modular addition, multiplication).
- **Diffusion** — each input bit influences many output bits (permutations, rotations, linear mixing).

One round is weak; many rounds with different **round keys** (from a **key schedule**) become strong. Three classic
designs:

| Design | Idea | Examples |
|---|---|---|
| **SPN** (substitution–permutation network) | each round: XOR round key → S-boxes → bit permutation/linear mix. Decryption needs inverse S-boxes. | AES (FIPS 197), PRESENT (ISO/IEC 29192-2) |
| **Feistel network** | split block into halves `L, R`; each round `L ← L ⊕ F(R, k)`, swap. Decryption = same rounds in reverse; `F` need not be invertible. | DES (withdrawn), Camellia, XTEA |
| **ARX** | only **A**dd mod 2ⁿ, **R**otate, **X**OR — fast in software, naturally constant-time | ChaCha20 (RFC 8439, a stream cipher), Speck |

A block cipher alone only encrypts one block. To encrypt messages you need a **mode of operation**, and in practice an
**AEAD** (authenticated encryption with associated data) such as **AES-256-GCM** (NIST SP 800-38D) or
**ChaCha20-Poly1305** (RFC 8439), which also detects tampering. Never reuse a nonce with the same GCM key, and never
use ECB mode for real data.

**Try it in CryptoLab:** Cipher Sandbox → build an SPN from layers, compare a linear S-box with PRESENT's
(EXPERIMENTAL). Algorithm Emulator → the Toy Feistel, Toy SPN, Speck and XTEA templates
([walkthrough](EMULATOR.md#11-worked-example-toy-feistel-line-by-line)). Benchmark: real AES-256-GCM.

## 8. Avalanche and statistical tests

How do designers spot a bad cipher quickly? Some classic sanity checks, all in CryptoLab:

- **Avalanche effect:** flip one plaintext (or key) bit; about 50% of ciphertext bits should flip. The distribution of
  "bits changed" should look like a Binomial(n, ½) bell curve.
- **Strict avalanche criterion (SAC, Webster & Tavares 1985):** *each* output bit should flip with probability ½ when
  *any single* input bit flips — shown as an avalanche heat-map.
- **Linearity:** if `E(a) ⊕ E(b) ⊕ E(c) = E(a ⊕ b ⊕ c)` always holds, the cipher is affine and falls to linear
  algebra with a handful of known plaintexts.
- **S-box metrics:** the difference distribution table (DDT) and linear approximation table (LAT) measure resistance to
  differential and linear cryptanalysis; *nonlinearity* summarises the LAT.
- **Randomness tests** (NIST SP 800-22): monobit, runs, block-frequency and chi-square tests on a keystream; each gives
  a p-value, and p ≥ 0.01 passes.

**Passing these tests is necessary, not sufficient.** They catch gross mistakes. Real ciphers resist differential,
linear, algebraic, related-key and many other attacks — something only years of public cryptanalysis can establish.

**Try it in CryptoLab:** Cipher Sandbox (avalanche per round, DDT/LAT, NIST-style tests) and the Emulator test bench
(formulas in [EMULATOR.md § 10](EMULATOR.md#10-test-bench)).

## 9. Symmetric vs asymmetric, and hybrid encryption

```mermaid
flowchart LR
    subgraph SYM["Symmetric (one shared secret key)"]
        direction LR
        p1["plaintext"] --> e1["encrypt<br/>AES-256-GCM"] --> c1["ciphertext"] --> d1["decrypt<br/>AES-256-GCM"] --> p1b["plaintext"]
        k1(["same key K"]) -.-> e1
        k1 -.-> d1
    end
    subgraph ASYM["Asymmetric (key pair)"]
        direction LR
        p2["plaintext / shared secret"] --> e2["encrypt or encapsulate<br/>RSA-OAEP, ML-KEM"] --> c2["ciphertext"] --> d2["decrypt or decapsulate"] --> p2b["plaintext / shared secret"]
        pk(["public key - anyone"]) -.-> e2
        sk(["private key - owner only"]) -.-> d2
    end
```

<sub>Source: [`diagrams/symmetric-vs-asymmetric.mmd`](diagrams/symmetric-vs-asymmetric.mmd) · Rendered: [`symmetric-vs-asymmetric.svg`](diagrams/symmetric-vs-asymmetric.svg)</sub>

| | Symmetric | Asymmetric (public-key) |
|---|---|---|
| Keys | one shared secret | public key + private key |
| Speed | very fast (GB/s with AES hardware) | slow (thousands of operations/s) |
| Key size for 128-bit security | 128–256 bits | RSA 3072 bits; X25519 32 bytes; ML-KEM-768 1184-byte public key |
| Problem it solves | bulk encryption, MACs | key exchange, digital signatures, no pre-shared secret |
| Examples | AES-256-GCM, ChaCha20-Poly1305, HMAC | RSA, X25519, ECDSA, ML-KEM, ML-DSA, SLH-DSA |

Real protocols combine both — **hybrid encryption**: public-key crypto agrees on a fresh symmetric key, which then
encrypts the data.

```mermaid
sequenceDiagram
    participant A as Alice
    participant B as Bob
    Note over A,B: Hybrid encryption: asymmetric crypto agrees a key, symmetric crypto moves the data
    B->>A: Bob's public key (X25519 and/or ML-KEM encapsulation key)
    A->>A: key agreement / encapsulation gives shared secret ss
    A->>A: k = HKDF(ss) - derive a symmetric key
    A->>B: KEM ciphertext or ephemeral public key
    B->>B: same ss with Bob's private key, same k = HKDF(ss)
    A->>B: AES-256-GCM(k, message) - fast, authenticated
    Note over A,B: TLS 1.3, Signal, SSH and age all follow this pattern
```

<sub>Source: [`diagrams/hybrid-encryption.mmd`](diagrams/hybrid-encryption.mmd) · Rendered: [`hybrid-encryption.svg`](diagrams/hybrid-encryption.svg)</sub>

TLS 1.3 is the everyday example; its post-quantum hybrid key exchange is drawn in
[ARCHITECTURE.md § 5](ARCHITECTURE.md#5-the-real-world-counterpart-hybrid-post-quantum-tls).

**Try it in CryptoLab:** Algorithm Benchmark → compare AES-256-GCM throughput with RSA, X25519 and ML-KEM operation
times, and the key/ciphertext/signature size charts.

## 10. Elliptic curves

An elliptic curve is the set of points `(x, y)` with `y² = x³ + a·x + b`, plus a "point at infinity". Points can be
**added**: draw a line through `P` and `Q`, it meets the curve at a third point; reflect it over the x-axis to get
`P + Q` (the *chord-and-tangent* rule). Over a finite field `F_p` the same formulas give a finite group — that's the
version cryptography uses. **Hasse's theorem** bounds its size: `|#E − (p + 1)| ≤ 2√p`.

**Scalar multiplication** `Q = k·G` (adding `G` to itself `k` times, done fast by **double-and-add**) is easy;
recovering `k` from `Q` and `G` — the **elliptic-curve discrete log problem** — is hard. So `k` is a private key and
`Q` the public key. Because the best attacks are generic (≈ √n steps), a 256-bit curve gives about 128-bit security
with far smaller keys than RSA.

Standard curves: **P-256** (NIST SP 800-186; ECDSA in FIPS 186-5) and **Curve25519** — **X25519** key exchange and
**Ed25519** signatures (RFC 7748, RFC 8032). Like RSA and DH, elliptic-curve crypto is broken by a large quantum
computer.

**Try it in CryptoLab:** Elliptic Curve Explorer → real-number curves (drag `P` and `Q`), the point set of
`y² = x³ + 2x + 2` over F₁₇, multiples of `P`, toy ECDH (EXPERIMENTAL), and the real P-256/Curve25519 parameters.
Benchmark: real P-256 ECDSA and X25519.

## 11. Lattices and Learning With Errors

A **lattice** is every integer combination of some basis vectors — a regular grid of points, possibly skewed. The
same lattice has many bases: a *good* basis (short, nearly orthogonal vectors) and *bad* ones (long, skinny). Finding
the closest lattice point to a target (**CVP**) or the shortest non-zero vector (**SVP**) is easy in 2D with a good
basis — and believed to be hard in hundreds of dimensions, even for quantum computers. Basis reduction (Gauss in 2D,
LLL in general) improves a basis, but in high dimension it can't get good enough.

**Learning With Errors (LWE, Regev 2005):** given many noisy linear equations `b = A·s + e (mod q)` with small random
errors `e`, find the secret `s`. Without the noise, Gaussian elimination solves it instantly; with noise it's as hard as
worst-case lattice problems. Encryption hides a bit by adding `q/2` (or not) on top of fresh noise; decryption checks
whether the result is closer to 0 or to `q/2`. Too much noise causes decryption errors, too little breaks security —
parameter choice is a balancing act.

**ML-KEM** (formerly Kyber) and **ML-DSA** (formerly Dilithium) use *Module*-LWE, a structured variant that keeps keys
to about a kilobyte.

**Try it in CryptoLab:** Lattice Lab → good vs bad bases, Gauss reduction, Babai rounding vs exact CVP, toy Regev LWE
with noise histograms and error-rate curves, the noise-free elimination attack (EXPERIMENTAL), and the real ML-KEM
parameter table.

## 12. Post-quantum migration

A large, fault-tolerant quantum computer running **Shor's algorithm** would break RSA, finite-field Diffie–Hellman and
elliptic-curve cryptography completely. **Grover's algorithm** only gives a square-root speed-up for brute force, so
symmetric ciphers and hashes survive with large enough parameters (AES-256 and SHA-256/384 are the conservative
choices). Nobody knows when such a machine will exist, but **"harvest now, decrypt later"** — recording encrypted
traffic today to decrypt it in the future — makes the migration urgent for long-lived secrets.

In August 2024 NIST published the first post-quantum standards:

| Standard | Algorithm | Type | Based on | Notes |
|---|---|---|---|---|
| **FIPS 203** | **ML-KEM** (512 / 768 / 1024) | key encapsulation (KEM) | Module-LWE lattices | replaces RSA/ECDH key exchange; ML-KEM-768: 1184-byte public key, 1088-byte ciphertext |
| **FIPS 204** | **ML-DSA** (44 / 65 / 87) | digital signature | Module-LWE/SIS lattices | general-purpose signatures; ML-DSA-65 signature ≈ 3.3 KB |
| **FIPS 205** | **SLH-DSA** (SPHINCS+) | digital signature | hash functions only | very conservative security assumption; small keys, large/slow signatures (≈ 7.8 KB for SLH-DSA-128s) |

Further algorithms are in progress (for example FN-DSA, based on Falcon, and HQC as a second, code-based KEM).

**How migration is happening:**

- **Hybrid key exchange first.** TLS 1.3 deployments combine X25519 with ML-KEM-768 (the `X25519MLKEM768` group), so
  the connection is safe as long as *either* algorithm holds. Major browsers and CDNs already use it by default.
- **Crypto-agility.** Inventory where you use RSA/ECC, make algorithms configurable, and plan for larger keys and
  signatures.
- **Timelines.** NIST's transition guidance (NIST IR 8547, finalised in 2026) deprecates quantum-vulnerable public-key
  algorithms after 2030 and disallows them after 2035; government programmes such as the NSA's CNSA 2.0 set similar
  or earlier dates.
- **Signatures last longer.** Firmware and documents signed today may need to be verifiable for decades; SLH-DSA's
  conservative assumptions make it attractive there.

**Try it in CryptoLab:** Algorithm Benchmark → ML-KEM-512/768/1024 and ML-DSA-44/65/87 next to RSA, P-256 and
X25519, plus the classical-vs-quantum security table. Lattice Lab → the problem underneath. Threat Map → "harvest now,
decrypt later".

## 13. Password hashing

Servers should never store passwords, only a **password hash** to compare against. A plain fast hash such as SHA-256
is the wrong tool:

| Storage | Problem |
|---|---|
| `SHA-256(password)` | identical passwords give identical hashes; precomputed **rainbow tables** crack common passwords instantly; GPUs try billions per second |
| `SHA-256(salt ‖ password)` | a random per-user **salt** defeats precomputation, but each guess is still almost free |
| **PBKDF2**-HMAC-SHA256 (NIST SP 800-132) | many iterations (OWASP suggests 600,000) make each guess slow, but GPUs parallelise it well |
| **Argon2id** (RFC 9106) | slow **and memory-hard**: each guess needs lots of RAM, so GPUs/ASICs gain little. **Recommended.** |

Argon2 won the Password Hashing Competition (2015); **Argon2id** is the variant to use. OWASP's minimum
configuration is 19 MiB of memory, 2 iterations, parallelism 1; RFC 9106 recommends more where the hardware allows.
The stored value is a self-describing PHC string such as `$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`.

Hashing only slows attackers down; the best defence against password attacks is not to rely on passwords alone — use
multi-factor authentication or, better, passkeys.

**Try it in CryptoLab:** Hash & Password Lab → store the same password four ways, see each timed on your machine,
estimate crack times for different attackers, and verify a login against an Argon2id hash.

## 14. Passkeys

A **passkey** replaces a password with a public-key key pair, using the FIDO2 standards **WebAuthn** (W3C) and
**CTAP** (FIDO Alliance):

1. At registration your device creates a key pair *for that website only* and sends the public key to the server.
2. At login the server sends a random challenge; your device asks you to unlock it (fingerprint, face, PIN) and signs
   the challenge with the private key.
3. The server verifies the signature with the stored public key.

The private key never leaves the device (or your password manager's synced, end-to-end-encrypted vault), there is no
shared secret on the server to steal, and the browser binds each credential to the real website's origin, so a
look-alike phishing site can't use it. That makes passkeys **phishing-resistant**, unlike passwords and SMS or
one-time codes.

**Try it in CryptoLab:** Threat Map → see how passkeys/FIDO2 counter phishing, credential stuffing and AI-driven
social engineering for the bank and e-mail targets.

## 15. Threat modelling

Good cryptography is only one layer. **Threat modelling** asks: *what are we protecting, from whom, how could it go
wrong, and what will we do about it?* A simple method:

1. List the **assets** (customer data, keys, availability).
2. List the **attacks** that apply, and score each by **likelihood × impact** (a 5 × 5 risk matrix).
3. Pick **defenses** that cut the highest risks first; note what risk remains.

Frameworks such as **STRIDE** (spoofing, tampering, repudiation, information disclosure, denial of service, elevation
of privilege) and **MITRE ATT&CK** (a catalogue of real attacker techniques) help you not to forget categories.
CryptoLab's own threat model, written this way, is in [SECURITY_MODEL.md](SECURITY_MODEL.md).

**Try it in CryptoLab:** Threat Map → pick a target (bank, e-commerce, laptop, phone, e-mail), explore its attacks on
the risk matrix, and read the prioritised defense plan.

## 16. Standards cited

| Standard | Topic |
|---|---|
| FIPS 180-4 | SHA-2 (SHA-256, SHA-512) |
| FIPS 186-5 | Digital Signature Standard (RSA, ECDSA, EdDSA) |
| FIPS 197 | AES |
| FIPS 202 | SHA-3 |
| FIPS 203 / 204 / 205 | ML-KEM / ML-DSA / SLH-DSA (post-quantum) |
| NIST SP 800-22 Rev. 1a | statistical tests for random number generators |
| NIST SP 800-38D | GCM mode |
| NIST SP 800-132 | password-based key derivation (PBKDF2) |
| NIST SP 800-186 | recommended elliptic curves (incl. P-256, Curve25519) |
| NIST IR 8547 | transition to post-quantum cryptography |
| RFC 2104 | HMAC |
| RFC 5869 | HKDF |
| RFC 7748 | X25519 / X448 |
| RFC 8017 | PKCS #1 v2.2: RSA-OAEP, RSA-PSS |
| RFC 8032 | Ed25519 / Ed448 |
| RFC 8439 | ChaCha20-Poly1305 |
| RFC 8446 | TLS 1.3 |
| RFC 9106 | Argon2 |
| ISO/IEC 29192-2 | lightweight block ciphers (PRESENT) |
| W3C WebAuthn, FIDO CTAP 2 | passkeys |

Next: [BEST_PRACTICES.md](BEST_PRACTICES.md) for how to do it right with exact parameters, the [glossary](GLOSSARY.md), the [user guide](USER_GUIDE.md) for hands-on exercises, the
[case studies](CASE_STUDIES.md) of real failures, the [defender playbook](DEFENDER_PLAYBOOK.md), and the [FAQ](FAQ.md).
