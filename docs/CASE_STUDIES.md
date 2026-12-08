# Case studies: when real cryptography failed — and what fixed it

Every lab in CryptoLab connects to something that actually happened. This page tells thirteen short, sourced stories.
Each one has the same parts: **what happened**, **the lesson**, **try it in CryptoLab**, **the defence**, and
**sources**. They follow the [mission](MISSION.md): learn how real systems broke, so you can defend new ones.

The figures below come from the linked sources (checked December 2026). If you find an error, please open a
*Documentation improvement* issue with a source.

```mermaid
timeline
    title Real-world crypto failures and fixes (see CASE_STUDIES.md)
    2006-2008 : Debian OpenSSL predictable RNG (CVE-2008-0166)
    2010 : PS3 ECDSA nonce reuse (fail0verflow)
    2012 : LinkedIn unsalted SHA-1 password hashes
    2013 : Adobe passwords encrypted with 3DES-ECB
    2014 : Heartbleed (CVE-2014-0160)
    2015 : Logjam - export-grade 512-bit DH
    2017 : SHAttered SHA-1 collision : ROCA weak RSA keys (CVE-2017-15361)
    2019 : Gohr - neural network beats classical distinguisher on round-reduced Speck
    2022 : Rainbow broken in a weekend : SIKE broken in about an hour
    2024 : Arup USD 25.6M deepfake video-call fraud : NIST publishes FIPS 203/204/205 : Chrome ships hybrid Kyber/ML-KEM TLS by default
```

<sub>Source: [`diagrams/case-studies-timeline.mmd`](diagrams/case-studies-timeline.mmd) · Rendered: [`case-studies-timeline.svg`](diagrams/case-studies-timeline.svg)</sub>

| # | Case | Year | Failure type | CryptoLab lab |
|---|---|---|---|---|
| 1 | [Debian OpenSSL predictable RNG](#1-debian-openssl-predictable-random-numbers-20062008) | 2006–08 | randomness | Notebook, Number Theory |
| 2 | [PlayStation 3 ECDSA nonce reuse](#2-playstation-3-ecdsa-nonce-reuse-2010) | 2010 | implementation / randomness | EC Explorer, `ecdsa_nonce_reuse` example |
| 3 | [LinkedIn unsalted SHA-1](#3-linkedin-unsalted-sha-1-password-hashes-2012) | 2012 | password storage | Hash & Password Lab |
| 4 | [Adobe 3DES-ECB passwords](#4-adobe-passwords-encrypted-with-3des-in-ecb-mode-2013) | 2013 | password storage / modes | Hash & Password Lab, Cipher Sandbox |
| 5 | [Heartbleed](#5-heartbleed-2014) | 2014 | memory safety | Security model |
| 6 | [Logjam](#6-logjam-export-grade-diffiehellman-2015) | 2015 | weak parameters / downgrade | Number Theory (DH), Notebook `dlog` |
| 7 | [SHAttered](#7-shattered-the-first-sha-1-collision-2017) | 2017 | hash collisions | Hash & Password Lab (birthday) |
| 8 | [ROCA](#8-roca-factorable-rsa-keys-from-smart-cards-2017) | 2017 | key generation | Number Theory (RSA), Notebook `factor` |
| 9 | [Rainbow](#9-rainbow-a-pqc-finalist-broken-in-a-weekend-2022) | 2022 | open cryptanalysis | Emulator Break it, challenges |
| 10 | [SIKE](#10-sike-a-pqc-candidate-broken-in-about-an-hour-2022) | 2022 | open cryptanalysis | Emulator Break it |
| 11 | [Arup deepfake fraud](#11-arup-deepfake-video-call-fraud-2024) | 2024 | AI-accelerated social engineering | Threat Map |
| 12 | [PQC standards and hybrid TLS](#12-post-quantum-standards-and-hybrid-tls-ship-2024) | 2024 | the fix: open standardisation | Benchmark, Lattice Lab, `hybrid_key_exchange` example |
| 13 | [Gohr's neural distinguisher](#13-ai-finds-cipher-weaknesses-gohrs-neural-distinguisher-2019) | 2019 | AI-assisted cryptanalysis | Emulator AI attack |

---

## 1. Debian OpenSSL: predictable random numbers (2006–2008)

**What happened.** A Debian-specific change to OpenSSL made its random number generator predictable. Debian's
openssl packages from version 0.9.8c-1 up to (but not including) 0.9.8g-9 were affected, which made brute-force
guessing of cryptographic keys practical (CVE-2008-0166, published 13 May 2008). Debian's OpenSSH advisory said keys
generated with the broken versions must be considered untrustworthy even after patching, while keys generated before
September 2006 were not affected.

**Lesson.** Every key, nonce and salt is only as strong as the randomness behind it. A perfect algorithm with a
predictable key has no security at all. Such bugs are invisible in normal testing — everything still "works".

**Try it in CryptoLab.** In the Notebook, a key drawn from a tiny space is found by exhaustive search:
`table("modpow(5, x, 23)", 0, 21)` lists *all* possible public values of a toy DH group. Shrinking the key space to a
few tens of thousands is no different in principle.

**Defence.** Use the operating system's CSPRNG through vetted libraries (CryptoLab's Benchmark uses `getrandom`);
never patch cryptographic code to silence a warning without review; have a key-revocation and rotation plan.

**Sources.** [Tenable: CVE-2008-0166](https://www.tenable.com/cve/CVE-2008-0166) ·
[Debian DSA-1576 (OpenSSH), via LWN](https://lwn.net/Articles/282287/) ·
[Ubuntu bug 229964](https://bugs.launchpad.net/ubuntu/+source/openssl/+bug/229964)

## 2. PlayStation 3: ECDSA nonce reuse (2010)

**What happened.** On 29 December 2010, at the Chaos Communication Congress in Berlin, the fail0verflow team showed
that they had calculated Sony's private keys for signing PlayStation 3 software. Sony's ECDSA signatures reused the
same value where every signature needs a fresh secret nonce, and with two signatures that share a nonce, simple
algebra yields the private key.

**Lesson.** ECDSA's per-signature nonce `k` must be unique and secret. One repeat — or even a slightly biased RNG —
reveals the private key. The algorithm was fine; the implementation wasn't.

**Try it in CryptoLab.** Run `cargo run -p cryptolab-core --example ecdsa_nonce_reuse`, which recovers a toy key from
two signatures with a repeated nonce (EXPERIMENTAL) and then signs correctly with the vetted `p256` crate. The
Elliptic Curve Explorer shows the scalar multiplication `Q = k·G` involved.

**Defence.** Use deterministic nonces (RFC 6979) or a vetted library that handles them, such as Ed25519 or ML-DSA
implementations; scan published signatures for repeated `r` values.

**Sources.** [Slashdot: PlayStation 3 code signing cracked for good (29 Dec 2010)](https://games.slashdot.org/story/10/12/29/204253/playstation-3-code-signing-cracked-for-good) ·
[Schneier on Security: Sony PS3 security broken](https://www.schneier.com/blog/archives/2011/01/sony_ps3_securi.html)

## 3. LinkedIn: unsalted SHA-1 password hashes (2012)

**What happened.** In 2012 LinkedIn's passwords were stored as unsalted SHA-1 hashes, and hundreds of thousands were
quickly cracked after about 6.5 million hashes leaked. In 2016 a much larger set from the same breach appeared for
sale: about 117 million accounts with emails and password hashes; Motherboard reported that 90% of the passwords were
cracked within 72 hours. LinkedIn said it had been hashing *and salting* passwords for several years by then.

**Lesson.** A fast, unsalted hash is not password storage. Identical passwords give identical hashes, and GPUs try
billions of guesses per second. Cracked passwords then fuel credential-stuffing bots against other sites.

**Try it in CryptoLab.** Hash & Password Lab → **Password storage**: compare plain SHA-256, salted SHA-256, PBKDF2 and
Argon2id, and the estimated time to crack each.

**Defence.** Argon2id with a unique salt per user (RFC 9106; OWASP minimum m = 19 MiB, t = 2, p = 1), breached-password
checks, rate limiting, MFA — and ideally passkeys. See `cargo run -p cryptolab-core --example password_storage`.

**Sources.** [TechCrunch, 18 May 2016](https://techcrunch.com/2016/05/18/117-million-linkedin-emails-and-passwords-from-a-2012-hack-just-got-posted-online) ·
[Krebs on Security, 18 May 2016](https://krebsonsecurity.com/2016/05/as-scope-of-2012-breach-expands-linkedin-to-again-reset-passwords-for-some-users/) ·
["The cryptographic implications of the LinkedIn data breach" (arXiv:1703.06586)](https://arxiv.org/abs/1703.06586)

## 4. Adobe: passwords encrypted with 3DES in ECB mode (2013)

**What happened.** Adobe disclosed a breach on 3 October 2013. The stolen list held about 130 million users'
passwords, which had been **encrypted** with Triple DES rather than hashed. Researcher Jeremi Gosney reported that
Adobe used ECB mode with the same key for every password, so identical passwords produced identical ciphertexts — and
together with plaintext password hints, researchers reconstructed the most common passwords ("123456" for about
1.9 million accounts) without ever having the key.

**Lesson.** Two mistakes at once: reversible encryption instead of a one-way password hash, and ECB mode, which leaks
equality of blocks. Patterns in ciphertext are information.

**Try it in CryptoLab.** Hash & Password Lab (why passwords need slow, salted hashing) and the Cipher Sandbox, which
shows the toy cipher's ECB ciphertext and its byte statistics next to AES-256-GCM — with ECB, equal plaintext blocks
always give equal ciphertext blocks.

**Defence.** Store passwords with Argon2id; encrypt data with an AEAD such as AES-256-GCM with unique nonces (never
ECB). See the `aead_encrypt_record` example.

**Sources.** [CSO Online, 4 Nov 2013](https://www.csoonline.com/article/540070/network-security-adobe-confirms-stolen-passwords-were-encrypted-not-hashed.html) ·
[Schneier on Security: cryptographic blunders revealed by Adobe's password leak](https://www.schneier.com/blog/archives/2013/11/cryptographic_b.html) ·
[Have I Been Pwned: Adobe](https://haveibeenpwned.com/Breach/Adobe)

## 5. Heartbleed (2014)

**What happened.** A bug in OpenSSL's TLS/DTLS heartbeat extension (CVE-2014-0160; OpenSSL 1.0.1 through 1.0.1f and
1.0.2-beta) let a remote attacker read server memory in 64 KB chunks, repeatedly. That memory could contain private
keys, usernames and passwords. CISA advised upgrading to 1.0.1g, treating keys used with vulnerable versions as
compromised and regenerating them, and considering forward secrecy.

**Lesson.** Cryptography can be mathematically perfect and still leak through the code around it. A missing bounds
check in C exposed the very keys TLS protects.

**Try it in CryptoLab.** This is why CryptoLab forbids `unsafe` code and bounds-checks every memory access in its
emulator VM: try `ld r0, [r1 + 2000]` in the Emulator and you get a fault, not a leak. See
[SECURITY_MODEL.md](SECURITY_MODEL.md) and [ADR 0005](adr/0005-forbid-unsafe-code.md).

**Defence.** Memory-safe languages for parsers and protocol code, fuzzing, fast patching, forward secrecy (ephemeral
key exchange, as in TLS 1.3) so a stolen long-term key doesn't decrypt past traffic, and a key-rotation plan.

**Sources.** [CISA alert TA14-098A](https://www.cisa.gov/ncas/alerts/TA14-098A) ·
[NVD: CVE-2014-0160](https://nvd.nist.gov/vuln/detail/CVE-2014-0160) ·
[Cloudflare: can you get private SSL keys using Heartbleed?](https://blog.cloudflare.com/answering-the-critical-question-can-you-get-private-ssl-keys-using-heartbleed/)

## 6. Logjam: export-grade Diffie–Hellman (2015)

**What happened.** Researchers showed that a man-in-the-middle could downgrade TLS connections to 512-bit
"export-grade" Diffie–Hellman. About 8.4% of the top one million domains were initially vulnerable. Because the
expensive first step of the number field sieve depends only on the prime, and many servers shared the same primes,
one precomputation could break many connections. The authors estimated that a nation-state could break the most
common 1024-bit prime, enabling passive eavesdropping on about 18% of top HTTPS domains, 26% of SSH servers and 66%
of IPsec VPN (IKEv1) servers.

**Lesson.** Discrete-log security depends on group size, and legacy options in a protocol are attack surface. Shared
parameters concentrate risk.

**Try it in CryptoLab.** Number Theory Lab → *Diffie–Hellman*, where Eve breaks a toy group; in the Notebook,
`dlog(5, 8, 23)` recovers a secret exponent instantly, and `dlog` refuses primes ≥ 2⁴⁴ because the work grows with √p.

**Defence.** Disable export suites, use ≥ 2048-bit groups or — better — elliptic-curve (X25519) key exchange, and add
ML-KEM for post-quantum protection.

**Sources.** [weakdh.org](https://weakdh.org/) ·
[weakdh.org: the Logjam attack](https://weakdh.org/logjam.html) ·
[Cloudflare: Logjam explained](https://blog.cloudflare.com/logjam-the-latest-tls-vulnerability-explained)

## 7. SHAttered: the first SHA-1 collision (2017)

**What happened.** On 23 February 2017, researchers from CWI Amsterdam and Google announced the first practical SHA-1
collision: two different PDF files with the same SHA-1 hash. It took about nine quintillion (9,223,372,036,854,775,808)
SHA-1 computations — more than 100,000 times faster than a brute-force birthday attack. They urged moving to SHA-256
or SHA-3.

**Lesson.** Hash functions age. A 160-bit hash offers at most 80-bit collision resistance even in theory, and
cryptanalysis pushed SHA-1 well below that. Collisions let attackers forge certificates, signatures and documents.

**Try it in CryptoLab.** Hash & Password Lab → **Collisions (birthday)**: find collisions in a SHA-256 truncated to
`n` bits and watch the effort grow as `2^(n/2)`.

**Defence.** Use SHA-256/SHA-512 or SHA-3; plan for hash agility in protocols and file formats.

**Sources.** [Google Security Blog, 23 Feb 2017](https://security.googleblog.com/2017/02/announcing-first-sha1-collision.html) ·
[EFF: cryptographers demonstrate collision in SHA-1](https://www.eff.org/deeplinks/2017/02/cryptographers-demonstrate-collision-popular-sha-1-algorithm)

## 8. ROCA: factorable RSA keys from smart cards (2017)

**What happened.** RSA key generation in an Infineon chip library produced primes with a special structure that makes
factoring practical (CVE-2017-15361). It affected FIPS 140-2 and Common Criteria EAL 5+ certified devices dating back
to at least 2012 — smart cards, TPMs, security tokens and national ID cards. Researchers estimated a 2048-bit key
could be factored in about 140.8 CPU-years (roughly $20,000–$40,000 of cloud computing), and confirmed about 760,000
affected keys, with possibly far more. It was disclosed to Infineon on 1 February 2017 and published on 16 October
2017.

**Lesson.** RSA's security assumes the primes are *random*. Clever key-generation shortcuts can destroy that, and
certifications did not catch it. Public scrutiny of the algorithm wasn't enough; the implementation was closed.

**Try it in CryptoLab.** Number Theory Lab → *RSA* (key generation step by step) and Notebook `factor(n)`:
small or structured primes factor quickly; random large ones don't.

**Defence.** Keys from vetted, openly reviewed generators; the ability to test keys (ROCA detection tools) and
replace hardware keys at scale; a migration plan away from RSA towards ML-KEM/ML-DSA.

**Sources.** [CRoCS, Masaryk University: ROCA](https://crocs.fi.muni.cz/public/papers/rsa_ccs17) ·
[NVD: CVE-2017-15361](https://nvd.nist.gov/vuln/detail/CVE-2017-15361) ·
[CERT-EU advisory 2017-023](https://www.cert.europa.eu/publications/security-advisories/2017-023/)

## 9. Rainbow: a PQC finalist broken in a weekend (2022)

**What happened.** Rainbow, a multivariate signature scheme and finalist in NIST's post-quantum competition, was
attacked by Ward Beullens (IBM Research Zurich). His paper "Breaking Rainbow Takes a Weekend on a Laptop" recovered
the secret key for the level-1 parameters of the round-2 submission in about 53 hours on average on a standard laptop.

**Lesson.** This is the open process **working**: a design that survived years of review was publicly broken
*before* it became a standard. Nobody can declare a new design secure; it earns trust only by surviving attacks.

**Try it in CryptoLab.** Algorithm Emulator → **Attack**: the Linear-only SPN looks complex, yet 65 chosen plaintexts
recover it completely. Then try the "Unbreakable (by this attack)" challenge — and remember that surviving *one*
attack proves little.

**Defence.** Deploy only standardised, extensively analysed algorithms (ML-DSA, SLH-DSA) through vetted libraries;
keep crypto-agility so a broken algorithm can be swapped out.

**Sources.** [Beullens, IACR ePrint 2022/214](https://eprint.iacr.org/2022/214)

## 10. SIKE: a PQC candidate broken in about an hour (2022)

**What happened.** SIKE, an isogeny-based key encapsulation scheme that NIST had advanced to an additional round of
evaluation, was broken by Wouter Castryck and Thomas Decru (KU Leuven). Their key-recovery attack on the underlying
SIDH used a single core of a 2013 Intel Xeon: Microsoft's challenge parameters fell in about 4 and 6 minutes, and the
SIKEp434 parameters (aimed at NIST security level 1) in about 62 minutes.

**Lesson.** Even mathematically sophisticated designs, backed by large companies and years of study, can fall to a
new idea — here, Ernst Kani's "glue-and-split" theorem from a different area of mathematics. Hybrid deployments (classical + post-quantum)
hedge exactly this risk.

**Try it in CryptoLab.** The Emulator's design → test bench → Break-it loop, and the Lattice Lab's noise-free LWE
attack, which shows how one missing ingredient turns a "hard" problem into Gaussian elimination.

**Defence.** Hybrid key exchange (X25519 + ML-KEM) so that a break in either component alone doesn't expose traffic;
follow NIST and IETF guidance rather than individual candidates.

**Sources.** [Castryck & Decru, IACR ePrint 2022/975](https://eprint.iacr.org/2022/975) ·
[The Register, 3 Aug 2022](https://www.theregister.com/2022/08/03/nist_quantum_resistant_crypto_cracked) ·
[Schneier on Security: SIKE broken](https://www.schneier.com/blog/archives/2022/08/sike-broken.html)

## 11. Arup: deepfake video-call fraud (2024)

**What happened.** An employee in the Hong Kong office of the engineering firm Arup joined a video call with what
appeared to be the company's CFO and other colleagues — all deepfakes. Over about a week he made 15 transfers
totalling HK$200 million (about US$25.6 million) to the fraudsters, realising the scam only after checking with the
UK head office. CNN first reported the case in May 2024, and Arup confirmed that fake voices and images were used.

**Lesson.** AI makes impersonation cheap. "I saw and heard them" is no longer authentication. The fix is not better
eyes but cryptographic and procedural verification.

**Try it in CryptoLab.** Threat Map → *Bank* and *Email* targets: AI-driven phishing and deepfake attacks, their
risk scores, and the defences that counter them.

**Defence.** Out-of-band verification and multi-person approval for payments; phishing-resistant authentication
(passkeys/FIDO2); signed requests in payment workflows (see the `webhook_hmac` example); training that assumes
voices and faces can be faked.

**Sources.** [Fortune, 17 May 2024](https://fortune.com/europe/2024/05/17/arup-deepfake-fraud-scam-victim-hong-kong-25-million-cfo/) ·
[South China Morning Post](https://scmp.com/news/hong-kong/law-and-crime/article/3263151/uk-multinational-arup-confirmed-victim-hk200-million-deepfake-scam-used-digital-version-cfo-dupe) ·
[CFO Dive](https://www.cfodive.com/news/scammers-siphon-25m-from-engineering-firm-arup-via-ai-deepfake-cfo/716501/)

## 12. Post-quantum standards and hybrid TLS ship (2024)

**What happened.** On 13 August 2024 NIST published its first three finalised post-quantum standards — FIPS 203
(ML-KEM, from CRYSTALS-Kyber), FIPS 204 (ML-DSA, from CRYSTALS-Dilithium) and FIPS 205 (SLH-DSA, from SPHINCS+) —
after evaluating 82 algorithms from 25 countries, and encouraged administrators to start integrating them now. On
the web, Chrome had enabled hybrid X25519 + Kyber768 key exchange for all desktop clients by May 2024, and Chrome 131
switched to the standardised hybrid ML-KEM768 + X25519.

**Lesson.** This is the happy ending of the open pipeline: public competition, public breaks (cases 9 and 10),
standards, then deployment — first as **hybrids**, so security holds if either the classical or the post-quantum part
survives.

**Try it in CryptoLab.** Algorithm Benchmark (ML-KEM and ML-DSA next to RSA and X25519), Lattice Lab (the LWE problem
underneath), and `cargo run -p cryptolab-core --example hybrid_key_exchange`.

**Defence.** Inventory your RSA/ECC use, enable hybrid PQ TLS where your stack supports it, protect long-lived data
first ("harvest now, decrypt later"), and plan ML-DSA/SLH-DSA for long-lived signatures (see `sign_release_mldsa`).

**Sources.** [NIST news, 13 Aug 2024](https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards) ·
[NIST CSRC: PQC standards](https://csrc.nist.gov/Projects/post-quantum-cryptography/pqc-standards) ·
[Google Security Blog: a new path for Kyber on the web (Sep 2024)](https://security.googleblog.com/2024/09/a-new-path-for-kyber-on-web.html)

## 13. AI finds cipher weaknesses: Gohr's neural distinguisher (2019)

**What happened.** Aron Gohr's paper "Improving Attacks on Round-Reduced Speck32/64 using Deep Learning" (published
by the IACR at CRYPTO 2019) trained deep residual neural networks to tell apart ciphertext pairs of round-reduced
Speck32/64 — an ARX cipher — that came from plaintexts with a fixed difference, from random pairs. The networks
distinguished **9-round** Speck32/64 in a simple low-data, chosen-plaintext setting. Combined with a Bayesian-
optimisation-style key search, they reduced the remaining security of **11-round** Speck32/64 to roughly **38 bits**,
and achieved a mean key rank about five times lower than an analogous classical distinguisher that uses the full
difference distribution table. Full Speck32/64 has 22 rounds, so the full cipher was not broken.

**Lesson.** Machine learning can find statistical structure in cipher outputs that hand-made analysis misses — an
example of **AI-assisted cryptanalysis**. It works on *reduced-round* versions, which is exactly why real designs keep
a large **security margin** of extra rounds. It also gives designers a new kind of test.

**Try it in CryptoLab.** Algorithm Emulator → the **AI attack**, a machine-learning distinguisher inspired by Gohr's
approach (see [EMULATOR.md § 17](EMULATOR.md#17-ai-attack-machine-learning-distinguisher)). Run it on the Toy Feistel
with `ROUNDS` set to 2 and then 8, and on the Speck64/128 template.

**Defence.** Use full-round, vetted standards with conservative parameters (AES-256, ChaCha20, SHA-3, ML-KEM); when
evaluating new designs, include ML-based distinguishers alongside differential and linear analysis — and still require
years of open cryptanalysis.

**Sources.** [Gohr, IACR ePrint 2019/037](https://eprint.iacr.org/2019/037) ·
[deep_speck code (GitHub)](https://github.com/agohr/deep_speck)

---

## Patterns across the cases

| Pattern | Cases | What to do |
|---|---|---|
| Bad randomness or nonces | 1, 2 | OS CSPRNG via vetted libraries; deterministic nonces (RFC 6979); never reuse an AEAD nonce |
| Wrong primitive for the job | 3, 4 | Argon2id for passwords; AEAD (AES-256-GCM) for data; never ECB |
| Implementation, not math | 2, 5, 8 | memory-safe code, open review, fuzzing, key rotation plans |
| Parameters too small / legacy options | 6, 7 | remove legacy suites; SHA-256/SHA-3; ≥ 128-bit security |
| New designs fail in public | 9, 10 | only deploy standards; hybrids; crypto-agility |
| AI-accelerated social engineering | 11 | phishing-resistant auth, out-of-band verification, signed workflows |
| AI-assisted cryptanalysis | 13 | full-round vetted standards with security margin; test new designs with ML distinguishers too |

Next: turn these lessons into checklists in the [Defender playbook](DEFENDER_PLAYBOOK.md) and exact parameters in
[Best practices](BEST_PRACTICES.md).
