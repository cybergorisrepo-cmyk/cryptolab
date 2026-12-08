# Security Policy

## CryptoLab is an educational tool

CryptoLab exists to **teach and explore** cryptography. Many things in it are insecure **on purpose** so you can see
how they work and how they break:

- textbook RSA (no padding, small keys), small Diffie–Hellman groups, toy LWE, small-field elliptic curves;
- ciphers you design yourself in the Cipher Sandbox;
- number-theory code that is not constant-time.

All of these are labeled **EXPERIMENTAL — educational only, not for production.** **Do not use CryptoLab's toy code to
protect real data.** For real protection, use standardized, vetted algorithms from well-reviewed libraries:
AES-256-GCM, SHA-3, X25519, ML-KEM, ML-DSA, SLH-DSA.

Because of this, the following are **not** vulnerabilities:

- "Textbook RSA / toy DH / my custom cipher in the sandbox is breakable." — That is the lesson.
- Timing side channels in the educational number-theory code.

## What we do want to hear about

Vulnerabilities in **the application itself**, for example:

- a crash, hang or memory-safety issue triggered by input (e.g. a Notebook expression that freezes or crashes the app);
- a toy construction that is **not** labeled EXPERIMENTAL, or wording that presents homemade crypto as secure;
- incorrect results from the *vetted* algorithms in the Benchmark tab (e.g. misuse of a RustCrypto API);
- problems in our build, CI or release pipeline (e.g. a tampered release artifact, workflow injection);
- vulnerable dependencies that actually affect CryptoLab.

## Supported versions

| Version | Supported |
|---|---|
| latest release / `main` | ✔ |
| older releases | ✖ (please upgrade) |

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

1. Use **GitHub private vulnerability reporting**: go to the repository's **Security** tab →
   **Report a vulnerability** (Advisories). This creates a private advisory visible only to maintainers.
2. Include: affected version/commit, OS, steps to reproduce, impact, and a suggested fix if you have one.

What to expect:

- acknowledgement within **7 days**;
- an initial assessment and, if confirmed, a fix timeline;
- credit in the advisory and CHANGELOG (unless you prefer to stay anonymous).

Maintainers: enable this under *Settings → Code security → Private vulnerability reporting*.
