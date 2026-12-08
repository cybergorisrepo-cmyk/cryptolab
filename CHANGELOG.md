# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - Unreleased

First public version (not yet tagged).

### Added

#### Phase 1: Foundations

- Cargo workspace with `cryptolab-core` (math library, no GUI) and `cryptolab-app` (egui/eframe desktop app).
- App shell with a tab bar, safety status line and `--tab <name>` command-line option.
- **Number Theory Lab:** gcd / extended Euclid with step tables, modular inverse, square-and-multiply traces,
  Miller–Rabin, sieve, factoring, Euler φ, multiplicative order, primitive roots, CRT, discrete log (baby-step
  giant-step); step-by-step textbook RSA (incl. CRT decryption, sign/verify) and Diffie–Hellman (EXPERIMENTAL).
- **Notebook:** MATLAB-style big-integer expression language — operators, hex/binary literals, variables, `ans`,
  `;`-separated statements, lists with (negative) indexing, strings, `help` / `vars` / `clear`, and 30+ built-in
  functions.

#### Phase 2: Ciphers and real algorithms

- **Cipher Sandbox (EXPERIMENTAL):** toy SPN builder (16/64-bit block, 1–16 rounds, reorderable XOR / S-box /
  permutation / modular-add / rotate layers; PRESENT, identity, linear or custom S-boxes). Avalanche per round,
  bit-difference histogram vs Binomial(n, ½), avalanche heat-map, S-box DDT / LAT / nonlinearity, NIST SP 800-22
  style monobit, runs, block-frequency and chi-square tests — side by side with AES-256-GCM.
- **Algorithm Benchmark:** real RustCrypto implementations of RSA-2048/3072 (OAEP/PSS), ECDSA P-256, X25519,
  AES-256-GCM, SHA-256, SHA3-256, ML-KEM-512/768/1024 and ML-DSA-44/65/87 on a background thread; timing and
  key / ciphertext / signature-size charts; classical vs quantum security table (incl. SLH-DSA for reference).

#### Phase 3: Advanced math and security

- **Elliptic Curve Explorer:** chord-and-tangent addition over the reals (click to move P/Q), full point sets over
  F_p with group order, Hasse bound and multiples of P, double-and-add key formation and toy ECDH (EXPERIMENTAL),
  with P-256 and Curve25519 parameters for comparison.
- **Lattice Lab:** 2D lattices with good vs bad bases, Gauss/Lagrange reduction, Babai rounding vs exact CVP,
  toy Regev LWE with noise histograms and error-rate curves, the noise-free Gaussian-elimination attack, and the
  ML-KEM (FIPS 203) parameter table (EXPERIMENTAL toy, vetted ML-KEM).
- **Threat Map:** bank, e-commerce, laptop, phone and email targets; 50 attacks incl. AI-driven phishing,
  deepfakes, credential-stuffing bots, synthetic identities, prompt injection and quantum "harvest now, decrypt
  later"; 5×5 risk matrix, MITRE ATT&CK IDs, and a prioritised defense plan (passkeys/FIDO2, hybrid PQ TLS,
  HSM/KMS, rate limiting, fraud scoring, SBOM/signing, …).

#### Project

- 85 unit tests across the core library; `cargo clippy -D warnings` clean.
- `scripts/screenshot.sh` to render any tab headlessly on Linux.
- README, architecture docs with Mermaid diagrams, user guide, contributing guide, code of conduct, security policy.
- Dual license MIT OR Apache-2.0.
- GitHub Actions CI (fmt, clippy, tests on Ubuntu, Windows, macOS) and release workflow producing Windows, macOS and
  Linux binaries; Dependabot for Cargo and GitHub Actions.

[Unreleased]: https://github.com/CyberGoris/cryptolab/commits/main
[0.1.0]: https://github.com/CyberGoris/cryptolab/commits/main
