# CryptoLab: IT manager guide

*For IT staff at schools, universities, bootcamps and corporate security-training teams. About 5 minutes.*

## What it is

A free, open-source (GPL-3.0-or-later) desktop app for Windows, macOS and Linux that teaches cryptography hands-on: the math, building and breaking toy ciphers, and choosing real defenses. Published by KoolHippo LLC.

![Who uses which workspace](diagrams/audiences.png)

## Why IT teams like it

| Question | Answer |
|---|---|
| Cost and licence | Free; GPL-3.0-or-later source on GitHub |
| Install | Windows: `CryptoLab-Setup.exe` installs per user with no admin password (or a single portable `.exe`). Mac zip, Linux AppImage |
| Network | No connections at run time, no telemetry, no accounts, no auto-update |
| Data | One small settings file per user (`%APPDATA%\cryptolab\data\app.ron` on Windows); `--reset` erases it |
| Code safety | Memory-safe Rust, `unsafe` forbidden; user-written cipher programs run in a sandboxed interpreter with limits |
| Supply chain | Releases built by GitHub Actions from tagged commits, with SHA-256 checksums, SBOM and signed build provenance |
| Signing | Not code-signed yet: SmartScreen and Gatekeeper ask once. Plan for that, or verify checksums and allow it centrally |
| Real crypto | Benchmarks and password demos use vetted RustCrypto libraries; toy ciphers are clearly marked EXPERIMENTAL |

## What a class or team gets

| Topic | Workspace | Picture |
|---|---|---|
| RSA and Diffie-Hellman step by step | Number Theory | ![RSA](images/02-number-theory-rsa.png) |
| Password storage done right | Hash Lab | ![Passwords](images/07-hash-passwords.png) |
| Quantum-safe algorithms on your hardware | Benchmark | ![Benchmark](images/08-benchmark.png) |
| Threats to banks, shops, phones, AI agents | Threat Map | ![Threat Map](images/11-threat-map.png) |
| Blockchain integrity, gamified | Hippo Coins | ![Hippo Coins](images/12-hippo-coins.png) |

## Rollout plan (one lab session)

1. Download the build for your OS from the GitHub Releases page and check its SHA-256 against `SHA256SUMS.txt`.
2. Install on one lab machine; confirm in firewall logs that it makes no connections.
3. Pick a path for the class from the welcome screen (New to crypto, Design & attack, Defend systems).
4. Hand out the exercises from the [Quick start](quick-start.md) and the [user guide](../USER_GUIDE.md).
5. On shared lab logins, start with `--reset` or set `CRYPTOLAB_NO_PERSIST=1` so nothing is kept between students.

## Honest limits

- Educational tool: toy constructions are deliberately weak and must never protect real data.
- Not code-signed yet.
- The Mac download may lag one version behind Windows and Linux.

Questions: koolhippollc@gmail.com. Issues and contributions: GitHub. Next: [Executive summary](executives.md).

Copyright (c) 2026 KoolHippo LLC. Licensed under GPL-3.0-or-later.
