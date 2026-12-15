# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.2] - 2026-12-15

Windows fix: opens on laptops with both AMD and NVIDIA graphics.

### Fixed
- Windows: CryptoLab now draws with DirectX 12 first. Before, it could close right after starting on some
  laptops with AMD + NVIDIA graphics (a crash inside the AMD OpenGL driver). If DirectX 12 can't start, it
  reopens itself with Vulkan/OpenGL. `WGPU_BACKEND` still overrides.

### Changed
- Window title and About box say "security & cryptography lab" instead of naming MATLAB (a MathWorks
  trademark); the README adds a MathWorks trademark note.
- README and install guide: one big "Download for Windows" link straight to `CryptoLab-Setup.exe`; the
  links to the GitHub Pages download page are removed until that page is published.

## [0.4.1] - 2026-12-14

Hippo Coins: a pretend blockchain lesson that plays like a game.

### Added

- **Hippo Coins level-up stages:** the lesson now plays like a game: five stages (Coin Maker, Block Miner, Big
  Spender, Double-Spend Stopper, Chain Detective) cleared in order, a level/XP bar, LEVEL UP banners, the attacker
  tools unlocking at level 3, and a Coin Detective badge for clearing all five.
- **Hippo Coins tab** (`--tab coins`, Ctrl+0): a pretend blockchain lesson. Mint play coins (ticker `PLAYHIPPO`) to
  three pretend wallets with real P-256 keys, send signed payments, mine blocks with adjustable proof of work, browse
  the chain, then play the attacker: edit an old payment, re-mine, double-spend, forge a mint. In memory only: no
  network, no files, no real token, worth nothing. New core module `cryptolab_core::chain` with unit tests and a GUI
  click-through test; user guide section 8 and screenshots.

### Changed

- **Windows installer now uses NSIS** (`packaging/windows/CryptoLab.nsi`, replacing the Inno Setup script): same
  per-user install to `KoolHippoApps\CryptoLab`, no password, Start menu + desktop shortcuts and a clean uninstaller,
  and it can be built on Linux, so releases no longer depend on a Windows runner. 0.4.0 shipped with this installer.
- **Mac download links** point to the 0.3.0 Mac app until a 0.4.0 Mac build is published.
- `docs/RELEASING.md` explains how to publish a release when GitHub Actions is unavailable.

## [0.4.0] - 2026-12-14

Easy downloads and the KoolHippo look.

### Added

- **One-click downloads for everyone:** a Windows installer (`CryptoLab-Setup.exe`: no administrator password,
  installs to `KoolHippoApps\CryptoLab`, Start menu + desktop shortcuts, uninstaller in Settings → Apps), a Mac disk
  image (`CryptoLab-Mac.dmg`, drag to Applications) and a Linux `CryptoLab-Linux.AppImage` (one runnable file). The
  older single-file downloads are still published.
- **Download page** at <https://cybergorisrepo-cmyk.github.io/cryptolab/>: picks the right file for your computer
  and shows the first-time Windows/Mac/Linux steps with pictures.
- **Friendly problem messages:** if the window can't open or the app crashes, a plain-language message explains what
  to do and offers to open the log folder, instead of failing silently.
- **Log file** (`cryptolab.log` in CryptoLab's data folder, rotated at 512 KB) with start/stop times and error details,
  to attach to bug reports. It never contains your work.
- **Launch splash:** a short "Getting CryptoLab ready…" screen with the app icon that fades into the app.

### Changed

- **New KoolHippo look:** CryptoLab's icon, logo, social preview and in-app branding now match the KoolHippo app
  family (the KoolHippo hippo with a golden key and padlock). The Windows `.exe` now carries the icon and
  KoolHippo LLC version details; the About and welcome windows show "by KoolHippo LLC" and the contact address.
- `BRAND-NOTICE.md` and `COPYRIGHT` state that the CryptoLab and KoolHippo names and artwork are KoolHippo LLC
  trademarks (GPL-3.0 §7(e)); the code license is unchanged.

### Security

- Workflows: every third-party GitHub Action is pinned to an exact commit (version kept in a comment), so a moved or hijacked tag can't change what runs in CI or release builds. Dependabot keeps the pins up to date.

## [0.3.0] - 2026-12-13

First published release (the first with downloadable apps).

### Changed

- **Simpler README:** rewritten in plain language for everyday users — what CryptoLab is, a one-click download table,
  the first-run warnings, "your first five minutes", what's new, and a short build-from-source section. Technical
  detail moved to the docs it already lived in.
- **Release downloads have clear, stable names:** `CryptoLab-Windows.exe`, `CryptoLab-Windows-MSVC.exe`,
  `CryptoLab-macOS.zip` and `CryptoLab-Linux-x86_64.tar.gz` (were `CryptoLab.exe`, `CryptoLab-msvc.exe`,
  `cryptolab-macos-aarch64.tar.gz`, `cryptolab-linux-x86_64.tar.gz`), so `releases/latest/download/…` links in the
  docs always fetch the newest version.
- The Linux release is built on Ubuntu 22.04 so it also runs on older distributions (glibc 2.35+).
- **License:** CryptoLab is now licensed under the GNU General Public License v3.0 or later (GPL-3.0-or-later),
  the copyleft family Linux uses: anyone may use, study, share and change it, and shared changes stay open source.
  Replaces the earlier MIT OR Apache-2.0 dual license.
- Repository moved to [github.com/cybergorisrepo-cmyk/cryptolab](https://github.com/cybergorisrepo-cmyk/cryptolab).
- **Publisher:** CryptoLab is published by KoolHippo LLC, the copyright holder (README, About window, `COPYRIGHT`,
  Cargo and citation metadata). The license stays GPL-3.0-or-later.
- Number Theory: factoring, discrete logs and the Eve attack now run on a background thread, once per input change,
  instead of on the UI thread every frame (large inputs froze the window).
- App internals: shared `Job`/`Cached` background-work helpers, shared file dialogs/IO with a streaming size limit,
  and shared widgets (`card`, `verdict`, `status_line`, …) replace code that was copied across tabs.
- Code quality: every public item in both crates is documented (`missing_docs` is now enforced), and a curated set of
  `clippy::pedantic` lints (docs, `# Errors`/`# Panics` sections, idiomatic control flow) is enforced workspace-wide.

- Dependencies: `rand` 0.8 → 0.10 (`rand::rng()`, `RngExt::random_range`, `SysRng` in the examples). Random big integers
  now come from small helpers in `nt` instead of `num-bigint`'s `rand` feature, which pulled in a second copy of
  `rand` 0.8.

### Fixed

- CI: the MSRV job (Rust 1.95) failed because `parlance` 0.1.2, a transitive dependency of `eframe` via `fontique`,
  requires Rust 1.96. `Cargo.lock` now pins `parlance` 0.1.1, and the workspace uses Cargo's MSRV-aware resolver
  (`resolver = "3"`) so `cargo update` keeps choosing versions that build on Rust 1.95.
- CI: `clippy::needless_range_loop` in the Cipher Sandbox round-layer list (`-D warnings` failed the clippy jobs).
- CI: `clippy`, `test`, doc tests, `rustdoc` and the `windows-gnu` build now run with `--locked`, like the MSRV,
  examples and release jobs, so a stale `Cargo.lock` fails loudly instead of being silently re-resolved.
- CI: only pull-request runs are cancelled by a newer push; every commit on `main` gets a complete CI result.
- Docs: README Notebook function count (45+, not 50+), a duplicated "Using it" paragraph, and missing WSL scripts,
  examples and tests in the repository layouts; CI/MSRV commands in the guides now match the workflow exactly.

- Elliptic curves: point addition overflowed `u64` for primes above 2^63.
- Toy RSA: `RsaToy::generate` looped forever when asked for fewer than 3 bits.
- Hex parsing (`cipher::parse_hex_key`, Emulator keys and blocks): accept a single `0x`/`0X` prefix only
  (`0x0x1` was accepted, `0X1` rejected), and reject a leading `+`.
- Notebook: a `;` inside a `#` comment split the line, so comment text was evaluated as code.
- Notebook: `0^e`, `1^e` and `(-1)^e` were rejected as "too large" for big `e`.
- Emulator: an S-box lookup in a hand-built program could read out of bounds and panic; it now faults cleanly.
- Emulator: a background check that crashed failed silently; starting a second challenge check could orphan the first.
- `ec::generators` / `best_base_point` count the group order once instead of once per point (much faster).

### Added

- **Mac app:** releases ship a double-clickable, universal (Apple Silicon + Intel) `CryptoLab.app` with its icon,
  version info and an ad-hoc signature, made by the new `scripts/package-macos.sh`.
- **Linux package:** the archive now holds a `CryptoLab/` folder with the program, icon, a `.desktop` menu entry and an
  optional `install.sh` (per-user, no `sudo`; `--uninstall` removes it), made by `scripts/package-linux.sh`.
- **Install guide** (`docs/INSTALL.md`): download, open, update and uninstall on Windows, Mac and Linux, step by step,
  including the one-time SmartScreen and Gatekeeper prompts for unsigned apps, Smart App Control, checking a download,
  and a troubleshooting table.
- **Feedback:** a README section with one-click bug, idea and docs forms, plus an email option for people without a
  GitHub account.
- Release notes now start with a plain-language download table; the release workflow smoke-tests the packaged Mac and
  Linux apps (`--version`) before publishing.
- `COPYRIGHT` notice file (also shipped in release archives).
- `install-wsl.bat` / `scripts/install-wsl.sh` and `run-wsl.bat`: install and run CryptoLab through WSL on Windows
  with Smart App Control left on.
- `crates/cryptolab-core/tests/known_answers.rs`: 43 deterministic known-answer and error-path tests for number
  theory (Euclid tables, Miller–Rabin traces for 561 and 221, CRT, discrete logs), textbook RSA / Diffie–Hellman
  (including RSA malleability), the small-field elliptic-curve helpers and the lattice solver.
- `.github/actions/install-egui-deps`: one shared CI step for the Linux egui libraries (was copied into five jobs).
- `scripts/screenshot.sh` checks its arguments and tools up front and always stops Xvfb and the app on exit.

### Earlier changes in 0.3.0
Production-readiness release: everything below is new since 0.1.0 (0.2.0 was an internal snapshot whose changes —
the Algorithm Emulator and the no-Visual-Studio Windows build — are listed under 0.1.0/Algorithm Emulator and
Project).

#### Added

- **Hash & Password Lab** tab: SHA-256 / SHA-512 / SHA3-256 / SHA3-512 explorer with bit-level avalanche, birthday
  collisions on a toy and on truncated hashes, and password storage compared (plain SHA-256 → salted → PBKDF2 →
  Argon2id) with time-to-crack estimates.
- **Notebook:** inline `plot` / `scatter` / `bar`, `table("expr", a, b)` and `map("expr", list)`, `powers`, `sha256`,
  `sha3`, `bytes`, `xor`, `popcount`, `hamming`, `hex2int`/`int2hex`, `randint`; open/save scripts (`.cln`), export a
  session as Markdown, copy all.
- **Welcome screen** on first run: the mission, the safety rule and three learning paths (new to crypto · design &
  attack · defend systems); reopen it from Help.
- **Threat Map — AI agents target:** copilots, support bots and autonomous agents; 10 attacks covering the OWASP Top 10
  for LLM Applications 2025 with MITRE ATLAS IDs (shown on their own row next to ATT&CK), and new defenses (scoped
  tool credentials, human approval, untrusted-content handling, tool sandboxing, model provenance, RAG ACLs, spend caps,
  agent audit logs, AI red-teaming, secret scanning, workload identity).
- **Algorithm Emulator — challenge 5 "Beat the AI"** (your own cipher must decrypt, resist Break-it and keep the AI
  attack at a coin flip for three input differences; ranked by instructions per block), and **Export / Copy report**
  to share a design and its attack results as Markdown in GitHub Discussions. Challenges 4–5 reject the stock Speck
  and XTEA templates.
- **Windows build:** `build-windows.bat` detects the missing GNU `dlltool` (needed by recent Windows API crates; Rust's
  bundled copy can't run its assembler) and offers to install the standalone WinLibs MinGW-w64 tools with winget —
  still no Visual Studio. Found by running the build on a real Windows 11 PC.
- **Algorithm Emulator — AI attack:** a machine-learning distinguisher (logistic regression on output differences,
  after Gohr, CRYPTO 2019) trains on your cipher and reports whether it can tell it apart from random, with a z-score,
  learning curve and the output bits it relies on.
- **Real-world example code** (`crates/cryptolab-core/examples/`, run in CI): AES-256-GCM records with envelope keys,
  Argon2id password storage with pepper, hybrid X25519 + ML-KEM-768 key exchange, ML-DSA release signing, HMAC
  webhook verification with replay protection, and two real failures — AES-GCM nonce reuse and PS3-style ECDSA
  nonce reuse (private-key recovery).
- **Docs for defenders:** mission, best practices (exact parameters, incl. defending against AI agents), 12 sourced
  case studies, sector-by-sector defender playbook.
- **Open-source community files:** issue and discussion forms, PR template, CODEOWNERS, labels, SUPPORT, GOVERNANCE,
  CITATION.cff, .editorconfig, social-preview image.
- **Algorithm Emulator:** **Break it** — a chosen-plaintext attack that recovers any affine cipher's matrix with
  n + 1 queries and then decrypts without the key; "Linear-only SPN (breakable)" template; open/save `.casm` files
  (key and plaintext kept in a header); four design **challenges** with automatic checking.
- **App:** your work (tab, theme, Notebook history, Emulator program) is saved between runs; `--reset` starts fresh;
  light/dark theme; About & help window (F1); Ctrl+1…9 tab shortcuts; `--help`, `--version`, `--light`/`--dark`;
  window icon.
- **Quality gates:** property-based "fuzz" tests (proptest) for every parser and core math identities; GUI smoke tests
  for every tab in both themes (egui_kittest); accessibility audit (every input has a screen-reader name).
- **Supply chain:** `cargo-deny` (advisories, licenses, bans, sources), CodeQL, MSRV and rustdoc CI jobs; release
  workflow now publishes a CycloneDX **SBOM**, `SHA256SUMS.txt`, and signed **build-provenance attestations**.
- **Docs:** a complete `docs/` folder — Notebook and Emulator specifications, security model, development and release
  guides, crypto primer, FAQ, architecture decision records, roadmap — with new diagrams.

#### Changed

- Workspace metadata (version, license, MSRV 1.95, repository) is shared by both crates; release builds use thin LTO,
  one codegen unit and stripped symbols for a smaller, faster binary.
- `unsafe` code is forbidden workspace-wide by a compiler lint.
- The app crate is now a library plus a thin binary, so the GUI can be tested headlessly.
- UI colours were re-tuned to stay readable in both the dark and the light theme.

#### Fixed

- Deeply nested Notebook input (e.g. 10,000 `(`) could overflow the stack and abort the app; expressions are now
  limited to 128 nesting levels with a clear error. Found by the new fuzz tests.
- A Notebook example that factored a 70-bit number took ~50 s in debug builds; it now uses a smaller number.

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

#### Algorithm Emulator

- **Algorithm Emulator (EXPERIMENTAL):** sandboxed 32-bit VM (16 registers, 1024-word memory, step budget, bounds-checked
  memory, call-stack limit) with a two-pass assembler, syntax-highlighted editor, breakpoints, step/run/animate
  debugger, register/memory/trace views, and a test bench (round trip, affine detector, plaintext and key avalanche,
  avalanche matrix, NIST-style randomness on a CTR keystream) compared with AES-256. Templates: toy Feistel,
  XOR-only, toy SPN (PRESENT S-box), Speck64/128 (matches the published test vector) and XTEA.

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

- 96 unit tests across the core library; `cargo clippy -D warnings` clean.
- `scripts/screenshot.sh` to render any tab headlessly on Linux.
- Windows builds no longer need Visual Studio: `build-windows.bat` / `run-windows.bat` and
  `scripts/build-windows.ps1` install Rust with the `x86_64-pc-windows-gnu` toolchain (self-contained MinGW linker)
  and produce `dist\CryptoLab.exe`; `-Msvc` optionally uses (and can winget-install) the Visual C++ Build Tools.
  `scripts/build-macos-linux.sh` does the same on macOS/Linux. Release workflow builds `CryptoLab.exe` with GNU (plus
  `CryptoLab-msvc.exe`); CI gained a `windows-gnu` build job.
- README, architecture docs with Mermaid diagrams, user guide, contributing guide, code of conduct, security policy.
- Dual license MIT OR Apache-2.0.
- GitHub Actions CI (fmt, clippy, tests on Ubuntu, Windows, macOS) and release workflow producing Windows, macOS and
  Linux binaries; Dependabot for Cargo and GitHub Actions.

[Unreleased]: https://github.com/cybergorisrepo-cmyk/cryptolab/compare/v0.4.1...HEAD
[0.4.1]: https://github.com/cybergorisrepo-cmyk/cryptolab/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/cybergorisrepo-cmyk/cryptolab/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/cybergorisrepo-cmyk/cryptolab/releases/tag/v0.3.0
[0.1.0]: https://github.com/cybergorisrepo-cmyk/cryptolab/commits/main
