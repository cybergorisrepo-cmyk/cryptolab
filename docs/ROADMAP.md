# Roadmap

Where CryptoLab has been and where it could go next. Items marked ✔ are done; everything else is open for
contributions — comment on (or open) an issue before starting something large, so work isn't duplicated. See
[CONTRIBUTING.md](../CONTRIBUTING.md) and [DEVELOPMENT.md](DEVELOPMENT.md).

Release history is in [CHANGELOG.md](../CHANGELOG.md); this page is about direction.

## Done

### Phase 1 — Foundations (0.1)

- ✔ Cargo workspace: `cryptolab-core` (math, no GUI) + `cryptolab-app` (egui) — [ADR 0002](adr/0002-core-app-crate-split.md)
- ✔ App shell with tab routing, safety status line, `--tab` option
- ✔ Number Theory Lab: Euclid/extended Euclid tables, inverses, square-and-multiply traces, Miller–Rabin, factoring,
  φ, primitive roots, CRT, discrete logs; step-by-step textbook RSA and Diffie–Hellman (EXPERIMENTAL)
- ✔ Notebook language with arbitrary-precision integers — [NOTEBOOK.md](NOTEBOOK.md)

### Phase 2 — Ciphers and real algorithms (0.1)

- ✔ Cipher Sandbox: toy SPN builder, avalanche, DDT/LAT, NIST-style randomness tests vs AES-256-GCM (EXPERIMENTAL)
- ✔ Algorithm Benchmark: RSA, ECDSA P-256, X25519, AES-256-GCM, SHA-256, SHA3-256, ML-KEM, ML-DSA on a background
  thread, with size charts and a classical-vs-quantum security table

### Phase 3 — Advanced math and security (0.1)

- ✔ Elliptic Curve Explorer: real curves, finite-field point sets, double-and-add, toy ECDH
- ✔ Lattice Lab: 2D bases and reduction, Babai vs exact CVP, toy LWE, ML-KEM parameters
- ✔ Threat Map: 5 targets, 50 attacks, risk matrix, MITRE ATT&CK IDs, prioritised defenses

### Algorithm Emulator (0.1–0.2)

- ✔ Sandboxed 32-bit VM, two-pass assembler, step debugger with breakpoints and trace — [ADR 0004](adr/0004-sandboxed-vm-for-user-algorithms.md)
- ✔ Test bench: round trip, affine detector, avalanche matrix, key avalanche, NIST-style tests on a CTR keystream, AES
  comparison — [EMULATOR.md](EMULATOR.md)
- ✔ Templates: Toy Feistel, XOR-only, Toy SPN, Speck64/128, XTEA
- ✔ Windows builds without Visual Studio (GNU toolchain) — [ADR 0003](adr/0003-gnu-toolchain-on-windows.md)

### Phase 4 — Open-source polish (0.1–0.3)

- ✔ README, user guide, architecture docs with diagrams, contributing guide, code of conduct, security policy
- ✔ CI on Linux, Windows and macOS; release binaries for Windows (GNU + MSVC), macOS and Linux
- ✔ Complete `docs/` folder: language and ISA specifications, security model, development and release guides, crypto
  primer, glossary, FAQ, ADRs — [docs index](README.md)

### Production readiness (0.3)

- ✔ Hash & Password Lab: SHA-2/SHA-3 avalanche, birthday collisions on toy hashes, password storage from plain
  SHA-256 to Argon2id with crack-time estimates
- ✔ Saved work between runs, `--reset`, light/dark theme, About/help window (F1), Ctrl+1…9 shortcuts, window icon
- ✔ `unsafe` forbidden workspace-wide — [ADR 0005](adr/0005-forbid-unsafe-code.md)
- ✔ Property-based (proptest) parser tests and headless GUI smoke tests (egui_kittest), including an accessibility
  audit (every input has a screen-reader name)
- ✔ Supply chain: cargo-deny, CodeQL, MSRV and rustdoc CI jobs, CycloneDX SBOM, `SHA256SUMS.txt`, build-provenance
  attestations — [RELEASING.md](RELEASING.md)
- ✔ Notebook: inline plots, `table`/`map`, hashing and bit helpers, `.cln` scripts and Markdown export —
  [NOTEBOOK.md](NOTEBOOK.md); Emulator: `.casm` open/save, the "Break it" attack on affine ciphers, the Linear-only SPN
  template and design challenges (now five, incl. **Beat the AI**) plus shareable Markdown design reports —
  [EMULATOR.md](EMULATOR.md)
- ✔ Emulator **AI attack**: a machine-learning (logistic-regression) distinguisher with z-score verdict, inspired by
  Gohr's CRYPTO 2019 neural distinguisher — testing new designs against AI-style cryptanalysis
- ✔ [BEST_PRACTICES.md](BEST_PRACTICES.md), [CASE_STUDIES.md](CASE_STUDIES.md), [DEFENDER_PLAYBOOK.md](DEFENDER_PLAYBOOK.md)
  and runnable examples in `crates/cryptolab-core/examples/`

## Next (good candidates for 0.4)

- **Code signing (top priority)** — Windows 11's *Smart App Control* blocks unsigned programs outright (no "Run anyway"),
  which stops both downloaded `CryptoLab.exe` files and local builds on machines where it is on. Sign releases with
  Authenticode (e.g. via a free open-source signing programme such as SignPath Foundation, or Azure Trusted Signing),
  and notarise the macOS build to remove Gatekeeper warnings.

- **SLH-DSA in the Benchmark** — currently only listed in the security table; time real SLH-DSA (FIPS 205) signing
  and verification once a suitable vetted crate is available.
- **Side-channel visualiser** — time a deliberately non-constant-time comparison or square-and-multiply against a
  constant-time version and plot the difference (see [FAQ](FAQ.md#is-cryptolab-constant-time)).
- **TLS 1.3 handshake explorer** — step through a hybrid `X25519MLKEM768` handshake and the key schedule (HKDF),
  building on [ARCHITECTURE.md § 5](ARCHITECTURE.md#5-the-real-world-counterpart-hybrid-post-quantum-tls).
- **More emulator content** — more templates (e.g. a reduced-round AES-like SPN), differential-trail exercises,
  a reduced-round AES template.

## Later / ideas

- **WebAssembly build** so CryptoLab runs in a browser (the core crate is already GUI- and OS-independent).
- **Signatures lab** — ECDSA nonce reuse and RSA-PSS vs textbook signatures, ML-DSA rejection sampling visualised.
- **Passkeys/WebAuthn walkthrough** — a simulated registration and login showing origin binding.
- **Classical ciphers corner** — Caesar, Vigenère and frequency analysis as a gentle on-ramp.
- **Localisation** of the user interface and the primer.
- **Packaging** — Homebrew, winget, Flatpak.

## Non-goals

- Becoming a production encryption tool or library. CryptoLab teaches; it does not protect data.
- Implementing standard algorithms ourselves for real use — real algorithms always come from vetted crates.
- Network features, accounts or telemetry (see [SECURITY_MODEL.md](SECURITY_MODEL.md)).
