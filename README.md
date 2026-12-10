<div align="center">

<img src="crates/cryptolab-app/assets/icon-256.png" alt="CryptoLab logo: a padlock over a lattice" width="112">

# CryptoLab

**An open workbench where people learn, design and attack cryptography —<br>so we can defend our infrastructure against AI-accelerated attacks.**

[![CI](https://github.com/cybergorisrepo-cmyk/cryptolab/actions/workflows/ci.yml/badge.svg)](https://github.com/cybergorisrepo-cmyk/cryptolab/actions/workflows/ci.yml)
[![CodeQL](https://github.com/cybergorisrepo-cmyk/cryptolab/actions/workflows/codeql.yml/badge.svg)](https://github.com/cybergorisrepo-cmyk/cryptolab/actions/workflows/codeql.yml)
[![License: GPL v3+](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)
[![Open source](https://img.shields.io/badge/open%20source-yes-brightgreen.svg)](#license)
[![MSRV 1.95](https://img.shields.io/badge/rust-1.95%2B-orange.svg?logo=rust)](https://www.rust-lang.org/)
[![unsafe: forbidden](https://img.shields.io/badge/unsafe-forbidden-success.svg)](docs/adr/)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

[**Why**](#why-cryptolab) · [**What's inside**](#whats-inside) · [**Quick start**](#quick-start) ·
[**Real-world code**](#real-world-example-code) · [**Best practices**](docs/BEST_PRACTICES.md) · [**Docs**](#documentation) · [**Contribute**](#contributing) ·
[**Security**](#security-and-quality)

<img src="docs/screenshots/emulator-attack.png" alt="CryptoLab's Algorithm Emulator breaking a linear cipher: 65 chosen plaintexts recover the full 64×64 matrix, then any ciphertext is decrypted without the key" width="900">

<sub>The Algorithm Emulator breaking a cipher that <i>looks</i> complex: 65 chosen plaintexts recover its whole 64×64 matrix, then any message decrypts without the key.</sub>

</div>

---

## Why CryptoLab

AI is making attacks faster and cheaper: personalised phishing and deepfake calls at scale, credential-stuffing bots
that adapt to defences, AI-assisted vulnerability discovery — and, looming over everything, quantum computers that will
break today's RSA and elliptic-curve cryptography ("**harvest now, decrypt later**").

Defending banks, shops, laptops, phones and email against that needs **more people who understand cryptography
deeply** — well enough to pick and deploy the right standards *today*, and to invent, prototype and **publicly break**
the ideas of *tomorrow*. That open process — *design → public attack → standardisation* — is exactly how the
post-quantum standards ML-KEM, ML-DSA and SLH-DSA were born.

Attackers already use AI against ciphers themselves: in 2019 a neural network beat the best classical analysis of
round-reduced Speck. So CryptoLab's **Algorithm Emulator** lets you invent a cipher and immediately attack it —
statistically, algebraically, and **with a machine-learning model** — to see whether an AI can find what you missed.

CryptoLab is the first step of that pipeline, packed into one desktop app ("MATLAB for security & cryptography"):

```mermaid
flowchart LR
    T["📖 Theory<br/>number theory, hashes,<br/>curves, lattices"] --> D["🛠 Design<br/>Notebook · Cipher Sandbox<br/>Algorithm Emulator"]
    D --> A["⚔ Attack<br/>test bench · Break-it · AI attack ·<br/>birthday search · DLP"]
    A -->|weak? iterate| D
    A --> O["🌍 Open cryptanalysis<br/>(papers, competitions)"] --> S["✅ Standards<br/>AES · SHA-3 · ML-KEM · ML-DSA"]
    S --> P["🛡 Deploy<br/>Threat Map · Defender playbook ·<br/>real-world example code"]
```

> [!IMPORTANT]
> **The one rule.** Anything you design or meet as a toy in CryptoLab — textbook RSA, tiny Diffie–Hellman groups,
> Cipher Sandbox and Emulator designs, toy LWE, toy hashes — is **EXPERIMENTAL — educational only, not for
> production**, and the app labels it that way everywhere. New designs earn trust only through years of open
> cryptanalysis. **Real protection uses vetted standards:** AES-256-GCM, SHA-3, X25519 + ML-KEM, ML-DSA, SLH-DSA,
> Argon2id, passkeys. Read the [mission](docs/MISSION.md) for the full picture.

## What's inside

Nine workspaces, one window. Each tab teaches the **theory**, lets you **build** something, and shows how it is
**attacked** — then points to the vetted standard to use instead.

| Tab | Learn & build | Attack / real-world link |
|---|---|---|
| **∑ Number Theory Lab** | gcd, inverses, modpow, primes, CRT — every step shown; textbook **RSA** and **Diffie–Hellman** walkthroughs | factor small *n*, Eve solves the discrete log, RSA malleability |
| **» Notebook** | MATLAB-style big-integer command window: variables, 45+ functions, **inline plots**, `.cln` scripts | `dlog`, `factor`, `sha256`, `hamming` — [language spec](docs/NOTEBOOK.md) |
| **⚙ Cipher Sandbox** | build a toy SPN from S-boxes, permutations and rounds | avalanche, S-box DDT/LAT, NIST SP 800-22 tests vs AES-256 |
| **▶ Algorithm Emulator** | **invent your own cipher** in assembly, run it in a sandboxed VM, single-step with breakpoints | test bench, **Break-it** key-free decryption of linear ciphers, an **AI attack** (machine-learning distinguisher), 5 challenges incl. **Beat the AI**, shareable design reports — [ISA spec](docs/EMULATOR.md) |
| **# Hash & Password Lab** | SHA-2 / SHA-3 avalanche, bit by bit | birthday collisions; SHA-256 vs PBKDF2 vs **Argon2id** time-to-crack |
| **⏱ Benchmark** | real RSA, P-256, X25519, AES-GCM, SHA-2/3, **ML-KEM**, **ML-DSA** on your machine | which ones a quantum computer breaks, key and signature sizes |
| **∿ Elliptic Curves** | point addition over ℝ and finite fields, how ECC keys form | brute-forcing a toy key; P-256 and Curve25519 parameters |
| **⊞ Lattice Lab** | 2D lattices, basis reduction, toy **Learning With Errors** | good vs bad basis (Babai), the no-noise attack, why ML-KEM resists Shor |
| **🛡 Threat Map** | bank · e-commerce · laptop · phone · email · **AI agents** | AI phishing, deepfakes, bots, prompt injection, excessive agency, RAG poisoning, HNDL → ranked defense plan with MITRE ATT&CK / ATLAS IDs and OWASP LLM Top 10 |

<details>
<summary><b>📸 Screenshots (click to expand)</b></summary>

| | |
|---|---|
| **Number Theory — textbook RSA**<br>![Number Theory Lab](docs/screenshots/number-theory.png) | **Notebook with inline plots**<br>![Notebook](docs/screenshots/notebook.png) |
| **Algorithm Emulator — debugger**<br>![Emulator debugger](docs/screenshots/emulator.png) | **Algorithm Emulator — test bench vs AES**<br>![Emulator test bench](docs/screenshots/emulator-bench.png) |
| **AI attack — a model learns your cipher's weakness**<br>![Emulator AI attack](docs/screenshots/emulator-ai.png) | **Break-it — key-free decryption**<br>![Emulator Break-it](docs/screenshots/emulator-attack.png) |
| **Hash & Password Lab — avalanche**<br>![Hash Lab](docs/screenshots/hash.png) | **Password storage — time to crack**<br>![Password storage](docs/screenshots/hash-passwords.png) |
| **Cipher Sandbox**<br>![Cipher Sandbox](docs/screenshots/cipher.png) | **Benchmark — classical vs post-quantum**<br>![Benchmark](docs/screenshots/bench.png) |
| **Elliptic Curves**<br>![Elliptic Curve Explorer](docs/screenshots/ec.png) | **Lattice Lab**<br>![Lattice Lab](docs/screenshots/lattice.png) |
| **Threat Map — bank**<br>![Threat Map](docs/screenshots/threat.png) | **Threat Map — AI agents (OWASP LLM Top 10, MITRE ATLAS)**<br>![Threat Map AI agents](docs/screenshots/threat-ai.png) |
| **Welcome screen — learning paths**<br>![Welcome screen](docs/screenshots/welcome.png) | **Light theme**<br>![Light theme](docs/screenshots/light-theme.png) |
| **Emulator challenges — Beat the AI**<br>![Emulator challenges](docs/screenshots/emulator-challenges.png) | |

</details>

## Quick start

Pick the route that fits your computer:

```mermaid
flowchart TD
    S([Install CryptoLab]) --> Q{Which system?}
    Q -->|Windows| W{Smart App Control on?}
    W -->|No / not sure| B["Double-click <b>run-windows.bat</b><br/>builds CryptoLab.exe and starts it"]
    W -->|Yes - it blocks new .exe files| L["Double-click <b>install-wsl.bat</b> once,<br/>then <b>run-wsl.bat</b> every time"]
    Q -->|macOS / Linux| M["<code>scripts/build-macos-linux.sh --run</code>"]
    Q -->|Already have Rust| C["<code>cargo run --release</code>"]
    B --> R([CryptoLab opens on the Welcome screen])
    L --> R
    M --> R
    C --> R
```

**Download:** ready-made `CryptoLab.exe` (Windows) and macOS / Linux archives are published on
[Releases](https://github.com/cybergorisrepo-cmyk/cryptolab/releases) when a version is tagged. Every release ships
`SHA256SUMS.txt`, an SBOM and signed build provenance — see [verifying a download](docs/RELEASING.md). Until the first
release is out, build from source as below.

**Get the code:**

```bash
git clone https://github.com/cybergorisrepo-cmyk/cryptolab.git
cd cryptolab
```

(or click **Code → Download ZIP** on GitHub and unzip it).

**Build from source** (Rust is installed for you if missing):

| OS | Command | Result |
|---|---|---|
| **Windows** | double-click **`build-windows.bat`** (or `run-windows.bat` to build *and* start) — installs Rust and, if needed, the small WinLibs MinGW-w64 tools; no Visual Studio | `dist\CryptoLab.exe` |
| **Windows with Smart App Control on** | double-click **`install-wsl.bat`** once (needs WSL: `wsl --install` in an admin terminal, then reboot), then **`run-wsl.bat`** to start | the app opens in a normal window through WSLg |
| **macOS / Linux** | `scripts/build-macos-linux.sh --run` | `dist/cryptolab` |
| **Any, with Rust** | `cargo run --release` | starts the app |

<details>
<summary><b>Windows: no Visual Studio needed — here's why</b></summary>

Rust's default Windows toolchain links with Microsoft's Visual C++ Build Tools, which Microsoft's license does not let
anyone bundle or redistribute. `build-windows.bat` therefore uses Rust's `x86_64-pc-windows-gnu` toolchain.

Recent Windows API crates (used by egui) need GNU binutils' `dlltool` + assembler, and the copy inside Rust's GNU
toolchain can't run on its own (a [known issue](https://users.rust-lang.org/t/error-error-calling-dlltool-dlltool-exe-program-not-found/124236)).
So if no MinGW-w64 tools are found, the script offers to install **[WinLibs](https://winlibs.com)** — a free,
standalone GCC + binutils build — with `winget` (≈250 MB, per-user, no administrator rights, *not* Visual Studio). It is
only added to `PATH` for the build window. Add `-Yes` to skip the question.

Prefer Microsoft's toolchain? Run `build-windows.bat -Msvc` — it offers to install the Build Tools with `winget` (it
asks first). Or skip building entirely and download `CryptoLab.exe` from Releases.

The `.exe` is not code-signed yet, so SmartScreen may say "Windows protected your PC": click **More info → Run anyway**.
</details>

<details>
<summary><b>macOS and Linux prerequisites</b></summary>

- **macOS:** Apple's command-line tools — `xcode-select --install`.
- **Debian/Ubuntu:** `sudo apt-get install -y build-essential pkg-config libxkbcommon-dev libgl1-mesa-dev libx11-dev libxcursor-dev libxrandr-dev libxi-dev libwayland-dev`

Full per-OS instructions: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).
</details>

<details>
<summary><b>Windows Smart App Control blocks the build? Use WSL</b></summary>

Windows 11's Smart App Control blocks unsigned programs it has never seen, which includes a freshly built
`CryptoLab.exe` and the build tools themselves (error `os error 4551`). You don't have to turn it off:
`install-wsl.bat` builds CryptoLab inside WSL (Ubuntu) instead — it installs the Linux build packages, Rust and the app
under `~/CryptoLab` in WSL (first build ≈ 2 minutes) — and `run-wsl.bat` starts it. The window still appears on your
Windows desktop through WSLg. Re-run `install-wsl.bat` after pulling new code to rebuild.
</details>

### How to use it

```mermaid
flowchart LR
    W([Welcome screen]) --> P1["New to crypto<br/>Number Theory → Hash Lab → Elliptic Curves"]
    W --> P2["Design & attack<br/>Cipher Sandbox → Algorithm Emulator → Break-it / AI attack"]
    W --> P3["Defend systems<br/>Threat Map → Benchmark → best-practices guide"]
    P1 --> N["Notebook<br/>try any idea with formulas + plots"]
    P2 --> N
    P3 --> N
```

1. **Start the app** — the welcome screen offers three learning paths; pick one or close it.
2. **Switch tabs** with the tab bar or **Ctrl+1…9**: Number Theory, Notebook, Cipher Sandbox, Algorithm Emulator,
   Hash & Password Lab, Benchmark, Elliptic Curves, Lattice Lab, Threat Map.
3. **Follow the "try this" exercises** in each tab ([user guide](docs/USER_GUIDE.md)); press **F1** any time for help.
4. **Design a cipher** in the Algorithm Emulator, then attack it with the test bench, Break-it and the AI attack — and
   remember the rule: your design is *experimental, educational only*.
5. Your work is **saved automatically** (tab, theme, Notebook history, Emulator program).

Command-line options:

```text
cryptolab-app --tab <nt|notebook|cipher|emu|hash|bench|ec|lattice|threat>   open on a tab
cryptolab-app --light | --dark                                             choose a theme
cryptolab-app --reset                                                      start fresh (erases saved work)
cryptolab-app --help | --version
```

New here? Follow the [**user guide**](docs/USER_GUIDE.md) — every tab has "try this" exercises.

## Real-world example code

Theory is only half of defence. [`crates/cryptolab-core/examples/`](crates/cryptolab-core/examples/) holds short,
heavily commented programs that use **vetted** crypto the **right** way — and two that reproduce **real failures**:

| Run it | Real-world scenario |
|---|---|
| `cargo run -p cryptolab-core --example aead_encrypt_record` | encrypt a bank customer record with AES-256-GCM (+ envelope keys) |
| `cargo run -p cryptolab-core --example password_storage` | store passwords with Argon2id, not SHA-256 |
| `cargo run -p cryptolab-core --example hybrid_key_exchange` | X25519 + ML-KEM-768 hybrid, like modern TLS — against "harvest now, decrypt later" |
| `cargo run -p cryptolab-core --example sign_release_mldsa` | sign a software release + SBOM with post-quantum ML-DSA |
| `cargo run -p cryptolab-core --example webhook_hmac` | verify a payment webhook: HMAC, constant-time compare, replay window |
| `cargo run -p cryptolab-core --example nonce_reuse_attack` | ⚠ failure: reusing an AES-GCM nonce leaks your plaintext |
| `cargo run -p cryptolab-core --example ecdsa_nonce_reuse` | ⚠ failure: the PlayStation 3 ECDSA bug — one repeated nonce reveals the private key |

Each example explains the threat, the theory, and "what NOT to do" — see [docs/EXAMPLES.md](docs/EXAMPLES.md).
**How should it work?** The [best-practices guide](docs/BEST_PRACTICES.md) gives exact, sourced settings — password
storage (Argon2id parameters, salt, pepper, rehash-on-login), keys and nonces, TLS and post-quantum migration, tokens —
and a section on defending against **AI and AI agents** (phishing-resistant passkeys, deepfake-proof verification,
bot defence, least-privilege agents, prompt-injection hygiene). The
[case studies](docs/CASE_STUDIES.md) connect real incidents to the tabs, and the
[defender playbook](docs/DEFENDER_PLAYBOOK.md) turns them into a checklist per sector.

## Documentation

Start at the **[documentation index](docs/README.md)** — it has reading orders for learners, contributors and
security reviewers.

| | |
|---|---|
| **Why** | [Mission](docs/MISSION.md) · [Case studies](docs/CASE_STUDIES.md) · [Defender playbook](docs/DEFENDER_PLAYBOOK.md) |
| **Do it right** | [Best practices](docs/BEST_PRACTICES.md) · [Real-world examples](docs/EXAMPLES.md) |
| **Learn** | [User guide](docs/USER_GUIDE.md) · [Cryptography primer](docs/CRYPTO_PRIMER.md) · [Real-world examples](docs/EXAMPLES.md) · [Glossary](docs/GLOSSARY.md) · [FAQ](docs/FAQ.md) |
| **Reference** | [Notebook language](docs/NOTEBOOK.md) · [Algorithm Emulator ISA & test bench](docs/EMULATOR.md) |
| **Contribute** | [Contributing](CONTRIBUTING.md) · [Development guide](docs/DEVELOPMENT.md) · [Architecture](docs/ARCHITECTURE.md) · [Decision records](docs/adr/README.md) · [Roadmap](docs/ROADMAP.md) |
| **Security & releases** | [Security policy](SECURITY.md) · [Security model](docs/SECURITY_MODEL.md) · [Releasing & verifying downloads](docs/RELEASING.md) · [Changelog](CHANGELOG.md) |

### Project layout

```text
cryptolab/
├── crates/
│   ├── cryptolab-core/        # all math & crypto — no GUI, unit + property tested
│   │   ├── src/               #   nt, toy, notebook, cipher, emu, hash, bench, ec, lattice, threats
│   │   ├── examples/          #   real-world example programs (vetted crypto + real failures)
│   │   └── tests/             #   property-based "fuzz" tests for every parser + known-answer tests
│   └── cryptolab-app/         # the egui desktop app (library + thin binary)
│       ├── src/app.rs         #   tab bar, saved state, help window, shortcuts, theme
│       ├── src/tabs/          #   one file per workspace tab
│       └── tests/             #   headless GUI smoke + accessibility tests
├── docs/                      # guides, specs, mission, case studies, ADRs, diagrams
├── scripts/                   # build + screenshot helpers
├── build-windows.bat          # Windows build, no Visual Studio needed (run-windows.bat: build + start)
├── install-wsl.bat            # Windows with Smart App Control: build inside WSL (run-wsl.bat: start)
└── deny.toml                  # supply-chain policy (cargo-deny)
```

## Security and quality

A security tool should practise what it preaches:

- **No `unsafe` code** — forbidden workspace-wide by a compiler lint.
- **Sandboxed user code** — Emulator programs run with a step budget, bounds-checked memory and a call-depth limit; the
  Notebook caps nesting, sizes and loop lengths. Bugs become error messages, never crashes.
- **Tested** — unit tests and known-answer tests (FIPS 180-4, FIPS 202, RFC 7914, Speck and XTEA vectors),
  property-based "fuzz" tests for every parser (they already caught and fixed a stack-overflow bug), and headless GUI
  tests for every tab in both themes, including an accessibility audit.
- **Supply chain** — `cargo-deny` (advisories, licenses, sources), Dependabot, CodeQL, a minimum-Rust-version check,
  and releases with `SHA256SUMS.txt`, a CycloneDX **SBOM** and signed **build-provenance attestations**.
- **No network, no telemetry** — files are only read or written through dialogs you open.

Details: [security model](docs/SECURITY_MODEL.md). Found a vulnerability in CryptoLab itself? Please report it
privately — see [SECURITY.md](SECURITY.md).

```bash
cargo test --workspace --locked                                   # everything
cargo clippy --workspace --all-targets --locked -- -D warnings    # lints
cargo fmt --all --check                                           # formatting
cargo deny check                                                  # supply chain
```

## Contributing

CryptoLab is built in the open, and you don't need to be a cryptographer — or even know Rust — to help the mission:

- **Teach:** improve a guide, add an exercise, translate, or report something confusing.
- **Attack:** propose a cipher to break or an Emulator challenge ([issue form](https://github.com/cybergorisrepo-cmyk/cryptolab/issues/new/choose)).
- **Defend:** add a Threat Map entry or a playbook item, with sources.
- **Build:** new attack demos, Notebook functions, real-world examples — see [good first issues](CONTRIBUTING.md#good-first-issues).

Read [CONTRIBUTING.md](CONTRIBUTING.md) to get started, and please follow the
[Code of Conduct](CODE_OF_CONDUCT.md). Questions and ideas go to
[GitHub Discussions](https://github.com/cybergorisrepo-cmyk/cryptolab/discussions); see [SUPPORT.md](SUPPORT.md) and
[GOVERNANCE.md](GOVERNANCE.md).

## Citation

If CryptoLab helps your teaching or research, please cite it — GitHub shows a "Cite this repository" button generated
from [CITATION.cff](CITATION.cff).

## License

CryptoLab is **free and open-source software**, licensed under the
[GNU General Public License v3.0 or later](LICENSE) (`GPL-3.0-or-later`) — the same copyleft family as Linux.
You may use, study, share and change it; if you distribute a modified version, you must share its source code under
the same license. Any contribution you submit is licensed the same way.

CryptoLab is published by **KoolHippo LLC**, which holds the copyright; it was created by Wesly Goris
([CyberGoris](https://github.com/cybergorisrepo-cmyk)).

    Copyright (C) 2026 KoolHippo LLC and CryptoLab contributors

    This program is free software: you can redistribute it and/or modify it under the terms of the GNU General
    Public License as published by the Free Software Foundation, either version 3 of the License, or (at your
    option) any later version. This program is distributed in the hope that it will be useful, but WITHOUT ANY
    WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

## Acknowledgements

Built on the shoulders of [RustCrypto](https://github.com/RustCrypto), [egui](https://github.com/emilk/egui),
[num-bigint](https://github.com/rust-num/num-bigint) and [nalgebra](https://nalgebra.org); post-quantum algorithms
follow NIST FIPS 203, 204 and 205.

## Disclaimer

CryptoLab is provided "as is", for education and research. It is not a security product and has not been audited.
Toy and user-designed constructions are deliberately insecure or unproven. Threat Map scores are illustrative, not a
risk assessment. Always use vetted libraries and standards — and qualified review — to protect real systems and data.
