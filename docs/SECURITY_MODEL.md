# CryptoLab security model

This document describes the **security of the CryptoLab application itself**: what it touches on your computer, what
it trusts, what could go wrong, and which controls are in place. It is written for security reviewers, packagers and
curious users.

It is *not* about the cryptography CryptoLab teaches. Most constructions in the app are weak **on purpose** (see
[§ 7](#7-educational-crypto-is-deliberately-insecure)). How to report a vulnerability is described in
[SECURITY.md](../SECURITY.md).

## Contents

- [1. Summary](#1-summary)
- [2. System overview and trust boundaries](#2-system-overview-and-trust-boundaries)
- [3. What CryptoLab does and does not do](#3-what-cryptolab-does-and-does-not-do)
- [4. Saved state](#saved-state)
- [5. Threat analysis (STRIDE)](#5-threat-analysis-stride)
- [6. Controls in detail](#6-controls-in-detail)
- [7. Educational crypto is deliberately insecure](#7-educational-crypto-is-deliberately-insecure)
- [8. Supply chain and releases](#8-supply-chain-and-releases)
- [9. Out of scope](#9-out-of-scope)
- [10. Residual risks](#10-residual-risks)

## 1. Summary

- CryptoLab is an **offline, single-user desktop program**. It opens **no network connections** at run time, sends
  **no telemetry**, has no accounts and no auto-update.
- The only data it writes on its own is a small **settings file** (your Notebook inputs, Emulator source, theme and
  last tab) in the operating system's per-user app-data folder. `--reset` erases it, `CRYPTOLAB_NO_PERSIST=1`
  runs without touching it, and you can delete it at any time.
- Other files are read or written **only through a native file dialog** in which you choose the path.
- All CryptoLab code is **memory-safe Rust**: `unsafe` code is forbidden by a workspace lint.
- Everything you type is treated as **untrusted input**: the Notebook and the assembler return errors instead of
  panicking, enforce size limits, and user-written cipher programs run in a **sandboxed interpreter** with a step
  budget, bounds-checked memory and a call-depth limit.
- Release binaries are built by GitHub Actions from a tagged commit and published with **SHA-256 checksums, an SBOM and signed build-provenance attestations**; see
  [RELEASING.md](RELEASING.md) for verification. They are **not code-signed**.

## 2. System overview and trust boundaries

```mermaid
flowchart LR
    subgraph USER["Trusted: the user and their OS account"]
        kb["keyboard / mouse input<br/>(Notebook lines, .asm source, hex keys)"]
        dlg["native file dialogs (rfd)<br/>user picks every path<br/>.cln / .md / .casm"]
        browser["default web browser<br/>(only when the user clicks a link)"]
    end

    subgraph APP["CryptoLab process (Rust, unsafe_code = forbid)"]
        direction TB
        ui["egui UI + tabs"]
        subgraph PARSE["Untrusted-input parsers"]
            nbp["Notebook lexer / parser / evaluator<br/>size caps, nesting ≤ 128, Result errors"]
            asm["Emulator assembler<br/>errors with line numbers"]
            hexp["hex / number parsers"]
        end
        subgraph SANDBOX["Emulator sandbox"]
            vm["VM: 16 regs, 1024 words<br/>bounds checks, call depth 64,<br/>step budget 200,000 per block"]
        end
        core["cryptolab-core math<br/>(toy = EXPERIMENTAL, not constant-time)"]
        vetted["vetted RustCrypto crates<br/>AES-GCM, SHA-2/3, RSA, P-256, X25519,<br/>ML-KEM, ML-DSA, Argon2, PBKDF2"]
        ui --> PARSE --> core
        asm --> vm
        ui --> vetted
    end

    subgraph DISK["Local disk"]
        state[("app.ron saved state<br/>OS app-data folder")]
        files[("files the user chose")]
    end

    subgraph SUPPLY["Supply chain (build time only)"]
        crates["crates.io dependencies<br/>Cargo.lock pinned"]
        ci["GitHub Actions<br/>CI + release workflow"]
        rel["release assets<br/>binaries, SHA256SUMS.txt, SBOM"]
    end

    kb -- "TB1: typed input" --> ui
    dlg -- "TB2: path chosen by user" --> files
    ui <-- "TB3: load / save on exit + every 30 s" --> state
    ui -. "TB4: opens URL on click" .-> browser
    crates -- "TB5: compiled in" --> ci --> rel
    rel -- "TB6: user downloads + verifies" --> USER
```

<sub>Source: [`diagrams/security-model.mmd`](diagrams/security-model.mmd) · Rendered: [`security-model.svg`](diagrams/security-model.svg)</sub>

| Boundary | Crosses from → to | What crosses | Main controls |
|---|---|---|---|
| **TB1** | user → app | Notebook expressions, assembly source, hex keys/blocks, numbers in every tab | parsers return `Result` errors; size limits; sandboxed VM; no `unwrap` on user input |
| **TB2** | file system ↔ app | files you open or save: Notebook scripts (`.cln`), session exports (`.md`), Emulator programs (`.casm`) | native dialog — you pick the path; opened content goes through the same parsers as typed input; `.casm` and Notebook script files over 1 MiB are refused, and scripts run at most 5,000 lines; I/O errors are shown in the UI |
| **TB3** | app ↔ app-data folder | the saved-state file `app.ron` | fixed per-user location; deserialisation falls back to defaults on any error; `--reset` / `CRYPTOLAB_NO_PERSIST` |
| **TB4** | app → web browser | the repository URL from the About window | only on an explicit click; a compile-time constant URL |
| **TB5** | dependencies → build | third-party crates | `Cargo.lock` + `--locked`, Dependabot, cargo-deny, CodeQL, CI on three OSes |
| **TB6** | release → user | binaries | checksums, SBOM, build-provenance attestations; unsigned (SmartScreen/Gatekeeper warnings) |

**Assets** worth protecting: the integrity of the user's computer (no code execution, no crashes that lose work), the
user's own work in the Notebook and Emulator, the integrity of the release binaries, and — not least — the user's
*understanding*: CryptoLab must never mislead anyone into thinking a toy construction is secure.

## 3. What CryptoLab does and does not do

| Area | Behaviour |
|---|---|
| Network | **No network access at run time.** No HTTP client, sockets or update checks are compiled into the app. The only network-related action is the "Source code & documentation" link in the About window, which asks the OS to open the repository URL in your default browser when you click it. |
| Telemetry / analytics | **None.** No usage statistics, crash reports or identifiers are collected or sent. |
| Accounts / secrets | None. CryptoLab never asks for passwords, and keys you type in the tabs are demo values held in memory. |
| Files | Read or written **only via native file dialogs** (the `rfd` crate) where you choose the path, plus the saved-state file below. No other paths are touched. Today that means: Notebook scripts (`.cln`/`.txt` open, `.cln` save), Notebook session export (`.md`), and Emulator programs (`.casm`). |
| Saved state | See [§ 4](#saved-state). |
| Processes | CryptoLab does not start other programs (apart from the OS opening a URL on click). |
| Privileges | Runs as a normal user; needs no administrator rights. |
| Background threads | Benchmarks and the emulator test bench run on worker threads so the UI stays responsive. They only compute. |
| Randomness | Vetted algorithms in the Benchmark use the operating-system RNG (`getrandom`). Toy constructions and the Notebook's `randint`/`randprime`/`rsa` use `rand::rng()` (the thread-local CSPRNG); test-bench and attack inputs use a seeded SplitMix64 so reports are reproducible. |
| Platform glue | Windowing, OpenGL and file dialogs come from `eframe`/`winit`/`glow`/`rfd`. These dependencies do contain `unsafe` code internally (to call OS APIs); the `forbid` lint applies to CryptoLab's own crates. |

<a id="saved-state"></a>

## 4. Saved state

CryptoLab uses `eframe`'s built-in persistence. On exit — and automatically every 30 seconds while running — it
writes one [RON](https://github.com/ron-rs/ron) file, `app.ron`, into a per-user folder chosen from the app id
`cryptolab`:

| OS | Folder |
|---|---|
| Windows | `%APPDATA%\cryptolab\data\` (for example `C:\Users\you\AppData\Roaming\cryptolab\data\app.ron`) |
| macOS | `~/Library/Application Support/cryptolab/` |
| Linux / BSD | `$XDG_DATA_HOME/cryptolab/` if `XDG_DATA_HOME` is set to an absolute path, otherwise `~/.local/share/cryptolab/` |

(These paths come from `eframe::storage_dir` in eframe 0.38; they may change if eframe changes them.)

**What is stored** (`SavedState` in [`app.rs`](../crates/cryptolab-app/src/app.rs), key `cryptolab-state-v1`), plus
eframe's own window position/size and egui memory:

| Field | Content |
|---|---|
| `tab` | id of the last open tab |
| `dark` | light/dark theme |
| `notebook_inputs` | every line you entered in the Notebook (inputs only; outputs are recomputed on start-up; at most the first 500 lines are replayed) |
| `emulator` | Emulator source code, key hex and plaintext hex |

**Privacy note:** anything you type in the Notebook or Emulator ends up in this plain-text file. Don't type real
secrets into CryptoLab (you never need to).

**Controls:**

- `cryptolab-app --reset` starts with defaults without loading the saved work, and the next save (within
  30 seconds, and on exit) **overwrites** it with the fresh session — the old Notebook history and Emulator program are
  erased.
- `CRYPTOLAB_NO_PERSIST=1` neither loads nor saves CryptoLab's state, and stops eframe from restoring or saving the
  window position and size (used by screenshots and tests); existing saved work is left untouched.
- In every mode eframe still keeps its own small UI memory (for example which sections are collapsed) in the same
  file; it contains no Notebook or Emulator content.
- To delete your saved work completely, close CryptoLab and delete the folder listed above.
- If the file is missing, corrupted or from an incompatible version, deserialisation fails and the app silently
  starts with defaults (`#[serde(default)]` also tolerates missing fields).

## 5. Threat analysis (STRIDE)

The table uses Microsoft's STRIDE categories. "Likelihood" and "impact" are qualitative for a local educational app.

| # | Category | Threat | Where | Mitigation | Residual risk |
|---|---|---|---|---|---|
| S1 | **Spoofing** | A modified "CryptoLab.exe" distributed by a third party | release (TB6) | official downloads only from GitHub Releases; `SHA256SUMS.txt`; build-provenance attestations that tie each binary to the workflow run and commit | binaries are unsigned, so the OS cannot verify the publisher; users must verify checksums/attestations themselves |
| S2 | Spoofing | A toy cipher being mistaken for a vetted one ("spoofed assurance") | UI | mandatory **EXPERIMENTAL** banner and label on every toy/user-designed construction; vetted algorithms only from reviewed crates, marked with a vetted badge; status line on every screen | users can still copy toy code elsewhere — documented in FAQ and README |
| T1 | **Tampering** | Malicious or corrupted `app.ron` | TB3 | written by eframe in the user's own profile; parsed with `serde`/RON into plain data types; any error → defaults; Notebook inputs are replayed through the same safe evaluator as typed input; Emulator source goes through the assembler and sandbox | an attacker who can write to your profile folder can already do far worse |
| T2 | Tampering | Compromised dependency (typosquatting, malicious update) | TB5 | `Cargo.lock` committed and release builds `--locked`; Dependabot PRs reviewed and tested in CI; cargo-deny checks advisories, licenses and allowed sources (crates.io only); small, well-known dependency set (RustCrypto, egui) | a compromise of a popular upstream crate is not fully preventable |
| T3 | Tampering | Tampered release artifact or workflow | TB6 | artifacts built only by the release workflow from a `v*` tag; checksums computed in CI; provenance and SBOM attestations; least-privilege workflow `permissions`; CodeQL scans the workflows | GitHub account or Actions compromise |
| R1 | **Repudiation** | — | — | Not applicable: no multi-user actions, no transactions. Git history and signed tags (recommended for maintainers) record who released what. | — |
| I1 | **Information disclosure** | Notebook/Emulator inputs persisted in plain text | TB3 | documented above; `--reset` erases it, `CRYPTOLAB_NO_PERSIST` avoids writing it; nothing leaves the machine | don't type real secrets |
| I2 | Information disclosure | Data sent over the network | — | no network code at run time; no telemetry | — |
| I3 | Information disclosure | Timing side channels in toy math | core | **accepted by design** — see [§ 7](#7-educational-crypto-is-deliberately-insecure); vetted algorithms come from constant-time-oriented RustCrypto implementations | none for real data, because no real secrets are processed |
| D1 | **Denial of service** | Expression that consumes huge CPU/memory (`2^99999999`, `primes(10^12)`, `range(0, 10^9)`, `table` inside `table`) | TB1 Notebook | hard limits checked *before* work: power ≤ 4,000,000 result bits, `primes` ≤ 10⁶, `range` ≤ 100,000, `factorial` ≤ 5000, `randprime` ≤ 4096 bits, `rsa` ≤ 2048 bits/prime, `dlog` p < 2⁴⁴, `table`/`map` ≤ 10,000 evaluations and not nestable, plots ≤ 100,000 points, Pollard-rho iteration budget; see [NOTEBOOK.md § 10](NOTEBOOK.md#10-limits) | some allowed inputs are still slow (e.g. `factor` of a large semiprime runs until its budget is spent; very large `randprime` in debug builds); the UI may be busy for that time but no data is lost |
| D2 | Denial of service | Infinite loop / runaway recursion / out-of-bounds access in a user cipher | TB1 Emulator | sandboxed interpreter: 200,000 steps per block (2,000,000 for `setup` and the debugger), 64-deep call stack, bounds-checked memory, code not writable; faults are reported with line numbers | test bench work is bounded but can take seconds; it runs on a worker thread |
| D3 | Denial of service | Parser crash (panic) or stack overflow on malformed input | TB1, TB2 | no `unwrap`/`expect` on user input; expression nesting limited to 128 levels (a stack overflow on 10,000 `(` was found by the fuzz tests and fixed); property-based tests (proptest, `tests/fuzz_parsers.rs`) feed random and mutated input to the Notebook, assembler, `.casm`/hex/number parsers and assert they never panic | fuzzing reduces but cannot eliminate bugs — please report any panic |
| E1 | **Elevation of privilege** | Memory corruption leading to code execution | process | Rust memory safety; `unsafe_code = "forbid"` in every CryptoLab crate; no FFI in CryptoLab code; the VM is an interpreter, not a JIT | `unsafe` inside dependencies (windowing, OpenGL, OS dialogs) |
| E2 | Elevation of privilege | User program escaping the emulator | Emulator | no I/O instructions, no syscalls, no host memory access: the VM only reads/writes its own `Vec<u32>` through checked indexing | — |

## 6. Controls in detail

### 6.1 `unsafe` is forbidden

The workspace `Cargo.toml` sets:

```toml
[workspace.lints.rust]
unsafe_code = "forbid"
```

and both crates opt in with `[lints] workspace = true`. `forbid` (unlike `deny`) cannot be overridden by an
`#[allow]` further down, so any `unsafe` block in CryptoLab's own code is a compile error. See
[ADR 0005](adr/0005-forbid-unsafe-code.md).

### 6.2 Errors instead of panics

Every function that handles user input returns `Result<_, String>` with a readable message, which the UI shows in
red. The contribution rules ([CONTRIBUTING.md](../CONTRIBUTING.md)) forbid `unwrap()`/`expect()` on user input or file
I/O.

### 6.3 Resource limits in the Notebook

Limits are checked before any expensive computation begins. The complete list is in
[NOTEBOOK.md § 10](NOTEBOOK.md#10-limits).

### 6.4 The emulator sandbox

See [EMULATOR.md § 8](EMULATOR.md#8-sandbox-limits-and-faults) and [ADR 0004](adr/0004-sandboxed-vm-for-user-algorithms.md).
In short: a pure interpreter over 16 registers and a 1024-word `Vec<u32>`; every `ld`/`st` uses checked indexing;
S-box table sizes are verified at assembly time; a step budget, a call-depth limit and an "end of program" check turn
every runaway program into a fault.

### 6.5 Property-based testing of parsers

Parsers that accept free text (Notebook lexer/parser/evaluator, emulator assembler and VM, hex and number parsers)
are exercised by [`crates/cryptolab-core/tests/fuzz_parsers.rs`](../crates/cryptolab-core/tests/fuzz_parsers.rs) with
[proptest](https://crates.io/crates/proptest), which generates random strings, structured expressions, random
assembly programs and mutated templates, and checks properties such as "never panics" and "round-trips". These tests
already found one real bug — deeply nested input overflowing the stack — now prevented by the 128-level nesting
limit. Combined with the unit tests and the headless GUI smoke tests (`crates/cryptolab-app/tests/gui_smoke.rs`, which
render every tab in both themes), this is the project's substitute for a continuous fuzzing service. See [DEVELOPMENT.md](DEVELOPMENT.md#testing-strategy).

### 6.6 Vetted algorithms only from reviewed crates

All "real" cryptography (AES-256-GCM, SHA-256/512, SHA3-256/512, RSA-OAEP/PSS, ECDSA P-256, X25519, ML-KEM, ML-DSA,
PBKDF2-HMAC-SHA256, Argon2id) is called through RustCrypto/dalek crates; CryptoLab never implements a production algorithm itself. The Speck and XTEA
emulator templates are reimplementations for teaching and are labelled EXPERIMENTAL.

## 7. Educational crypto is deliberately insecure

CryptoLab's purpose is to show how cryptography works *and how it breaks*. Therefore:

- **Toy constructions are insecure by design**: textbook RSA without padding, tiny Diffie–Hellman groups, toy LWE,
  small-field elliptic curves, Cipher Sandbox SPNs and user-designed emulator ciphers.
- **The number-theory code is not constant-time.** `num-bigint` operations, square-and-multiply, Miller–Rabin,
  baby-step giant-step and the VM all take time (and memory access patterns) that depend on secret values. On a real
  system that would leak keys through timing or cache side channels.

This is acceptable because CryptoLab **never processes real secrets**: keys and messages are demo values typed by the
user, nothing is transmitted, and there is no attacker co-located with a victim's secret. Making the toy code
constant-time would also make it far harder to read, which defeats its teaching purpose.

The **EXPERIMENTAL labelling policy** is how the project keeps this safe ([ADR 0006](adr/0006-experimental-labelling-policy.md)):

1. Every toy or user-designed construction shows `widgets::experimental_banner` with the text
   *"EXPERIMENTAL — educational only, not for production."* (constant `cryptolab_core::EXPERIMENTAL`).
2. Wherever sensible, the UI names the vetted alternative: AES-256-GCM, SHA-3, X25519, ML-KEM, ML-DSA, SLH-DSA, and
   Argon2id for passwords.
3. A status line on every screen repeats the rule.
4. Code review rejects wording that presents homemade crypto as secure. A missing label is treated as a security bug
   (see [SECURITY.md](../SECURITY.md)).

Reports such as "textbook RSA is breakable" or "the toy math has timing leaks" are therefore **not vulnerabilities**.

## 8. Supply chain and releases

| Control | Purpose |
|---|---|
| `Cargo.lock` committed, `--locked` release builds | binaries contain exactly the reviewed dependency versions |
| Dependabot ([`.github/dependabot.yml`](../.github/dependabot.yml)) | weekly update PRs for Cargo crates (RustCrypto and egui grouped) and GitHub Actions |
| cargo-deny ([`deny.toml`](../deny.toml), CI job `cargo-deny`) | RustSec advisories (vulnerabilities and unsound crates anywhere in the tree, unmaintained direct dependencies), a license allow-list, banned/duplicate crates, and crates only from crates.io — checked for every shipped target (Windows GNU/MSVC, Linux, macOS) |
| CodeQL ([`codeql.yml`](../.github/workflows/codeql.yml)) | static analysis of the Rust code and of the workflow files (script injection, over-broad permissions) |
| CI on Linux, Windows, macOS | `fmt`, `clippy -D warnings`, unit/property/known-answer/GUI/doc tests, every real-world example, MSRV check, `rustdoc -D warnings`, a Windows GNU-toolchain build — all with `--locked` |
| Least-privilege workflows | `permissions: contents: read` by default; only the release job may write contents and create attestations |
| SHA-256 checksums | `SHA256SUMS.txt` attached to every release |
| SBOM | CycloneDX JSON SBOMs (`cryptolab-app.sbom.cdx.json`, `cryptolab-core.sbom.cdx.json`) listing every compiled-in crate with version, license and checksum |
| Build provenance + SBOM attestations | signed statements (Sigstore, via GitHub) that each binary was built by this repository's release workflow from a specific commit, and which SBOM describes it; verify with `gh attestation verify` |
| Unsigned binaries | no Authenticode/Apple signature yet — Windows SmartScreen and macOS Gatekeeper warn on first launch; see [FAQ](FAQ.md#windows-shows-windows-protected-your-pc-is-cryptolab-safe) |

How users verify a download is described in [RELEASING.md § Verifying a release](RELEASING.md#verifying-a-release).

## 9. Out of scope

- Attackers who already control your user account or operating system.
- Security of the cryptographic *algorithms* taught by the app (they are either vetted standards or deliberately weak).
- Side-channel resistance of toy code (see § 7).
- Third-party forks or repackaged builds.
- Physical attacks and multi-user shared machines (the saved-state file is protected only by OS file permissions).

## 10. Residual risks

| Risk | Why it remains | What you can do |
|---|---|---|
| Unsigned binaries | code signing certificates cost money and need key management | verify `SHA256SUMS.txt` and attestations, or build from source |
| Slow-but-allowed inputs | some computations within the limits can take seconds to minutes | wait, or restart the app; report reproducible cases |
| Bugs in dependencies (including `unsafe` in GUI crates) | outside the project's control | keep CryptoLab updated; Dependabot + cargo-deny surface advisories |
| Plain-text saved state | convenience feature | don't type real secrets; delete the folder from [§ 4](#saved-state) to remove saved work |
| Users copying toy code into real systems | education can't prevent misuse | labelling policy, FAQ, primer |
