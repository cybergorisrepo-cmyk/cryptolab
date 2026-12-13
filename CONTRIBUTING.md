# Contributing to CryptoLab

Thanks for your interest in CryptoLab! By participating you agree to follow our [Code of Conduct](CODE_OF_CONDUCT.md).

> **Our mission:** CryptoLab is an open workbench where people learn, design and attack cryptography — so we can
> defend our infrastructure against AI-accelerated attacks. ([Why, and how it works](docs/MISSION.md).)

> [!IMPORTANT]
> **The EXPERIMENTAL rule is not optional.** Every toy, textbook or user-designed construction must be labelled
> **"EXPERIMENTAL — educational only, not for production"**, and nothing may present homemade crypto as secure.
> Real protection always means vetted standards from reviewed crates. Details [below](#the-experimental-labeling-rule).

## Ways to contribute

### No Rust needed

| Contribution | How |
|---|---|
| **Threat Map entries** — a new attack (especially AI-accelerated ones) and the defences that stop it, with sources | the *Threat Map entry* issue form |
| **Challenges and ciphers to break** — an Emulator `.casm` program with an intended weakness, or a challenge idea | the *New challenge* issue form, or *Show and tell* in Discussions |
| **Exercises and teaching material** — "Try this" exercises, Notebook scripts (`.cln`), lesson plans | a pull request to [docs/USER_GUIDE.md](docs/USER_GUIDE.md) or a Discussion |
| **Docs and primer** — fix errors, clarify, add sources | the *Documentation improvement* form, or edit the Markdown directly |
| **Translations** of the primer, user guide or glossary | open an issue first so we can agree on file layout |
| **Testing and bug reports** — try CryptoLab on your OS, break it, report what you find | the *Bug report* form (vulnerabilities: [SECURITY.md](SECURITY.md)) |
| **Answer questions** in GitHub Discussions | |

### With Rust

| Contribution | Where to start |
|---|---|
| **Attack demos** (nonce reuse, padding oracle, differential trail, timing leak, …) | core logic in `cryptolab-core`, UI in a tab — [docs/DEVELOPMENT.md § 4](docs/DEVELOPMENT.md#4-how-to-add-a-tab) |
| **Notebook functions** | [docs/DEVELOPMENT.md § 5](docs/DEVELOPMENT.md#5-how-to-add-a-notebook-function) |
| **Emulator instructions, templates, challenges** | [docs/DEVELOPMENT.md § 6](docs/DEVELOPMENT.md#6-how-to-add-an-emulator-instruction), `emu::TEMPLATES`, `emu::CHALLENGES` |
| **Threat Map data** | `crates/cryptolab-core/src/threats.rs` (static data) |
| **New tabs** | discuss in an issue first; see the [roadmap](docs/ROADMAP.md) |
| **Tests** (proptest properties, GUI smoke tests), accessibility, performance | `crates/*/tests/` |

## Good first issues

Look for issues labelled [`good first issue`](https://github.com/cybergorisrepo-cmyk/cryptolab/labels/good%20first%20issue).
Ideas if none are open:

1. Add a `jacobi(a, n)` (Jacobi symbol) function to the Notebook, with tests and a NOTEBOOK.md entry.
2. Add a `gcd` step-count example comparing Euclid with consecutive Fibonacci numbers to the user guide.
3. Add a Notebook example button that demonstrates the birthday bound with `randint` and `table`.
4. Write a "Toy SPN, 2 rounds" Emulator template that fails the avalanche test, for comparison with the 10-round one.
5. Add a Threat Map attack with sources, e.g. "MFA fatigue / push bombing", mapped to passkeys and number matching.
6. Add `--tab` aliases (e.g. `hashes`, `rsa`) and extend the `tab_ids_round_trip` test.
7. Add a proptest property that `crt` results satisfy every congruence.
8. Add a glossary entry and primer paragraph for "nonce misuse resistance" (AES-GCM-SIV, RFC 8452).
9. Translate the [glossary](docs/GLOSSARY.md) into another language (open an issue first for the file layout).
10. Take a light-theme screenshot of each tab (`SHOT_ARGS=--light scripts/screenshot.sh …`) and check contrast.

## Labels

Labels are defined in [`.github/labels.yml`](.github/labels.yml): `good first issue`, `help wanted`, `type:*`,
`area:*` (one per tab), `mission:defense`, `security`, `docs`. Maintainers keep the repository's labels in sync with
that file using a label-sync tool — for example the
[`EndBug/label-sync`](https://github.com/EndBug/label-sync) or
[`crazy-max/ghaction-github-labeler`](https://github.com/crazy-max/ghaction-github-labeler) GitHub Action, or the
`github-label-sync` CLI. To add or rename a label, edit `labels.yml` in a pull request; don't create labels by hand in
the GitHub UI, or the next sync will remove them.

## Development setup

1. Install the Rust stable toolchain — see [Building it yourself in the install guide](docs/INSTALL.md#building-it-yourself) for Windows, macOS and
   Linux instructions (including the system libraries egui needs on Linux).
   - **Windows:** no Visual Studio needed. Either double-click `build-windows.bat` once (it installs Rust with the
     `x86_64-pc-windows-gnu` toolchain and, if missing, the small WinLibs MinGW-w64 tools that provide `dlltool`), or
     install Rust manually with `rustup-init.exe -y --default-host x86_64-pc-windows-gnu` plus a MinGW-w64 toolchain
     on `PATH` (see [DEVELOPMENT.md](docs/DEVELOPMENT.md#windows-no-visual-studio-needed)). If your rustup already defaults to MSVC without the
     Build Tools, run `rustup default stable-x86_64-pc-windows-gnu`. The MSVC toolchain still works if you have the
     Visual C++ Build Tools (`build-windows.bat -Msvc` can install them via winget).
   - **macOS / Linux:** `scripts/build-macos-linux.sh` installs Rust if missing and checks the platform prerequisites
     (Apple command-line tools / egui system libraries).
2. Clone and run:

   ```bash
   git clone https://github.com/cybergorisrepo-cmyk/cryptolab.git
   cd cryptolab
   cargo run                     # debug build (faster to compile)
   cargo run -- --tab notebook   # open a specific tab
   ```

3. Before every push, run the same checks as CI:

   ```bash
   cargo fmt --all
   cargo clippy --workspace --all-targets --locked -- -D warnings
   cargo test --workspace --all-targets --locked
   cargo test --workspace --doc --locked
   ```

   More commands (docs, MSRV, `cargo deny check`, screenshots) are in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

Useful extras: `rustup component add clippy rustfmt` (if missing) and an editor with
[rust-analyzer](https://rust-analyzer.github.io/).

## Project layout

```
cryptolab/
  Cargo.toml, Cargo.lock   # workspace (version, MSRV 1.95, lints: unsafe_code = "forbid"), pinned deps
  deny.toml                # cargo-deny policy: advisories, licenses, bans, sources
  build-windows.bat, run-windows.bat, install-wsl.bat, run-wsl.bat, scripts/   # build, WSL + screenshot scripts
  crates/
    cryptolab-core/        # all math & crypto logic — NO GUI code
      src/nt.rs toy.rs notebook.rs cipher.rs emu.rs hash.rs bench.rs ec.rs lattice.rs threats.rs
      tests/fuzz_parsers.rs        # proptest "fuzz" tests for every parser + math identities
      tests/known_answers.rs       # known-answer + error-path tests (nt, toy, ec, lattice)
      examples/*.rs                # real-world examples (vetted crypto + real failures); CI runs them all
    cryptolab-app/         # egui desktop app = library + thin binary
      src/main.rs          # binary: command line (--tab, --reset, --light/--dark, --help, --version)
      src/lib.rs           # library root (so tests can drive the UI)
      src/app.rs           # tab bar + routing for the 9 tabs, saved state, About/help (F1), shortcuts, theme
      src/widgets.rs       # shared UI helpers (header, experimental_banner, vetted_badge, ...)
      src/tabs/*.rs        # number_theory, notebook, cipher_sandbox, emulator, hash_lab,
                           # benchmark, elliptic, lattice, threat_map
      tests/gui_smoke.rs   # headless GUI tests (egui_kittest), incl. an accessibility audit
  docs/                    # index, mission, user guide, references, primer, security model, ADRs, diagrams
  .github/                 # CI, release + CodeQL workflows, shared setup action, issue/discussion forms, CODEOWNERS, labels
```

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md#2-repository-layout) for the full tree and
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for diagrams.

## Code style

- **Formatting:** `rustfmt` with the repository's [`rustfmt.toml`](rustfmt.toml) (`max_width = 120`). CI fails on
  unformatted code.
- **Lints:** `cargo clippy --workspace --all-targets --locked -- -D warnings` must pass — zero warnings.
- **Comments:** many users and contributors are learning Rust and cryptography at the same time. Explain the *why*,
  name the math (e.g. "Fermat's little theorem", "square-and-multiply"), and link to standards where relevant.
- **No panics on user input:** avoid `unwrap()` / `expect()` on anything a user typed; return `Result<_, String>` with
  a friendly message instead.
- **Keep the UI responsive:** long computations go on a `std::thread` and report back via a channel or
  `Arc<Mutex<..>>`, calling `ctx.request_repaint()` while running.

## Tests are required

- New logic in `cryptolab-core` must come with unit tests (`#[cfg(test)] mod tests` in the same file).
- Prefer known-answer tests from textbooks or standards (e.g. RSA with p = 61, q = 53, e = 17 → d = 2753).
- Bug fixes should include a test that fails without the fix.

## The EXPERIMENTAL labeling rule

This rule is not optional:

- **Any toy, textbook or user-designed construction** (textbook RSA, tiny DH groups, custom ciphers, toy LWE, small
  curves, ...) must be clearly labeled **"EXPERIMENTAL — educational only, not for production"**. In the GUI, call
  `widgets::experimental_banner(ui)`; in code, use the constant `cryptolab_core::EXPERIMENTAL`.
- **Never present homemade crypto as secure.** Wherever it makes sense, point to the vetted alternative:
  AES-256-GCM, SHA-3, X25519, ML-KEM, ML-DSA, SLH-DSA.
- Real algorithms (e.g. in the Benchmark tab) must come from established, reviewed crates (RustCrypto etc.), never
  from our own implementations.

Pull requests that blur this line will be asked to change.

## How to add a new tab

1. **Core logic first.** Put the math in `crates/cryptolab-core` (a new module `src/x.rs`, declared in `src/lib.rs`)
   with unit tests. No egui types in the core crate.
2. **Create the tab** `crates/cryptolab-app/src/tabs/x.rs`:

   ```rust
   use crate::widgets;

   #[derive(Default)]
   pub struct XTab {
       // the tab's state (inputs, cached results, ...)
   }

   impl XTab {
       pub fn ui(&mut self, ui: &mut egui::Ui) {
           egui::ScrollArea::vertical().show(ui, |ui| {
               widgets::header(ui, "X Lab", "one-line description");
               // ... call into cryptolab_core::x here ...
           });
       }
   }
   ```

3. **Register it** in `crates/cryptolab-app/src/tabs/mod.rs` (`pub mod x;`).
4. **Wire it into `crates/cryptolab-app/src/app.rs`:** add a variant to the `Tab` enum and to `Tab::ALL`, give it a
   label in `Tab::label`, a command-line name in `Tab::from_arg`, a field in `CryptoLabApp` (initialised in `new`),
   and a match arm in `ui`.
5. Make the tab's **default state meaningful** (pre-computed demo values, visible charts) — first impressions matter.
6. Add a section to [docs/USER_GUIDE.md](docs/USER_GUIDE.md) and the Features table in the README, and a screenshot in
   `docs/screenshots/` (on Linux: `scripts/screenshot.sh <tab> docs/screenshots/<tab>.png`).

## Pull requests

- Fork, create a branch (`feat/…`, `fix/…`, `docs/…`), keep PRs focused. For bigger changes, open an issue or
  Discussion first — see [GOVERNANCE.md](GOVERNANCE.md) for how decisions are made.
- Fill in the pull-request template checklist.
- Update [CHANGELOG.md](CHANGELOG.md) under **Unreleased**.
- By submitting a contribution you agree that it is licensed under the GNU GPL v3 or later (GPL-3.0-or-later), as described in the
  [README](README.md#license).

## Reporting bugs and security issues

- Normal bugs, feature ideas, challenges, Threat Map entries and docs fixes: open an issue using the
  [issue forms](https://github.com/cybergorisrepo-cmyk/cryptolab/issues/new/choose). Questions: GitHub Discussions
  ([SUPPORT.md](SUPPORT.md)).
- Vulnerabilities in the app itself: **do not open a public issue** — follow [SECURITY.md](SECURITY.md).
