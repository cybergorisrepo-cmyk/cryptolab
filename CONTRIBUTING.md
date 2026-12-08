# Contributing to CryptoLab

Thanks for your interest in CryptoLab! Bug reports, new exercises, documentation fixes, new algorithms and whole new
tabs are all welcome. By participating you agree to follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

1. Install the Rust stable toolchain — see [Quick start in the README](README.md#quick-start) for Windows, macOS and
   Linux instructions (including the system libraries egui needs on Linux).
   - **Windows:** no Visual Studio needed. Either double-click `build-windows.bat` once (it installs Rust with the
     `x86_64-pc-windows-gnu` toolchain, which ships its own MinGW linker), or install Rust manually with
     `rustup-init.exe -y --default-host x86_64-pc-windows-gnu`. If your rustup already defaults to MSVC without the
     Build Tools, run `rustup default stable-x86_64-pc-windows-gnu`. The MSVC toolchain still works if you have the
     Visual C++ Build Tools (`build-windows.bat -Msvc` can install them via winget).
   - **macOS / Linux:** `scripts/build-macos-linux.sh` installs Rust if missing and checks the platform prerequisites
     (Apple command-line tools / egui system libraries).
2. Clone and run:

   ```bash
   git clone https://github.com/CyberGoris/cryptolab.git
   cd cryptolab
   cargo run                     # debug build (faster to compile)
   cargo run -- --tab notebook   # open a specific tab
   ```

3. Before every push, run the same checks as CI:

   ```bash
   cargo fmt --all
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```

Useful extras: `rustup component add clippy rustfmt` (if missing) and an editor with
[rust-analyzer](https://rust-analyzer.github.io/).

## Project layout

```
crates/
  cryptolab-core/   # all math & crypto logic — NO GUI code — with unit tests
    src/nt.rs, toy.rs, notebook.rs, cipher.rs, bench.rs, ec.rs, lattice.rs, threats.rs
  cryptolab-app/    # egui desktop app
    src/main.rs     # entry point, --tab argument
    src/app.rs      # CryptoLabApp, Tab enum, tab bar and routing
    src/widgets.rs  # shared UI helpers (header, section, experimental_banner, ...)
    src/tabs/*.rs   # one file per workspace tab
docs/               # ARCHITECTURE.md, USER_GUIDE.md, diagrams/, screenshots/
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for diagrams.

## Code style

- **Formatting:** `rustfmt` with the repository's [`rustfmt.toml`](rustfmt.toml) (`max_width = 120`). CI fails on
  unformatted code.
- **Lints:** `cargo clippy --workspace --all-targets -- -D warnings` must pass — zero warnings.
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

- Fork, create a branch (`feat/…`, `fix/…`, `docs/…`), keep PRs focused.
- Fill in the pull-request template checklist.
- Update [CHANGELOG.md](CHANGELOG.md) under **Unreleased**.
- By submitting a contribution you agree that it is dual-licensed under MIT OR Apache-2.0, as described in the
  [README](README.md#license).

## Reporting bugs and security issues

- Normal bugs and feature ideas: open an issue using the templates.
- Vulnerabilities in the app itself: **do not open a public issue** — follow [SECURITY.md](SECURITY.md).
