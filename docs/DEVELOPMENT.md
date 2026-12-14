# Development guide

Everything you need to build, test, debug and extend CryptoLab. Read [CONTRIBUTING.md](../CONTRIBUTING.md) first for
the project rules (EXPERIMENTAL labelling, no panics on user input, tests required) and the pull-request process;
this guide is the practical companion. [ARCHITECTURE.md](ARCHITECTURE.md) explains how the pieces fit together.

## Contents

- [1. Set up your machine](#1-set-up-your-machine)
- [2. Repository layout](#2-repository-layout)
- [3. Everyday commands](#3-everyday-commands)
- [4. How to add a tab](#4-how-to-add-a-tab)
- [5. How to add a Notebook function](#5-how-to-add-a-notebook-function)
- [6. How to add an emulator instruction](#6-how-to-add-an-emulator-instruction)
- [7. Coding conventions](#7-coding-conventions)
- [8. Testing strategy](#testing-strategy)
- [9. Screenshots](#9-screenshots)
- [10. Debugging tips](#10-debugging-tips)

## 1. Set up your machine

CryptoLab needs the **stable Rust toolchain, version 1.95 or newer** (the MSRV, set by `rust-version` in
[`Cargo.toml`](../Cargo.toml); egui 0.38 requires it) plus `clippy` and `rustfmt`:

```bash
rustup update stable
rustup component add clippy rustfmt
```

An editor with [rust-analyzer](https://rust-analyzer.github.io/) (VS Code, RustRover, Neovim, Helix, Zed …) is
strongly recommended.

### Windows (no Visual Studio needed)

The project builds with Rust's **GNU toolchain** (`x86_64-pc-windows-gnu`), so you don't need the multi-gigabyte
Visual C++ Build Tools. See [ADR 0003](adr/0003-gnu-toolchain-on-windows.md) for why. One extra piece is needed:
recent Windows API crates (`windows-link`, pulled in by egui's windowing/clipboard/GPU crates) use `raw-dylib`, which on
the GNU toolchain calls binutils' **`dlltool`** and its assembler. The copy shipped inside Rust's GNU toolchain can't run
its assembler ([known issue](https://users.rust-lang.org/t/error-error-calling-dlltool-dlltool-exe-program-not-found/124236)),
so a standalone **MinGW-w64** toolchain (e.g. [WinLibs](https://winlibs.com) or MSYS2) must be on `PATH`. The build
script handles this for you.

- **Easiest:** double-click `build-windows.bat` in the repository root. It runs
  [`scripts/build-windows.ps1`](../scripts/build-windows.ps1), which installs `rustup` with the GNU host if Rust is
  missing, installs the `stable-x86_64-pc-windows-gnu` toolchain, runs `cargo build --release` and copies the result
  to `dist\CryptoLab.exe`. If no working `dlltool.exe` + `as.exe` is found (on `PATH`, in a winget WinLibs package,
  or in `C:\msys64\ucrt64\bin`, `C:\msys64\mingw64\bin`, `C:\mingw64\bin`, `C:\winlibs\mingw64\bin`), it offers to
  install WinLibs with `winget install -e --id BrechtSanders.WinLibs.POSIX.UCRT` (per-user, no admin) and adds its
  `bin` folder to `PATH` for that window only. `run-windows.bat` does the same and starts the app.
  Options (pass them to the `.bat` or the `.ps1`): `-Run`, `-Yes` (answer yes to install questions), `-Msvc` (use the
  MSVC toolchain; offers to install the Build Tools with `winget`, asking first), `-NoInstall` (fail instead of
  installing anything).
- **Manual:** install Rust with `rustup-init.exe -y --default-host x86_64-pc-windows-gnu`, open a new terminal, then
  use `cargo` normally. If your rustup already defaults to MSVC without the Build Tools, run
  `rustup default stable-x86_64-pc-windows-gnu`.
- **MSVC** works too if you have the Visual C++ Build Tools installed.

Git for Windows' bash or PowerShell are both fine for the commands below.

### Windows with Smart App Control: use WSL

Windows 11 **Smart App Control** blocks unsigned programs and has no per-app exceptions. A Rust build compiles and runs
small unsigned helper programs (build scripts), so with Smart App Control **on**, a native Windows build fails with
`An Application Control policy has blocked this file. (os error 4551)`. `build-windows.bat` detects this (it only *reads*
the setting) and stops early. We don't recommend turning Smart App Control off just for CryptoLab — depending on your
Windows version that may need a reset to undo. Instead, build and run the Linux version inside **WSL**; on Windows 11
its window appears on your normal desktop (WSLg).

In PowerShell, if WSL isn't installed yet (needs administrator rights and a reboot): `wsl --install -d Ubuntu`.
Then, in the Ubuntu terminal:

```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config git \
  libxkbcommon-dev libgl1-mesa-dev libx11-dev libxcursor-dev libxrandr-dev libxi-dev libwayland-dev
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
# Clone from your Windows copy into the Linux file system (much faster than building on /mnt/c):
USER_WINDOWS=$(cmd.exe /c 'echo %USERNAME%' 2>/dev/null | tr -d '\r')   # your Windows user name
git clone "/mnt/c/Users/$USER_WINDOWS/Documents/CryptoLab" ~/CryptoLab
cd ~/CryptoLab
cargo run --release
```

If the window is blank or crashes, try `LIBGL_ALWAYS_SOFTWARE=1 cargo run --release`. Your Linux build saves its work in
`~/.local/share/cryptolab/`. The long-term fix is code-signed Windows releases ([roadmap](ROADMAP.md)).

### macOS

```bash
xcode-select --install                                           # Apple command-line tools (linker)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # Rust
```

Or run `scripts/build-macos-linux.sh`, which installs Rust if missing, checks the prerequisites and writes
`dist/cryptolab` (add `--run` to start it).

### Linux (Debian/Ubuntu; adapt package names for other distributions)

egui needs windowing and OpenGL development libraries:

```bash
sudo apt-get install -y build-essential pkg-config \
  libxkbcommon-dev libgl1-mesa-dev libx11-dev libxcursor-dev libxrandr-dev libxi-dev libwayland-dev
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

`scripts/build-macos-linux.sh` checks for these libraries too. For headless screenshots you also need `xvfb` and
`imagemagick` (see [§ 9](#9-screenshots)).

## 2. Repository layout

```text
cryptolab/
├── Cargo.toml                  workspace: members, shared metadata, lints (unsafe_code = "forbid"), release profile
├── Cargo.lock                  pinned dependency versions (committed)
├── rustfmt.toml                max_width = 120, edition 2024
├── deny.toml                   cargo-deny policy: advisories, licenses, bans, sources
├── build-windows.bat           Windows: build dist\CryptoLab.exe (GNU toolchain)
├── run-windows.bat             Windows: build and start
├── install-wsl.bat             Windows with Smart App Control: build inside WSL (Ubuntu)
├── run-wsl.bat                 Windows: start the WSL build (window appears through WSLg)
├── crates/
│   ├── cryptolab-core/         pure library — all math and crypto, NO GUI code
│   │   ├── src/
│   │   │   ├── lib.rs          module list + EXPERIMENTAL constant
│   │   │   ├── nt.rs           number theory (gcd, modpow, Miller–Rabin, factoring, CRT, dlog …)
│   │   │   ├── toy.rs          textbook RSA / Diffie–Hellman (EXPERIMENTAL)
│   │   │   ├── notebook.rs     Notebook language: lexer, parser, evaluator, FUNCTIONS table
│   │   │   ├── cipher.rs       Cipher Sandbox toy SPN + statistical tests (EXPERIMENTAL)
│   │   │   ├── emu.rs          Algorithm Emulator: assembler, VM, test bench, templates (EXPERIMENTAL)
│   │   │   ├── hash.rs         Hash & Password Lab logic
│   │   │   ├── bench.rs        benchmarks of vetted algorithms (RustCrypto)
│   │   │   ├── ec.rs           elliptic curves over ℝ and small F_p
│   │   │   ├── lattice.rs      2D lattices + toy LWE (EXPERIMENTAL)
│   │   │   └── threats.rs      Threat Map knowledge base (static data)
│   │   ├── examples/           real-world example programs (vetted crypto + two real failures)
│   │   └── tests/
│   │       ├── fuzz_parsers.rs     property-based "fuzz" tests (proptest) for every parser + math identities
│   │       └── known_answers.rs    known-answer + error-path tests for nt, toy, ec and lattice
│   └── cryptolab-app/          the egui desktop app
│       ├── assets/             icon-256.png (window/splash icon), icon.ico (embedded in the .exe by build.rs)
│       ├── src/
│       │   ├── main.rs         binary: command line (--tab, --reset, --light/--dark, --help, --version), window options
│       │   ├── lib.rs          library root (so tests can drive the UI)
│       │   ├── app.rs          CryptoLabApp: tab bar, status bar, About/help (F1), shortcuts, theme, saved state
│       │   ├── startup.rs      log file, friendly problem messages, launch splash
│       │   ├── widgets.rs      shared UI helpers: header, section, experimental_banner, vetted_badge, note …
│       │   └── tabs/           one file per tab + mod.rs
│       └── tests/gui_smoke.rs  headless GUI smoke tests (egui_kittest), incl. an accessibility audit
├── docs/                       this documentation, diagrams/ (.mmd + .svg), screenshots/, adr/
├── scripts/
│   ├── build-windows.ps1       Windows build script used by the .bat files
│   ├── build-macos-linux.sh    macOS/Linux build script
│   ├── install-wsl.sh          WSL build script used by install-wsl.bat
│   ├── package-macos.sh        release packaging: CryptoLab.app in CryptoLab-Mac.dmg and CryptoLab-macOS.zip
│   ├── package-linux.sh        release packaging: CryptoLab-Linux-x86_64.tar.gz (binary, icon, menu entry)
│   ├── package-appimage.sh     release packaging: CryptoLab-Linux.AppImage
│   └── screenshot.sh           headless screenshot of one tab (Linux)
├── packaging/                  windows/CryptoLab.nsi (NSIS installer), macos/Info.plist + CryptoLab.icns, linux/ (.desktop, icon, install.sh)
├── site/                       the download page (published to GitHub Pages by .github/workflows/pages.yml)
└── .github/
    ├── actions/install-egui-deps/  shared CI step: Linux system libraries for egui
    ├── workflows/ci.yml        fmt, clippy, tests on 3 OSes, MSRV, rustdoc, examples, cargo-deny, windows-gnu build
    ├── workflows/codeql.yml    CodeQL static analysis (Rust + workflows)
    ├── workflows/release.yml   release binaries, checksums, SBOM, provenance
    ├── dependabot.yml          weekly dependency updates
    └── ISSUE_TEMPLATE/, PULL_REQUEST_TEMPLATE.md
```

The split between the two crates is deliberate — see [ADR 0002](adr/0002-core-app-crate-split.md).

## 3. Everyday commands

```mermaid
flowchart LR
    edit["edit code<br/>core first, then app"] --> check["cargo check"]
    check --> unit["cargo test -p cryptolab-core<br/>unit + property tests"]
    unit --> gui["cargo test -p cryptolab-app<br/>GUI smoke tests"]
    gui --> lint["cargo clippy --workspace<br/>--all-targets -- -D warnings"]
    lint --> fmt["cargo fmt --all"]
    fmt --> run["cargo run -- --tab X<br/>look at it in light + dark"]
    run --> shot["scripts/screenshot.sh<br/>(Linux, optional)"]
    shot --> docs["update USER_GUIDE / CHANGELOG<br/>/ reference docs"]
    docs --> pr["open PR - CI repeats<br/>fmt, clippy, tests on 3 OSes"]
```

<sub>Source: [`diagrams/dev-workflow.mmd`](diagrams/dev-workflow.mmd) · Rendered: [`dev-workflow.svg`](diagrams/dev-workflow.svg)</sub>

| Task | Command |
|---|---|
| Fast type-check while editing | `cargo check --workspace` |
| Run (debug build, quick to compile) | `cargo run` |
| Run on a specific tab | `cargo run -- --tab emu` (names: `nt notebook cipher emu hash bench ec lattice threat`) |
| Start in a theme | `cargo run -- --light` or `--dark` |
| Start fresh and **erase** your saved work | `cargo run -- --reset` |
| Run without loading or saving any work (saved work stays untouched) | `CRYPTOLAB_NO_PERSIST=1 cargo run` |
| Release build (fast program, slow compile) | `cargo build --release` → `target/release/cryptolab-app[.exe]` |
| All tests (as CI) | `cargo test --workspace --all-targets --locked` and `cargo test --workspace --doc --locked` |
| Only the core library | `cargo test -p cryptolab-core` |
| One test by name | `cargo test -p cryptolab-core speck_matches_published_vector` |
| Only the fuzz / known-answer / GUI tests | `cargo test -p cryptolab-core --test fuzz_parsers` · `--test known_answers` · `cargo test -p cryptolab-app --test gui_smoke` |
| Run every real-world example (as CI) | `for f in crates/cryptolab-core/examples/*.rs; do cargo run -q -p cryptolab-core --example "$(basename "$f" .rs)"; done` |
| Lints (must be warning-free) | `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| Format | `cargo fmt --all` (CI runs `cargo fmt --all -- --check`) |
| Format a single file | `rustfmt --edition 2024 path/to/file.rs` |
| API docs in the browser | `cargo doc --workspace --no-deps --open` (CI builds them with `RUSTDOCFLAGS=-D warnings`) |
| Check the MSRV (as CI) | `cargo +1.95 check --workspace --all-targets --locked` (after `rustup toolchain install 1.95`) |
| Supply-chain audit | `cargo install cargo-deny --locked`, then `cargo deny check` (policy in [`deny.toml`](../deny.toml)) |
| Re-render diagrams | `mmdc -i docs/diagrams/X.mmd -o docs/diagrams/X.svg -b white` (see [ARCHITECTURE.md](ARCHITECTURE.md#regenerating-the-svgs)) |

**Debug vs release.** The workspace `Cargo.toml` already compiles all *dependencies* with `opt-level = 3` even in
debug builds (`[profile.dev.package."*"]`), so `num-bigint`, RustCrypto and egui run at full speed while CryptoLab's
own crates stay quick to rebuild and easy to debug. CryptoLab's own loops (the emulator VM, Pollard's rho, the
statistical tests) are still unoptimised in debug builds, so use `--release` for benchmark numbers, large
`factor` calls and the emulator test bench with many samples. The release profile adds thin LTO, one codegen unit and
stripped symbols.

## 4. How to add a tab

Example: a hypothetical **"Stream Cipher Lab"** with the id `stream`.

**Step 1 — core logic first.** Create `crates/cryptolab-core/src/stream.rs` with the math and unit tests, and declare
it in `crates/cryptolab-core/src/lib.rs` (`pub mod stream;` plus a line in the module list comment). No egui types in
the core crate.

```rust
//! Stream ciphers: toy LFSR keystreams (EXPERIMENTAL — educational only, not for production).

/// Bits produced by a Fibonacci LFSR with the given tap mask, starting from `state`.
pub fn lfsr_bits(mut state: u32, taps: u32, n: usize) -> Result<Vec<u8>, String> {
    if state == 0 {
        return Err("state must be non-zero (an all-zero LFSR stays zero)".into());
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push((state & 1) as u8);
        let fb = (state & taps).count_ones() & 1;
        state = (state >> 1) | (fb << 31);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_state_is_rejected() {
        assert!(lfsr_bits(0, 0b1011, 8).is_err());
    }
}
```

**Step 2 — the tab.** Create `crates/cryptolab-app/src/tabs/stream_lab.rs`:

```rust
//! Stream Cipher Lab tab (EXPERIMENTAL toy LFSRs next to a vetted stream cipher).

use crate::widgets;
use egui::Ui;

/// State of the Stream Cipher Lab tab.
pub struct StreamLabTab {
    seed_hex: String,
    bits: Result<Vec<u8>, String>,
}

impl Default for StreamLabTab {
    /// Start with a meaningful demo so the tab is never empty.
    fn default() -> Self {
        let mut t = Self { seed_hex: "ace1".into(), bits: Ok(Vec::new()) };
        t.recompute();
        t
    }
}

impl StreamLabTab {
    fn recompute(&mut self) {
        self.bits = u32::from_str_radix(self.seed_hex.trim(), 16)
            .map_err(|_| "seed must be hexadecimal".to_string())
            .and_then(|s| cryptolab_core::stream::lfsr_bits(s, 0x8020_0003, 256));
    }

    /// Draw the tab (called every frame inside the CentralPanel).
    pub fn ui(&mut self, ui: &mut Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            widgets::header(ui, "Stream Cipher Lab", "Keystreams, LFSRs and why they need non-linearity");
            widgets::experimental_banner(ui);
            ui.horizontal(|ui| {
                if widgets::field(ui, "seed (hex)", &mut self.seed_hex, 120.0).changed() {
                    self.recompute();
                }
            });
            match &self.bits {
                Ok(b) => widgets::mono(ui, &b.iter().map(|x| char::from(b'0' + x)).collect::<String>()),
                Err(e) => widgets::error(ui, e), // never unwrap user input
            }
        });
    }
}
```

**Step 3 — register the module** in `crates/cryptolab-app/src/tabs/mod.rs`: `pub mod stream_lab;`.

**Step 4 — wire it into `crates/cryptolab-app/src/app.rs`:**

1. add a variant `Stream` to `enum Tab`;
2. add it to `Tab::ALL` (and bump the array length) — the position decides its place in the tab bar and its
   `Ctrl+N` shortcut (only the first nine tabs get one);
3. give it a label in `Tab::label` (only use symbols that egui's default fonts render; see the list in
   [§ 7](#7-coding-conventions));
4. give it a stable id in `Tab::id` (`"stream"`) and accept it (plus any aliases) in `Tab::from_arg`;
5. add a field `stream: StreamLabTab` to `CryptoLabApp`, initialise it in `with_state`, and add a match arm
   `Tab::Stream => self.stream.ui(ui)` in `ui_body`;
6. if the tab has work worth keeping between runs, add a field to `SavedState` (with `#[serde(default)]` semantics so
   old files still load) and fill it in `saved_state` / restore it in `with_state`;
7. update the `--tab` list in `main.rs`'s `HELP` text and in the About window.

**Step 5 — tests.** The `tab_ids_round_trip` unit test in `app.rs` automatically covers the new id. Add a GUI smoke
test in `crates/cryptolab-app/tests/` that renders the tab for a few frames (see [Testing strategy](#testing-strategy)).

**Step 6 — polish and docs.** Make the default state meaningful (pre-computed demo values, visible plots); check both
light and dark themes; add a section to [USER_GUIDE.md](USER_GUIDE.md), the README features table, a screenshot in
`docs/screenshots/`, a primer pointer in [CRYPTO_PRIMER.md](CRYPTO_PRIMER.md) and a CHANGELOG entry.

## 5. How to add a Notebook function

All built-ins live in [`crates/cryptolab-core/src/notebook.rs`](../crates/cryptolab-core/src/notebook.rs). Example:
`jacobi(a, n)`.

1. **Implement the math** in the right module (here `nt.rs`) as a normal, documented, unit-tested function returning
   `Result<_, String>` for invalid input.
2. **Add a match arm** in `fn call(name, a)`:

   ```rust
   "jacobi" => {
       arity(name, a, 2)?;                       // exact argument count, friendly error otherwise
       let n = a[1].uint()?;                     // uint(): non-negative Int, int(): any Int
       if n.is_zero() || n.is_even() {
           return Err("jacobi(a, n): n must be odd and positive".into());
       }
       Ok(vi(nt::jacobi(a[0].int()?, &n)))       // vi()/vu(): wrap BigInt/BigUint as Value::Int
   }
   ```

   Helpers available: `arity`, `varargs` (accept `f(a, b, c)` or `f([a, b, c])`), `int_list`, `Value::int`,
   `Value::uint`, `vi`, `vu`.
3. **Guard resources.** If the cost grows with an argument, add an explicit limit with a clear message (see the
   existing `primes`, `range`, `factorial` arms) and add it to the limits table in
   [NOTEBOOK.md](NOTEBOOK.md#10-limits). Nothing a user types may freeze the app or allocate unbounded memory.
4. **List it** in the `FUNCTIONS` table (signature, one-line description). This feeds the `help` command and the
   searchable function panel in the Notebook tab.
5. **Test it** in the `tests` module at the bottom of `notebook.rs`: a known answer and the error cases. The
   structured generators in `crates/cryptolab-core/tests/fuzz_parsers.rs` (`nb_expr`, `nb_line`) build random calls
   from a list of function names — add the new name there so the fuzz tests exercise it.
6. **Document it** in [NOTEBOOK.md § 8](NOTEBOOK.md#8-built-in-functions) (signature, description, example, errors).
7. If it is a toy construction, say **EXPERIMENTAL** in its description.

## 6. How to add an emulator instruction

Example: `rev rd` — reverse the byte order of a register. Everything is in
[`crates/cryptolab-core/src/emu.rs`](../crates/cryptolab-core/src/emu.rs).

1. **Representation:** add a variant to `enum Op`, e.g. `Rev(u8)`. (For a new two-operand ALU operation, add a variant
   to `enum Alu` instead and reuse `Op::Alu`.)
2. **Assembler (pass 2):** add an arm to the mnemonic `match` in `assemble`:

   ```rust
   "rev" => need(1).and_then(|_| Ok(Op::Rev(ctx.reg(&a[0])?))),
   ```

   Use `ctx.reg`, `ctx.src`, `ctx.addr`, `ctx.label` and `ctx.table` to parse operands so error messages stay
   consistent.
3. **VM:** add the semantics to `Vm::step`, and report what changed so the debugger can highlight it:

   ```rust
   Op::Rev(d) => info.reg_changed = self.set(*d, self.regs[*d as usize].swap_bytes()),
   ```

   Keep the sandbox guarantees: any memory access must use `self.mem.get(..)`/`get_mut(..)` and fault on `None`;
   never index with `[]` on a computed address; anything that can loop must be bounded by the step counter.
4. **Tests:** extend `vm_ops_and_addressing` (or add a test) with a known answer, and add an assembler error case.
5. **UI:** add the instruction to the in-app reference panel in
   [`tabs/emulator.rs`](../crates/cryptolab-app/src/tabs/emulator.rs) (`reference_ui`). Syntax highlighting colours the
   first word of a line automatically.
6. **Docs:** add a row to [EMULATOR.md § 7](EMULATOR.md#7-instruction-set) with pseudo-code semantics, and update the
   module doc comment at the top of `emu.rs`.

## 7. Coding conventions

- **Edition 2024, MSRV 1.95.** `rustfmt` with `max_width = 120`; clippy with `-D warnings`; `unsafe` is forbidden.
- **Core vs app.** Math, parsing and data live in `cryptolab-core` and are unit-tested; the app only draws and calls
  into core. No egui types in core.
- **Errors, not panics.** Functions taking user input or doing file I/O return `Result<_, String>` with a message a
  beginner understands; the UI shows it with `widgets::error`. No `unwrap`/`expect`/`panic!`/unchecked indexing on
  user-controlled data. (Unwrapping something that is guaranteed by construction is fine — say why in a comment.)
- **Doc comments** (`///`) on every public item; module docs (`//!`) explaining the idea and naming the math or the
  standard (e.g. "FIPS 203").
- **Comments for learners.** Many contributors are new to Rust *and* to cryptography. Explain *why*, not just *what*.
- **EXPERIMENTAL labelling.** Every toy or user-designed construction shows `widgets::experimental_banner(ui)` and
  uses the `cryptolab_core::EXPERIMENTAL` text; real algorithms come only from vetted crates and may show
  `widgets::vetted_badge`. See [ADR 0006](adr/0006-experimental-labelling-policy.md).
- **Responsive UI.** Work that can take more than ~50 ms runs on a `std::thread`, reports back through a channel or
  `Arc<Mutex<…>>`, and calls `ctx.request_repaint()` while running (see `tabs/benchmark.rs`).
- **Themes.** CryptoLab has light and dark themes. Prefer `ui.visuals()` colours, and check new UI in both; don't
  hard-code dark backgrounds behind text.
- **Fonts.** egui's default fonts lack most emoji. Stick to ASCII plus symbols known to render, such as
  `✔ ⚠ ✖ • → ∑ ⏱ 🔐 🛡 ▶ ⏸ ⟲ ☀ ☾`; anything else may show as a box.
- **Dependencies.** Prefer the existing set. New crates need a reason in the PR, a compatible license (cargo-deny
  checks this) and, for cryptography, a well-reviewed implementation.

<a id="testing-strategy"></a>

## 8. Testing strategy

| Layer | Where | What it checks | Tools |
|---|---|---|---|
| Unit tests | `#[cfg(test)] mod tests` at the bottom of each core module | known-answer tests from textbooks and standards (RSA p=61, q=53 → d=2753; Speck64/128 published vector; Miller–Rabin on Carmichael numbers), error paths, limits | `cargo test` |
| Known-answer tests | [`crates/cryptolab-core/tests/known_answers.rs`](../crates/cryptolab-core/tests/known_answers.rs) | exact values learners can check by hand (Euclid and extended-Euclid tables, Miller–Rabin traces for 561 and 221, the RSA p=61/q=53 walkthrough and its malleability, the F₁₇ textbook curve, solving A·x = b mod q) and the error paths user input can reach | `cargo test` |
| Property ("fuzz") tests | [`crates/cryptolab-core/tests/fuzz_parsers.rs`](../crates/cryptolab-core/tests/fuzz_parsers.rs) | the Notebook (`eval_line`, `run`), the assembler, assembled-and-run random/mutated programs, and the hex/number parsers never panic on arbitrary or structured input; hex parsing round-trips; deep nesting is rejected, not a crash; math identities (Bézout for `egcd`, `modinv`, `modpow` vs a naive loop, RSA round trips …) | [proptest](https://crates.io/crates/proptest) |
| GUI smoke tests | [`crates/cryptolab-app/tests/gui_smoke.rs`](../crates/cryptolab-app/tests/gui_smoke.rs) and unit tests in `app.rs` | every tab renders in the dark and the light theme; toy tabs show the EXPERIMENTAL banner; tab buttons, the theme button and the Help window work; saved state survives a GUI session; **every input widget has an accessible name** (screen-reader audit); tab ids and saved state round-trip | [egui_kittest](https://crates.io/crates/egui_kittest) — drives `CryptoLabApp::ui_body` without a window or GPU |
| Lints | whole workspace | warnings are errors | clippy, rustfmt |
| CI | GitHub Actions | the above on Linux, Windows and macOS (`cargo test --workspace --all-targets --locked` and doc tests), MSRV, rustdoc, every example, cargo-deny, a Windows GNU build, CodeQL | [`ci.yml`](../.github/workflows/ci.yml), [`codeql.yml`](../.github/workflows/codeql.yml) |
| Manual | your machine | look and feel, light/dark, screenshots | `cargo run`, `scripts/screenshot.sh` |

Guidelines:

- Prefer **known-answer tests** from a standard or textbook over "it returns something".
- Every bug fix gets a test that fails without the fix.
- A proptest that finds a failure prints a minimal failing input; add it as a regular unit test as well.
- GUI tests construct the app with `CryptoLabApp::with_state(Some(tab), None, false)` (no persistence) so they never
  touch your saved state.

## 9. Screenshots

On Linux, [`scripts/screenshot.sh`](../scripts/screenshot.sh) starts the app on a virtual X display and captures it:

```bash
sudo apt-get install -y xvfb imagemagick
cargo build --release
scripts/screenshot.sh notebook docs/screenshots/notebook.png
CRYPTOLAB_SECTION=rsa scripts/screenshot.sh nt docs/screenshots/rsa.png      # Number Theory section
CRYPTOLAB_EC_MODE=finite scripts/screenshot.sh ec docs/screenshots/ec-finite.png
CRYPTOLAB_EMU_MODE=bench scripts/screenshot.sh emu docs/screenshots/emulator-bench.png
```

Arguments: `<tab> <out.png> [binary]` (default binary `target/release/cryptolab-app`). Environment: `SHOT_WAIT`
(seconds before capture, default 6), `SHOT_ARGS` (extra app arguments). The script sets `CRYPTOLAB_NO_PERSIST=1` and
software OpenGL, so screenshots never depend on your saved state. Per-tab start-up variables:

| Variable | Tab | Values |
|---|---|---|
| `CRYPTOLAB_SECTION` | `nt` | `modular`, `primes`, `gcd`, `modpow`, `dlog`, `rsa`, `dh` |
| `CRYPTOLAB_EC_MODE` | `ec` | `finite`, `keys` |
| `CRYPTOLAB_EMU_MODE` | `emu` | `bench`, `reference`, `attack` (opens the Attack view on the Linear-only SPN and runs the attack), `ai` (the AI attack view on Toy Feistel with `ROUNDS 2`) |
| `CRYPTOLAB_HASH_MODE` | `hash` | `collisions`, `passwords` |
| `CRYPTOLAB_COINS_MODE` | `coins` | `demo` (an example chain with two mined blocks), `attack` (the same chain with an edited payment) |

Screenshots are 1280 × 820 to match the default window size.

## 10. Debugging tips

- **Logging.** CryptoLab itself logs nothing by default. eframe/egui use the `log` crate; temporary
  `eprintln!` calls are fine while debugging (clippy warns about `dbg!` — remove it before committing).
- **Backtraces.** `RUST_BACKTRACE=1 cargo run` prints a backtrace if something panics. A panic on user input is a
  bug — please add a test and fix it, or report it.
- **egui inspection.** Temporarily call `ctx.set_debug_on_hover(true)` (or open `egui::Window::new("Inspect")` with
  `ctx.inspection_ui(ui)`) to see widget ids, sizes and layout.
- **Repaints.** If a tab only updates when you move the mouse, the background work isn't calling
  `ctx.request_repaint()`.
- **ID clashes.** "Double use of widget id" warnings mean two widgets (often grids or plots) share an id — give them
  unique `id_salt`s.
- **Saved state confusion.** If the app starts in an odd state, run with `CRYPTOLAB_NO_PERSIST=1` (ignores it) or
  `--reset` (erases it)
  ([SECURITY_MODEL.md § Saved state](SECURITY_MODEL.md#saved-state) lists the file locations).
- **Core logic.** Reproduce problems in a unit test in `cryptolab-core`; it compiles and runs much faster than the
  GUI and runs on CI.
- **Emulator programs.** Use breakpoints, single-step, and the trace view; faults always name the source line.
- **Accessibility test failures.** `every_input_widget_has_an_accessible_name` fails when a text field or slider has
  no label. Give it one with `.labelled_by(label.id)` (see the key/plaintext fields in `tabs/emulator.rs`) or a widget
  `.text(...)`.
- **Slow code.** Check you're in a release build first. For profiling, `cargo build --release` with
  `debug = true` in a local profile and a sampling profiler (`perf`, Instruments, or `cargo flamegraph`).
- **Linux: no window / GL errors.** Make sure the libraries in [§ 1](#linux-debianubuntu-adapt-package-names-for-other-distributions)
  are installed; under Wayland, try `WAYLAND_DISPLAY= cargo run` to fall back to X11; in VMs,
  `LIBGL_ALWAYS_SOFTWARE=1` forces software rendering.
- **Windows: `error calling dlltool 'dlltool.exe': program not found`** (or `dlltool.exe: CreateProcess`). You are on
  the GNU toolchain without a MinGW-w64 toolchain on `PATH`. Run `build-windows.bat` (it offers to install WinLibs), or
  put the `mingw64\bin` folder of WinLibs/MSYS2 first on `PATH`.
- **Windows: `link.exe` not found.** You are on the MSVC toolchain without the Build Tools — switch with
  `rustup default stable-x86_64-pc-windows-gnu` or use `build-windows.bat`.
