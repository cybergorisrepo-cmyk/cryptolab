# CryptoLab — MATLAB for security & cryptography

[![CI](https://github.com/CyberGoris/cryptolab/actions/workflows/ci.yml/badge.svg)](https://github.com/CyberGoris/cryptolab/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust](https://img.shields.io/badge/rust-stable%20%7C%20edition%202024-orange.svg?logo=rust)](https://www.rust-lang.org/)

CryptoLab is a desktop workbench for **learning, exploring and experimenting with cryptography** — think MATLAB, but for
number theory, ciphers, elliptic curves, lattices and threat modeling. It combines step-by-step visual walkthroughs
(RSA, Diffie–Hellman, Miller–Rabin, extended Euclid), a scriptable big-integer Notebook, a sandbox for designing and
statistically testing your own toy block ciphers, live benchmarks of real standardized algorithms (including the
post-quantum ML-KEM and ML-DSA), and an interactive threat map. It is written in Rust with
[egui](https://github.com/emilk/egui), runs natively on Windows, macOS and Linux, and ships as a single executable.

> [!WARNING]
> **CryptoLab is an educational and research tool.** Every toy or user-designed construction in it — textbook RSA,
> tiny Diffie–Hellman groups, ciphers you build in the Cipher Sandbox, toy LWE — is
> **EXPERIMENTAL — educational only, not for production.** Never use them to protect real data.
>
> **Real protection means standardized, vetted algorithms from well-reviewed libraries:**
> AES-256-GCM, SHA-3, X25519, ML-KEM, ML-DSA, SLH-DSA.

> [!NOTE]
> The badge links above assume the repository lives at `github.com/CyberGoris/cryptolab`. If you fork or rename it,
> update the URLs.

---

## Table of contents

- [Screenshots](#screenshots)
- [Features](#features)
- [Quick start](#quick-start)
- [Building the Windows .exe](#building-the-windows-exe)
- [Notebook language reference](#notebook-language-reference)
- [Algorithm Emulator reference](#algorithm-emulator-reference)
- [Architecture](#architecture)
- [Testing](#testing)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)
- [Disclaimer](#disclaimer)

## Screenshots

| | |
|---|---|
| **Number Theory Lab**<br>![Number Theory Lab](docs/screenshots/number-theory.png) | **Notebook**<br>![Notebook](docs/screenshots/notebook.png) |
| **Cipher Sandbox**<br>![Cipher Sandbox](docs/screenshots/cipher.png) | **Algorithm Benchmark**<br>![Algorithm Benchmark](docs/screenshots/bench.png) |
| **Algorithm Emulator — debugger**<br>![Emulator debugger](docs/screenshots/emulator.png) | **Algorithm Emulator — test bench**<br>![Emulator test bench](docs/screenshots/emulator-bench.png) |
| **Elliptic Curve Explorer**<br>![Elliptic Curve Explorer](docs/screenshots/ec.png) | **Lattice Lab**<br>![Lattice Lab](docs/screenshots/lattice.png) |
| **Threat Map**<br>![Threat Map](docs/screenshots/threat.png) | **Diffie–Hellman + Eve's attack**<br>![Diffie–Hellman](docs/screenshots/diffie-hellman.png) |
| **EC over a finite field**<br>![EC finite field](docs/screenshots/ec-finite.png) | **ECC key formation**<br>![ECC keys](docs/screenshots/ec-keys.png) |

## Features

CryptoLab has eight workspaces, shown as tabs across the top of the window. A beginner-friendly walkthrough with
"try this" exercises is in [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

| Tab | `--tab` name | What you can do |
|---|---|---|
| **Number Theory Lab** | `nt` | gcd and extended Euclid with full step tables, modular inverses, square-and-multiply traces, Miller–Rabin rounds, factoring, Euler φ, primitive roots, CRT, discrete logs. Step-by-step **textbook RSA** (keygen, encrypt, decrypt, CRT decryption, sign/verify) and **Diffie–Hellman**. *(toy RSA/DH: EXPERIMENTAL)* |
| **Notebook** | `notebook` | A MATLAB-style scratchpad over arbitrary-precision integers: variables, lists, `ans`, and 30+ built-in number-theory functions. See the [language reference](#notebook-language-reference). |
| **Cipher Sandbox** | `cipher` | Build your own toy block cipher (e.g. choose an S-box) and run statistical tests on it, such as the avalanche effect — compare a linear S-box against a real one like PRESENT's. *(EXPERIMENTAL)* |
| **Algorithm Emulator** | `emu` | A sandboxed 32-bit virtual CPU for **designing your own block cipher** in a tiny assembly language: syntax-highlighted editor, step debugger with breakpoints, registers, memory and execution trace, then a **test bench** (round trip, linearity/affine detector, plaintext & key avalanche, avalanche matrix, NIST-style randomness on a CTR keystream) side by side with AES-256. Templates include a toy Feistel, a broken XOR cipher, a toy SPN, and real Speck64/128 and XTEA reimplementations checked against their reference outputs. See the [emulator reference](#algorithm-emulator-reference). *(EXPERIMENTAL)* |
| **Algorithm Benchmark** | `bench` | Measure real, vetted implementations — AES-GCM, SHA-2, SHA-3, RSA, P-256, X25519, ML-KEM, ML-DSA — on your machine, with charts. Runs on a background thread so the UI stays responsive. |
| **Elliptic Curve Explorer** | `ec` | Plot curves over the real numbers and over small finite fields (e.g. y² = x³ + 2x + 2 over F₁₇), and explore point addition. |
| **Lattice Lab** | `lattice` | Visualize 2D lattices and bases, and experiment with toy **Learning With Errors (LWE)** — the hard problem behind ML-KEM and ML-DSA. *(toy LWE: EXPERIMENTAL)* |
| **Threat Map** | `threat` | Pick a target (e.g. a bank) and explore which attacks apply and which defenses counter them. |

A status line at the bottom of every screen repeats the safety rule, and every toy construction carries an
**EXPERIMENTAL** banner.

## Quick start

The first build downloads and compiles dependencies and takes a few minutes; later builds are fast.

### Windows

**Option A — easiest, no Visual Studio needed.** Download or `git clone` this repository, then **double-click
`build-windows.bat`**. It installs Rust if needed (GNU toolchain, see below), builds CryptoLab and puts the program at
**`dist\CryptoLab.exe`**. Double-click `run-windows.bat` instead to build *and* start it.

**Option B — no build at all.** Download `CryptoLab.exe` from the
[GitHub Releases](https://github.com/CyberGoris/cryptolab/releases) page and double-click it.

**Option C — manual.** Download **`rustup-init.exe`** from <https://rustup.rs>, then in a **new** PowerShell window:

```powershell
.\rustup-init.exe -y --default-host x86_64-pc-windows-gnu   # Rust with its own MinGW linker
# open a new terminal so cargo is on PATH, then:
git clone https://github.com/CyberGoris/cryptolab.git
cd cryptolab
cargo run --release
```

**Option D — MSVC toolchain (optional).** If you prefer Microsoft's toolchain, run `.\build-windows.bat -Msvc`. If
the Visual C++ Build Tools are missing it offers to install them with `winget` (asks first; needs administrator rights
and a multi-GB download).

> **Why no Visual Studio?** Rust's default Windows toolchain links with Microsoft's Visual C++ Build Tools, which
> Microsoft's license does not allow us to redistribute or bundle. CryptoLab instead uses Rust's
> `x86_64-pc-windows-gnu` toolchain, which ships its own self-contained MinGW linker, so Visual Studio is not needed.
>
> **SmartScreen:** `CryptoLab.exe` is not code-signed, so Windows may show "Windows protected your PC" the first time.
> Click **More info → Run anyway**.

### macOS (Apple Silicon or Intel)

Easiest: clone the repository and run the build script. It installs Rust if missing, checks for the Apple
command-line tools and writes the program to `dist/cryptolab`:

```bash
git clone https://github.com/CyberGoris/cryptolab.git
cd cryptolab
scripts/build-macos-linux.sh          # add --run to start it afterwards
```

Or manually:

```bash
xcode-select --install                                           # Apple command-line tools (compiler + linker)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # install Rust, accept defaults
source "$HOME/.cargo/env"

git clone https://github.com/CyberGoris/cryptolab.git
cd cryptolab
cargo run --release
```

### Linux (Debian / Ubuntu)

egui needs a few system libraries for windowing and OpenGL:

```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config \
  libxkbcommon-dev libgl1-mesa-dev libx11-dev libxcursor-dev libxrandr-dev libxi-dev libwayland-dev
```

Then either run the build script (installs Rust if missing, warns about missing libraries, writes `dist/cryptolab`):

```bash
git clone https://github.com/CyberGoris/cryptolab.git
cd cryptolab
scripts/build-macos-linux.sh          # add --run to start it afterwards
```

or build manually:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"

git clone https://github.com/CyberGoris/cryptolab.git
cd cryptolab
cargo run --release
```

### Open a specific tab

Pass `--tab <name>` after `--` (accepted names are listed in the [Features](#features) table):

```bash
cargo run --release -- --tab notebook
cargo run --release -- --tab bench
```

## Building the Windows .exe

The simplest way is `build-windows.bat` (or `powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1`),
which writes **`dist\CryptoLab.exe`**. Options: `-Run` (start it after building), `-Msvc` (use the Visual C++ toolchain
instead of GNU), `-NoInstall` (fail instead of installing Rust).

By hand, with the GNU toolchain (no Visual Studio):

```powershell
rustup toolchain install stable-x86_64-pc-windows-gnu --profile minimal
cargo +stable-x86_64-pc-windows-gnu build --release
```

The executable is written to **`target\release\cryptolab-app.exe`**. It is self-contained — copy it anywhere and
double-click it (release builds open without a console window). Rename it to `CryptoLab.exe` if you like.

You can also get pre-built binaries without installing Rust: every pushed tag `v*` (and every manual run of the
**Release** workflow under the *Actions* tab) builds Windows (`CryptoLab.exe` with the GNU toolchain, plus
`CryptoLab-msvc.exe` with MSVC), macOS (Apple Silicon, `.tar.gz`) and Linux (`.tar.gz`) binaries via
[`.github/workflows/release.yml`](.github/workflows/release.yml). They are uploaded as workflow artifacts and, for
tags, attached to a GitHub Release.

> Release binaries are not code-signed. Windows SmartScreen ("More info → Run anyway") and macOS Gatekeeper may warn
> on first launch.

## Notebook language reference

The Notebook evaluates one line at a time and prints the result. All integers are arbitrary precision.

### Syntax

| Feature | Example | Notes |
|---|---|---|
| Arithmetic | `+ - * / % ^ **` | `/` is floor division (`-7/2 = -4`); `%` is always non-negative (`-7 % 3 = 2`); `^` and `**` are power (right-associative: `2^3^2 = 512`) |
| Comparison | `== != < <= > >=` | return `true` / `false` |
| Logic | `&& \|\| !` | short-circuit; `true`, `false` literals |
| Literals | `255`, `0xff`, `0b1010` | decimal, hex, binary |
| Strings | `"hello"` or `'hello'` | `+` concatenates strings |
| Variables | `p = 61` | names of built-in functions are reserved |
| Statements | `p = 61; q = 53; n = p*q` | `;` separates statements; the last value is shown |
| `ans` | `ans * 2` | always holds the last result |
| Lists | `[1, 2, 3]`, `x[0]`, `x[-1]` | 0-based indexing; negative indices count from the end; `+` concatenates lists |
| Comments | `# note` | everything after `#` is ignored |
| Commands | `help`, `vars`, `clear` | list functions / show variables / reset everything |

Precedence (low → high): `||`, `&&`, comparisons, `+ -`, `* / %`, unary `- + !`, `^`, indexing. So `-2^2 = -4`.
Plain `^` refuses results larger than a few million bits — use `modpow` for modular exponentiation.

### Functions

| Function | Description |
|---|---|
| `modpow(b, e, m)` | b^e mod m (square-and-multiply); negative e uses the inverse |
| `mod(a, m)` | a mod m, always in 0..m |
| `modinv(a, m)` | inverse of a mod m |
| `gcd(a, b, ...)`, `lcm(a, b, ...)` | greatest common divisor / least common multiple (also accept a list) |
| `egcd(a, b)` | `[g, x, y]` with a·x + b·y = g |
| `isprime(n)` | Miller–Rabin primality test |
| `nextprime(n)`, `prevprime(n)` | smallest prime > n / largest prime < n |
| `randprime(bits)` | random prime of that many bits (2–4096) |
| `primes(n)` | list of primes ≤ n (sieve, n ≤ 10⁶) |
| `factor(n)` | `[[p, e], ...]` prime factorization |
| `phi(n)` | Euler's totient |
| `order(a, n)` | multiplicative order of a mod n |
| `primroot(p)` | smallest generator mod prime p |
| `crt([r...], [m...])` | Chinese Remainder Theorem → `[x, M]` |
| `dlog(g, h, p)` | discrete log: x with g^x ≡ h (mod p), p prime < 2⁴⁴ |
| `isqrt(n)` | integer square root |
| `bits(n)` | bit length |
| `abs(x)`, `min(...)`, `max(...)`, `sum(...)` | basics (accept several arguments or one list) |
| `len(x)` | length of a list or string |
| `range(a, b)` | list `[a, a+1, ..., b-1]` |
| `hex(n)`, `bin(n)` | format as `"0x.."` / `"0b.."` string |
| `text2int("s")`, `int2text(n)` | UTF-8 text ↔ big-endian integer |
| `factorial(n)` | n! (n ≤ 5000) |
| `rsa(bits)` | toy RSA key `[n, e, d, p, q]` with primes of `bits` bits (8–2048) — **EXPERIMENTAL** |

### Example session

```text
>> p = 61; q = 53; n = p*q
3233
>> phi = (p-1)*(q-1)
3120
>> e = 17; gcd(e, phi)
1
>> d = modinv(e, phi)
2753
>> c = modpow(65, e, n)
2790
>> modpow(c, d, n)
65
>> egcd(240, 46)
[2, -9, 47]
>> factor(360)
[[2, 3], [3, 2], [5, 1]]
>> crt([2, 3, 2], [3, 5, 7])
[23, 105]
>> dlog(5, 8, 23)                # Eve breaks a toy Diffie–Hellman
6
>> isprime(2^127 - 1)
true
>> k = rsa(64); m = text2int("hi"); int2text(modpow(modpow(m, k[1], k[0]), k[2], k[0]))
"hi"
>> hex(255) + " " + bin(5)
"0xff 0b101"
```

## Algorithm Emulator reference

Write a block cipher in CryptoLab assembly, run it in a sandboxed virtual CPU, and test it. Everything you build here is
**EXPERIMENTAL — educational only, not for production.**

```mermaid
flowchart LR
    src["your .asm source"] --> asm["assembler<br/>2 passes: labels/data, then instructions"]
    asm -- errors with line numbers --> src
    asm --> prog["Program"]
    key["key (hex)"] --> setup["setup: (optional key schedule)"]
    prog --> setup --> snap[("memory snapshot")]
    snap --> vm["sandboxed VM<br/>16 × 32-bit regs · 1024 words · step budget"]
    vm --> dbg["debugger: step / breakpoints / trace"]
    vm --> bench["test bench: round trip · affine check · avalanche · NIST tests"]
    bench --> cmp["compare with AES-256"]
```

**Machine:** 16 registers `r0`–`r15` (32-bit, wrapping arithmetic), 1024 words of memory. The key is at `K` (addresses
0–7, big-endian words). The plaintext block arrives in `r0` (and `r1`–`r3` for 64/128-bit blocks; `r0` is the most
significant word) and the ciphertext is read back from the same registers at `halt`. Entry labels: `encrypt:`
(required), `decrypt:` (optional — enables the round-trip test) and `setup:` (optional — runs once per key, e.g. to
write round keys to memory).

**Sandbox:** no I/O, bounds-checked memory, a 64-deep call stack, and a 200,000-step budget per block. A bug becomes a
fault with a line number — never a crash.

| Instruction | Meaning |
|---|---|
| `mov rd, src` | `rd = src` (src = register, number, `.const` or symbol address) |
| `add` / `sub` / `mul` / `xor` / `and` / `or rd, src` | arithmetic (mod 2³²) and bitwise ops |
| `not rd` · `swap ra, rb` | complement · exchange |
| `shl` / `shr` / `rol` / `ror rd, src` | shifts and rotations |
| `ld rd, [addr]` · `st [addr], src` | memory; `addr` is a sum like `[K + r2]` or `[RK + r3 + 1]` |
| `sbox8 rd, T` · `sbox4 rd, T` | substitute every byte / nibble of `rd` through table `T` |
| `jmp L` · `jz`/`jnz rs, L` · `jeq`/`jlt ra, src, L` · `loop rc, L` | control flow (`jlt` is unsigned) |
| `call L` · `ret` · `halt` · `nop` | subroutines and stop |

Directives: `.name "…"`, `.block 32|64|128`, `.key 32…256`, `.const NAME v`, `.table NAME v v …`,
`.data NAME w w …`, `.space NAME count`. Comments start with `;` or `#`.

```asm
.name "Two-round toy"      ; EXPERIMENTAL
.block 64
.key 128
encrypt:                   ; r0 = left, r1 = right
    mov r3, 0
round:
    mov r2, r1
    ld r5, [K + r3]
    add r2, r5
    rol r2, 7
    xor r0, r2
    swap r0, r1
    add r3, 1
    jlt r3, 2, round
    halt
```

## Architecture

CryptoLab is a Cargo workspace with two crates: **`cryptolab-core`** (all math and crypto, no GUI, unit-tested) and
**`cryptolab-app`** (the egui desktop app, one file per tab). Full details and more diagrams — runtime flow, Notebook
pipeline, RSA and Diffie–Hellman sequence diagrams, the hybrid X25519MLKEM768 TLS exchange, and the threat-model flow —
are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

```mermaid
flowchart LR
    subgraph APP["cryptolab-app"]
        appmod["app.rs: CryptoLabApp + Tab enum"] --> tabs["tabs/*.rs (8 workspaces)"]
    end
    subgraph CORE["cryptolab-core"]
        nt["nt"]; toy["toy"]; notebook["notebook"]; cipher["cipher"]
        bench["bench"]; ec["ec"]; lattice["lattice"]; threats["threats"]; emu["emu (VM + assembler)"]
        emu --> cipher
    end
    APP --> GUI["eframe / egui / egui_plot"]
    tabs --> CORE
    nt --> bigint["num-bigint"]
    lattice --> nalg["nalgebra"]
    bench --> rc["RustCrypto: aes-gcm, sha2, sha3, rsa, p256<br/>x25519-dalek, ml-kem, ml-dsa"]
```

```mermaid
flowchart LR
    input["input line"] --> split["split ';'"] --> lexer["lexer"] --> parser["precedence-climbing parser"]
    parser --> ast["AST"] --> eval["evaluator"]
    env[("Env: vars + ans")] <--> eval
    eval --> value["Value: Int | Bool | Str | List"] --> cell["history cell"]
```

## Testing

```bash
cargo test --workspace                                   # unit tests (core math, Notebook language, ...)
cargo clippy --workspace --all-targets -- -D warnings    # lints — must be warning-free
cargo fmt --all                                          # format (CI runs `cargo fmt --all -- --check`)
```

CI runs clippy and tests on Ubuntu, Windows and macOS for every push and pull request
([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

## Roadmap

- **Phase 1 — Foundations:** workspace, app shell with tab routing, Number Theory Lab with step-by-step RSA and
  Diffie–Hellman, Notebook language.
- **Phase 2 — Ciphers & real algorithms:** Cipher Sandbox (toy cipher builder + statistical tests), Algorithm Benchmark
  of vetted classical and post-quantum algorithms.
- **Phase 3 — Advanced math & security:** Elliptic Curve Explorer, Lattice Lab (LWE), Threat Map.
- **Algorithm Emulator:** sandboxed VM + assembler + debugger + test bench for user-designed ciphers.
- **Phase 4 — Open source polish:** documentation, diagrams, CI on three OSes, release binaries, community files.

Ideas for later (contributions welcome):

- SLH-DSA (SPHINCS+) in the benchmark
- Side-channel visualizer (e.g. timing of non-constant-time vs constant-time code)
- TLS 1.3 handshake explorer
- WASM web build so CryptoLab runs in the browser

## Contributing

Contributions are welcome — bug reports, exercises, new tabs, docs. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and
our [Code of Conduct](CODE_OF_CONDUCT.md). Security issues in the app itself: see [SECURITY.md](SECURITY.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as
defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

## Disclaimer

CryptoLab is provided for **education and research**. The toy constructions it contains (textbook RSA without padding,
small Diffie–Hellman groups, user-designed ciphers, toy LWE, small-field elliptic curves) are deliberately insecure so
that their inner workings can be seen. Its number-theory code is not constant-time. Do not use any of it to protect
real data. Benchmark figures depend on your hardware and build settings and are indicative only. The software is provided
"as is", without warranty of any kind — see the license files.
