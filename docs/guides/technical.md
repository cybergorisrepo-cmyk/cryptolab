# CryptoLab: Technical guide

*For students, developers, security staff and reviewers. CryptoLab 0.4.2. Covers the ten workspaces, command-line options, the Notebook language, the Algorithm Emulator, the vetted algorithms used, saved state, the application's own security model and building from source.*

![How CryptoLab teaches](diagrams/how-it-works.png)

## 1. The ten workspaces

| Tab (key) | `--tab` | What it does |
|---|---|---|
| Number Theory (Ctrl+1) | `nt` | Modular arithmetic, primes and factoring, gcd and inverses, modular exponentiation, discrete log, RSA and Diffie-Hellman walkthroughs with every step shown |
| Notebook (Ctrl+2) | `notebook` | Big-integer command language with 45+ functions, variables, lists, `table`/`map`, inline `plot`/`scatter`/`bar` |
| Cipher Sandbox (Ctrl+3) | `cipher` | Build an SPN-style toy cipher from round layers and S-boxes; avalanche, bit-difference and statistical tests vs AES-256-GCM |
| Algorithm Emulator (Ctrl+4) | `emu` | A sandboxed CPU that runs ciphers you write in a small assembly language; Test bench, Attack, AI attack, Instruction set and challenges |
| Hash Lab (Ctrl+5) | `hash` | Hash explorer, birthday collisions on truncated hashes, password storage (SHA-256, salted, PBKDF2, Argon2id) with time-to-crack |
| Benchmark (Ctrl+6) | `bench` | Times vetted algorithms on your computer: RSA, ECDSA, X25519, ML-KEM, ML-DSA, AES-256-GCM, SHA-2/3; sizes and quantum safety |
| Elliptic Curves (Ctrl+7) | `ec` | Real curves, finite fields and key formation, with the chord-and-tangent rule drawn |
| Lattice Lab (Ctrl+8) | `lattice` | Good and bad bases, Babai rounding, a toy LWE playground: the idea behind ML-KEM |
| Threat Map (Ctrl+9) | `threat` | Bank, e-commerce, laptop, phone, e-mail and AI-agent scenarios with a risk matrix and ranked defenses |
| Hippo Coins (Ctrl+0) | `coins` | A five-stage practice blockchain (mint, mine, spend, double-spend, chain checks). Play money only |

![Benchmark](images/08-benchmark.png)

| Elliptic Curves | Lattice Lab |
|---|---|
| ![Elliptic Curves](images/09-elliptic-curves.png) | ![Lattice Lab](images/10-lattice.png) |

Every tab also has a light theme (**Light / Dark** button, or `--light`):

![Light theme](images/14-light-theme.png)

## 2. Command line

```text
cryptolab-app [--tab nt|notebook|cipher|emu|hash|bench|ec|lattice|threat|coins] [--light|--dark] [--reset] [--help] [--version]
```

`--reset` erases the saved state. The environment variable `CRYPTOLAB_NO_PERSIST=1` runs without reading or writing it.

## 3. Notebook examples

```text
p = 61; q = 53; n = p*q; phi = (p-1)*(q-1); e = 17
d = modinv(e, phi)               # 2753
c = modpow(65, e, n)             # 2790
modpow(c, d, n)                  # 65
crt([2, 3, 2], [3, 5, 7])        # [23, 105]
dlog(5, 8, 23)                   # 6: Eve's attack on a tiny Diffie-Hellman group
ys = table("modpow(5, x, 23)", 0, 21)
sha256("abc")                    # starts ba7816bf (FIPS 180-4 test vector)
```

Scripts can be saved and opened (**Save script… / Open script…**), and the session exported.

![Notebook](images/03-notebook.png)

## 4. Cipher design and attack

The **Cipher Sandbox** builds a substitution-permutation network from layers (XOR round key, S-box, bit permutation, rotate, add round key) and runs the avalanche test, a bit-difference histogram and statistical tests (monobit, runs, block frequency, chi-squared, entropy) next to AES-256-GCM.

![Cipher Sandbox](images/04-cipher-sandbox.png)

The **Algorithm Emulator** runs `.casm` programs in a sandboxed interpreter with a step budget, bounds-checked memory and a call-depth limit. Its **Attack** view finds structural weaknesses (for example a linear cipher is recovered by Gaussian elimination over GF(2) from 65 chosen plaintexts), and **AI attack** trains a small neural network to tell the cipher from random, showing how many rounds are too few.

| Attack: a linear cipher broken | AI attack: a 2-round Feistel distinguished |
|---|---|
| ![Attack](images/05-emulator-attack.png) | ![AI attack](images/06-emulator-ai.png) |

Passing these tests does not make a cipher secure: they only find some weaknesses.

## 5. Defense workspaces

| Hash Lab: password storage | Threat Map |
|---|---|
| ![Passwords](images/07-hash-passwords.png) | ![Threat Map](images/11-threat-map.png) |

The Benchmark and Hash Lab use vetted RustCrypto implementations (for example `ml-kem`, `argon2`, `aes-gcm`, `sha2`, `sha3`). The Threat Map ranks defenses with references to public standards (NIST, MITRE ATT&CK) and marks AI-driven threats.

![Who uses which workspace](diagrams/audiences.png)

## 6. Saved state

| OS | Folder |
|---|---|
| Windows | `%APPDATA%\cryptolab\data\` (file `app.ron`) |
| macOS | `~/Library/Application Support/cryptolab/` |
| Linux / BSD | `$XDG_DATA_HOME/cryptolab/` or `~/.local/share/cryptolab/` |

It holds the last tab, the theme, Notebook inputs and the Emulator program. A damaged file falls back to defaults. Other files are read or written only through a file dialog where you pick the path.

## 7. Security of the app itself

- Offline: no network connections at run time, no telemetry, no accounts, no auto-update.
- Memory-safe Rust; `unsafe` code is forbidden by a workspace lint.
- All typed input is untrusted: the Notebook and assembler return errors instead of crashing and enforce size limits.
- Releases are built by GitHub Actions from a tagged commit, with SHA-256 checksums, an SBOM and signed build-provenance attestations. They are not code-signed yet.

Full threat model: [SECURITY_MODEL.md](../SECURITY_MODEL.md).

## 8. Build from source

```sh
cargo run --release                       # opens the app
cargo run --release -- --tab notebook     # straight to a tab
cargo test --workspace                    # the test suite (core + GUI smoke tests)
```

Rust 1.95 or newer. Two crates: `cryptolab-core` (all math, no GUI) and `cryptolab-app` (egui). See [ARCHITECTURE.md](../ARCHITECTURE.md) and [DEVELOPMENT.md](../DEVELOPMENT.md).

## 9. Troubleshooting

| Problem | What to do |
|---|---|
| "Windows protected your PC" / "Apple could not verify" | Not code-signed yet: **More info > Run anyway** on Windows; **System Settings > Privacy & Security > Open Anyway** on a Mac |
| Want a clean start | Start with `--reset` |
| Blank or slow window on an old PC | See [INSTALL.md](../INSTALL.md) and the [FAQ](../FAQ.md) |
| Found a bug | Open an issue on GitHub, or e-mail koolhippollc@gmail.com. Security reports: see SECURITY.md |

Copyright (c) 2026 KoolHippo LLC. Licensed under GPL-3.0-or-later.
