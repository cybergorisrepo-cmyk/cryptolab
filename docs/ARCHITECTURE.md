# CryptoLab architecture

CryptoLab is a two-crate Cargo workspace:

| Crate | Kind | Responsibility |
|---|---|---|
| `crates/cryptolab-core` | library | All math and crypto logic: number theory, toy RSA/DH, the Notebook language, toy cipher builder, the Algorithm Emulator VM, hash and password-hashing demos, benchmarks, elliptic curves, lattices, threat knowledge base. **No GUI code.** Unit- and property-tested. |
| `crates/cryptolab-app` | library `cryptolab_app` + binary `cryptolab-app` | The desktop GUI built with `eframe` / `egui` / `egui_plot`. `src/main.rs` (binary) only parses the command line and opens the window; everything else is in the library (`src/lib.rs`): `app.rs` (tab routing, saved state, About/help window, shortcuts, theme), one file per tab in `src/tabs/`, shared helpers in `widgets.rs`. The library split lets GUI smoke tests drive the whole UI without a window. |

Keeping the core GUI-free means every algorithm can be tested with plain `cargo test`, and a future front end
(for example a WASM web build) can reuse it unchanged. The reasoning is recorded in
[ADR 0002](adr/0002-core-app-crate-split.md); the other architecture decisions are in [`adr/`](adr/README.md).

All diagrams below are [Mermaid](https://mermaid.js.org/) and render directly on GitHub. The sources live in
[`docs/diagrams/`](diagrams/) as `.mmd` files, with pre-rendered `.svg` copies next to them.

## 1. Workspace and crate graph

```mermaid
flowchart LR
    subgraph APP["cryptolab-app (library + thin binary)"]
        direction TB
        main["main.rs (bin)<br/>--tab, --reset, --light/--dark,<br/>--help, --version, window, icon"] --> lib["lib.rs (library root)"]
        lib --> appmod["app.rs<br/>CryptoLabApp + Tab enum<br/>saved state, About/help (F1),<br/>Ctrl+1..9, light/dark theme"]
        appmod --> tabs["tabs/*.rs<br/>9 workspaces"]
        tabs --> widgets["widgets.rs<br/>shared UI helpers"]
        tests["tests/ (GUI smoke tests,<br/>egui_kittest)"] -.-> lib
    end

    subgraph GUI["GUI crates"]
        eframe["eframe (+ persistence)"]
        egui["egui"]
        plot["egui_plot"]
        rfd["rfd (native file dialogs)"]
    end

    subgraph CORE["cryptolab-core (pure library, no GUI)"]
        direction TB
        nt["nt<br/>number theory"]
        toy["toy<br/>textbook RSA / DH"]
        notebook["notebook<br/>expression language"]
        cipher["cipher<br/>toy block-cipher builder<br/>+ statistical tests"]
        emu["emu<br/>sandboxed VM + assembler"]
        hash["hash<br/>Hash & Password Lab"]
        bench["bench<br/>vetted-algorithm benchmarks"]
        ec["ec<br/>elliptic curves"]
        lattice["lattice<br/>2D lattices + LWE"]
        threats["threats<br/>threat-model knowledge base"]
        emu --> cipher
        notebook --> nt
        notebook --> toy
        toy --> nt
    end

    subgraph EXT["External crates"]
        bigint["num-bigint / num-integer / num-traits"]
        nalg["nalgebra"]
        rc["RustCrypto: aes-gcm, sha2, sha3, rsa, p256"]
        pw["argon2, pbkdf2"]
        x25519["x25519-dalek"]
        pq["ml-kem, ml-dsa"]
    end

    APP --> GUI
    tabs --> CORE
    nt --> bigint
    lattice --> nalg
    bench --> rc
    bench --> x25519
    bench --> pq
    hash --> rc
    hash --> pw
    notebook --> rc
```

<sub>Source: [`docs/diagrams/crate-graph.mmd`](diagrams/crate-graph.mmd) · Rendered: [`crate-graph.svg`](diagrams/crate-graph.svg)</sub>

Core modules (`cryptolab_core::…`):

| Module | Contents |
|---|---|
| `nt` | gcd / extended Euclid, modular inverse, square-and-multiply with traces, Miller–Rabin, sieve, factoring, Euler φ, order, primitive roots, CRT, discrete log (baby-step giant-step) |
| `toy` | Step-by-step textbook RSA (incl. CRT decryption, sign/verify) and Diffie–Hellman — **EXPERIMENTAL** |
| `notebook` | The MATLAB-style expression language used by the Notebook tab — specification in [NOTEBOOK.md](NOTEBOOK.md) |
| `cipher` | Toy block-cipher builder and statistical tests (NIST SP 800-22 style, `erfc`/`igamc`) — **EXPERIMENTAL** |
| `emu` | Algorithm Emulator: two-pass assembler, sandboxed 32-bit VM, test bench, templates — **EXPERIMENTAL**; specification in [EMULATOR.md](EMULATOR.md) |
| `hash` | Hash & Password Lab: SHA-2/SHA-3 digests and avalanche, toy hashes and birthday collisions (**EXPERIMENTAL**), password storage from plain SHA-256 to PBKDF2 and Argon2id, crack-time estimates |
| `bench` | Benchmarks of vetted algorithms (AES-GCM, SHA-2/3, RSA, P-256, X25519, ML-KEM, ML-DSA) |
| `ec` | Elliptic curves over the reals and small finite fields |
| `lattice` | 2D lattices and Learning With Errors (LWE) toys |
| `threats` | Threat-model knowledge base for the Threat Map |
| `chain` | Hippo Coins: a pretend, in-memory blockchain (P-256 signed payments, nonces, SHA-256 proof of work, tamper and double-spend demos) — **EXPERIMENTAL**, play money only |

The constant `cryptolab_core::EXPERIMENTAL` holds the banner text shown wherever toy or user-designed crypto appears.

App modules (`cryptolab_app::…`):

| Module | Contents |
|---|---|
| `app` | `Tab` enum (labels, `--tab` ids and aliases), `CryptoLabApp` (one field per tab), `SavedState`, `Launch`, keyboard shortcuts, About/help window, theme (`apply_style`), `ui_body` (draws everything; used by eframe and by tests) |
| `tabs` | `number_theory`, `notebook`, `cipher_sandbox`, `emulator`, `hash_lab`, `benchmark`, `elliptic`, `lattice`, `threat_map` — each a struct with `ui(&mut self, ui)` |
| `widgets` | `header`, `section`, `experimental_banner`, `vetted_badge`, `note`, `mono`, `error`, `field`; colours `ACCENT`, `WARN`, `DANGER`, `OK`, `MUTED` |

## 2. Application runtime flow

`egui` is an *immediate-mode* GUI: every frame, `CryptoLabApp::ui_body` redraws the whole window from the current
state. Long-running work (benchmarks, the emulator test bench) runs on a background thread so the UI never freezes;
the tab polls for results and requests repaints while the work is in progress. eframe calls `save` every 30 seconds and
on exit (see [§ 8](#8-persistence-and-the-abouthelp-window)).

```mermaid
flowchart TD
    start(["cryptolab-app --tab notebook"]) --> mainfn["main(): parse --tab / --reset / --light / --dark /<br/>--help / --version, CRYPTOLAB_NO_PERSIST → Launch"]
    mainfn --> native["eframe::run_native<br/>(app id 'cryptolab', icon, 1280 x 820)"]
    native --> newapp["CryptoLabApp::new<br/>load SavedState from storage<br/>(unless --reset / NO_PERSIST)"]
    newapp --> loop{{"eframe event loop<br/>(one pass per frame)"}}
    loop --> appui["eframe::App::ui → CryptoLabApp::ui_body"]
    appui --> keys["handle_shortcuts<br/>Ctrl+1..9, F1"]
    appui --> top["Top panel: tab bar"]
    appui --> bottom["Bottom panel: safety status line,<br/>theme toggle, Help/About button, version"]
    appui --> central["CentralPanel: match self.tab"]
    appui --> about["About/help window (if open)"]
    central --> tabui["Active tab: XxxTab::ui(ui)"]
    tabui --> corecall["cryptolab-core call<br/>(nt, toy, notebook, cipher, emu, hash, ec, lattice, threats)"]
    corecall --> tabui
    tabui -->|"Run benchmark / test bench"| spawn["std::thread::spawn<br/>(bench, emu::analyze, ...)"]
    spawn -->|"results via mpsc / Arc&lt;Mutex&gt;"| poll["tab polls each frame"]
    poll -->|"while running: request_repaint()"| loop
    tabui --> loop
    loop -->|"every 30 s and on exit"| save["eframe::App::save<br/>→ SavedState → app.ron"]
```

<sub>Source: [`docs/diagrams/runtime-flow.mmd`](diagrams/runtime-flow.mmd) · Rendered: [`runtime-flow.svg`](diagrams/runtime-flow.svg)</sub>

## 3. Notebook pipeline

The Notebook evaluates one input line at a time. A line may hold several `;`-separated statements; the value of the
last one is printed and stored in `ans`.

```mermaid
flowchart LR
    input["Input line<br/>p = 61; q = 53; n = p*q"] --> cmd{"help / vars / clear?"}
    cmd -->|yes| builtin["Built-in command"]
    cmd -->|no| split["Split on ';'<br/>(statements)"]
    split --> lexer["Lexer<br/>numbers (dec, 0x, 0b), idents,<br/>strings, operators, # comments"]
    lexer --> parser["Precedence-climbing parser<br/>unary, postfix [i], calls, lists<br/>(max nesting 128)"]
    parser --> ast["AST (Expr)"]
    ast --> eval["Evaluator"]
    env[("Env<br/>variables + ans")] <--> eval
    eval --> funcs["Built-in functions<br/>modpow, egcd, factor, crt, rsa,<br/>sha256, xor, plot, ..."]
    funcs --> eval
    eval --> table["table / map<br/>parse expr once, evaluate per x<br/>in a copy of Env (≤ 10,000)"]
    table --> eval
    eval --> value["Value<br/>Int | Bool | Str | List | Plot"]
    value --> cell["History cell<br/>(input, output or error,<br/>inline chart for Plot)"]
    builtin --> cell
    script[(".cln script")] -->|"Open script: one line at a time"| input
```

<sub>Source: [`docs/diagrams/notebook-pipeline.mmd`](diagrams/notebook-pipeline.mmd) · Rendered: [`notebook-pipeline.svg`](diagrams/notebook-pipeline.svg)</sub>

Operator precedence (lowest → highest): `||` → `&&` → comparisons (`== != < <= > >=`) → `+ -` → `* / %` →
unary `- + !` → `^` / `**` (right-associative) → postfix indexing `x[i]`. So `-2^2 = -4` and `2^3^2 = 512`.

## 4. Protocol walkthroughs

### 4a. Textbook RSA (Number Theory Lab) — EXPERIMENTAL

```mermaid
sequenceDiagram
    participant A as Alice (key owner)
    participant B as Bob (sender)
    Note over A: EXPERIMENTAL: textbook RSA, no padding
    A->>A: choose primes p = 61, q = 53
    A->>A: n = p·q = 3233
    A->>A: φ(n) = (p−1)(q−1) = 3120
    A->>A: choose e = 17 with gcd(e, φ) = 1
    A->>A: d = e⁻¹ mod φ via extended Euclid → 2753
    A->>B: public key (n = 3233, e = 17)
    B->>B: message m = 65
    B->>B: c = m^e mod n = 2790
    B->>A: ciphertext c
    A->>A: m = c^d mod n = 65
    rect rgba(120,120,255,0.12)
    Note over A: CRT path (faster decryption)
    A->>A: dp = d mod (p−1), dq = d mod (q−1)
    A->>A: mp = c^dp mod p, mq = c^dq mod q
    A->>A: recombine with q⁻¹ mod p → m = 65
    end
    Note over A,B: Real systems: RSA-OAEP / RSA-PSS with ≥ 2048-bit n, or X25519 / ML-KEM
```

<sub>Source: [`docs/diagrams/rsa-sequence.mmd`](diagrams/rsa-sequence.mmd) · Rendered: [`rsa-sequence.svg`](diagrams/rsa-sequence.svg)</sub>

### 4b. Diffie–Hellman with an eavesdropper — EXPERIMENTAL

```mermaid
sequenceDiagram
    participant A as Alice
    participant E as Eve (passive eavesdropper)
    participant B as Bob
    Note over A,B: EXPERIMENTAL: toy group, public p = 23, g = 5
    A->>A: secret a = 6
    B->>B: secret b = 15
    A->>B: A = g^a mod p = 8
    Note right of E: Eve sees p, g, A = 8
    B->>A: B = g^b mod p = 19
    Note left of E: Eve sees B = 19
    A->>A: s = B^a mod p = 2
    B->>B: s = A^b mod p = 2
    E->>E: must solve discrete log g^x ≡ A (mod p)
    Note over E: trivial for p = 23 (dlog(5, 8, 23) = 6)<br/>infeasible for 2048-bit groups or X25519
```

<sub>Source: [`docs/diagrams/dh-sequence.mmd`](diagrams/dh-sequence.mmd) · Rendered: [`dh-sequence.svg`](diagrams/dh-sequence.svg)</sub>

## 5. The real-world counterpart: hybrid post-quantum TLS

The toy protocols above teach the math. What actually protects traffic today is a vetted, standardized key exchange such
as the hybrid **X25519MLKEM768** group used in TLS 1.3, which combines classical X25519 with the NIST post-quantum KEM
ML-KEM-768 (FIPS 203). The Algorithm Benchmark tab measures the building blocks of exactly this kind of exchange.

```mermaid
sequenceDiagram
    participant C as TLS 1.3 client
    participant S as TLS 1.3 server
    Note over C,S: Real-world counterpart: hybrid X25519MLKEM768 key exchange
    C->>C: generate X25519 key pair (x, X)
    C->>C: generate ML-KEM-768 key pair (dk, ek)
    C->>S: ClientHello, key_share = ek ‖ X
    S->>S: generate X25519 key pair (y, Y)
    S->>S: ss_x = X25519(y, X)
    S->>S: (ct, ss_pq) = ML-KEM.Encaps(ek)
    S->>C: ServerHello, key_share = ct ‖ Y
    C->>C: ss_pq = ML-KEM.Decaps(dk, ct)
    C->>C: ss_x = X25519(x, Y)
    Note over C,S: shared secret = ss_pq ‖ ss_x → TLS 1.3 key schedule (HKDF)
    Note over C,S: Secure if EITHER X25519 (classical) OR ML-KEM (post-quantum) holds
    C-->>S: encrypted application data (AES-GCM / ChaCha20-Poly1305)
```

<sub>Source: [`docs/diagrams/mlkem-hybrid.mmd`](diagrams/mlkem-hybrid.mmd) · Rendered: [`mlkem-hybrid.svg`](diagrams/mlkem-hybrid.svg)</sub>

## 6. Threat model flow (Threat Map)

The Threat Map follows a simple target → attacks → defenses structure. The diagram below is an illustrative example of
that flow; the actual targets, attacks and defenses shown in the app come from `cryptolab_core::threats`.

```mermaid
flowchart LR
    target["Target<br/>(e.g. Bank, Hospital, Web app)"] --> assets["Assets<br/>data, keys, availability"]
    assets --> attacks{"Attacks"}
    attacks --> a1["Credential theft / phishing"]
    attacks --> a2["Ransomware / malware"]
    attacks --> a3["Network eavesdropping / MITM"]
    attacks --> a4["Weak or broken crypto"]
    attacks --> a5["Harvest now, decrypt later<br/>(quantum)"]
    a1 --> d1["MFA, phishing-resistant keys"]
    a2 --> d2["Backups, EDR, least privilege"]
    a3 --> d3["TLS 1.3, X25519 / ML-KEM"]
    a4 --> d4["AES-256-GCM, SHA-3, vetted libraries"]
    a5 --> d5["Post-quantum migration:<br/>ML-KEM, ML-DSA, SLH-DSA"]
    d1 & d2 & d3 & d4 & d5 --> residual(["Residual risk"])
```

<sub>Source: [`docs/diagrams/threat-model.mmd`](diagrams/threat-model.mmd) · Rendered: [`threat-model.svg`](diagrams/threat-model.svg)</sub>

## 7. Algorithm Emulator pipeline — EXPERIMENTAL

User-written assembly is assembled into a `Program`, the optional `setup:` routine runs once per key to build a memory
snapshot, and every encryption starts a fresh sandboxed VM from that snapshot. The same VM drives the step debugger and
the test bench (`cryptolab_core::emu`), which reuses the randomness tests from `cipher`. The same encryption oracle
feeds the **Break it** attack (`emu::break_affine`), the **AI attack** (`emu::ml_distinguisher`, a logistic-regression
distinguisher) and the challenge checker (`emu::check_challenge`). The full
specification is in [EMULATOR.md](EMULATOR.md).

```mermaid
flowchart LR
    src["your .asm source"] --> asm["assembler<br/>pass 1: labels, .const/.data/.table<br/>pass 2: instructions"]
    asm -- "errors with line numbers" --> src
    asm --> prog["Program"]
    key["key (hex)"] --> setup["setup: (optional key schedule)"]
    prog --> setup --> snap[("memory snapshot")]
    snap --> vm["sandboxed VM<br/>16 x 32-bit registers, 1024 words<br/>step budget, bounds checks"]
    vm --> dbg["debugger<br/>step, breakpoints, trace"]
    vm --> bench["test bench<br/>round trip, affine check,<br/>avalanche, NIST tests"]
    bench --> cmp["compare with AES-256"]
    vm --> atk["Break it attack<br/>n + 1 chosen plaintexts,<br/>GF(2) inverse, key-free decrypt"]
    vm --> ai["AI attack<br/>ML distinguisher on<br/>E(x) xor E(x xor Δ), z-score"]
    vm --> ch["challenges<br/>automatic checks"]
    file[(".casm file<br/>; @key / ; @plaintext")] <--> src
```

<sub>Source: [`docs/diagrams/emulator-pipeline.mmd`](diagrams/emulator-pipeline.mmd) · Rendered: [`emulator-pipeline.svg`](diagrams/emulator-pipeline.svg)</sub>

## 8. Persistence and the About/help window

### Saved state

`eframe` is built with its `persistence` feature. At start-up `main.rs` turns the command line into a `Launch`
value (`tab` from `--tab`; `fresh` = don't load, from `--reset` or `CRYPTOLAB_NO_PERSIST=1`; `persist` = save, off
only with `CRYPTOLAB_NO_PERSIST=1`; `dark` from `--light`/`--dark`) and passes it to `CryptoLabApp::new`. So
`--reset` starts from defaults and its first save overwrites (erases) the old work, while `CRYPTOLAB_NO_PERSIST=1`
leaves saved work untouched.

```mermaid
sequenceDiagram
    participant M as main.rs
    participant E as eframe
    participant A as CryptoLabApp
    participant S as app.ron (OS app-data folder)
    M->>M: parse --tab, --reset, --light/--dark, CRYPTOLAB_NO_PERSIST → Launch { tab, fresh, persist, dark }
    M->>E: run_native(options: persist_window = !no_persist)
    E->>S: read app.ron (if it exists)
    E->>A: new(cc, launch)
    alt launch.fresh (--reset or NO_PERSIST)
        A->>A: ignore saved work, use defaults
    else normal start
        A->>E: get_value("cryptolab-state-v1")
        E-->>A: SavedState or None (missing / unreadable → defaults)
        A->>A: restore theme, tab, replay Notebook inputs (≤ 500), restore Emulator source/key/plaintext
    end
    A->>A: --tab overrides the saved tab, --light / --dark the saved theme
    loop every 30 s and on exit
        E->>A: save(storage)
        A->>E: set_value("cryptolab-state-v1", saved_state())<br/>(--reset: overwrites old work, skipped with NO_PERSIST)
        E->>S: write app.ron
    end
```

<sub>Source: [`docs/diagrams/persistence.mmd`](diagrams/persistence.mmd) · Rendered: [`persistence.svg`](diagrams/persistence.svg)</sub>

- **What:** `SavedState { tab, dark, notebook_inputs, emulator }` under the key `cryptolab-state-v1`, serialised as
  RON by eframe. The struct is `#[serde(default)]`, so files from older versions with missing fields still load; a
  breaking change to the format should bump the key (`-v2`).
- **How each tab participates:** a tab that wants to persist exposes `persisted()` (a plain, serialisable snapshot) and
  `restore(...)`. The Notebook stores only its *inputs* and replays them, so outputs are always recomputed by the
  current evaluator; the Emulator stores source, key and plaintext and re-assembles on restore.
- **Where:** `app.ron` in eframe's storage directory for app id `cryptolab` — `%APPDATA%\cryptolab\data\` on Windows,
  `~/Library/Application Support/cryptolab/` on macOS, `$XDG_DATA_HOME/cryptolab/` or `~/.local/share/cryptolab/` on
  Linux. Security and privacy aspects are discussed in [SECURITY_MODEL.md](SECURITY_MODEL.md#saved-state).
- **Tests:** `CryptoLabApp::with_state(tab, saved, persist)` builds the app without a window; the
  `saved_state_round_trip` unit test checks that a snapshot restores the same tab and theme.

### About/help window, shortcuts and theme

- `F1` or the **? Help / About (F1)** button in the status bar toggles an `egui::Window` that shows the version
  (`CARGO_PKG_VERSION`), license, the EXPERIMENTAL banner and the vetted-algorithm list, a table of keyboard
  shortcuts generated from `Tab::ALL`, the command-line options, and a link to the repository.
- `Ctrl+1` … `Ctrl+9`, then `Ctrl+0` (`Cmd` on macOS) jump to the tabs in `Tab::ALL` order; `handle_shortcuts` consumes them at the
  start of each frame so tabs don't also react to them.
- The **☀ Light / ☾ Dark** button calls `apply_style`, which switches egui's visuals and sets shared spacing. The
  choice is part of `SavedState`; `--light` / `--dark` override it at start-up. Tabs should use `ui.visuals()`
  colours so both themes stay readable (the GUI smoke tests render every tab in both).
- **Accessibility:** every text field and slider is labelled for screen readers (via `labelled_by` or widget text);
  the `every_input_widget_has_an_accessible_name` GUI test enforces this.

### Files

Tabs that read or write files do so only from a button click, through `rfd`'s blocking native dialogs, with
`std::fs` and errors shown in the tab: the Notebook opens/saves `.cln` scripts and exports `.md` transcripts; the
Emulator opens/saves `.casm` programs (`emu::parse_casm` / `write_casm`). See
[SECURITY_MODEL.md](SECURITY_MODEL.md#3-what-cryptolab-does-and-does-not-do).

## Regenerating the SVGs

```bash
npm install -g @mermaid-js/mermaid-cli     # provides `mmdc` (downloads a headless Chromium)
cd docs/diagrams
for f in *.mmd; do mmdc -i "$f" -o "${f%.mmd}.svg" -b white; done
```

Every diagram that appears in a Markdown file is also embedded there as a ` ```mermaid ` block, followed by a
*Source / Rendered* line linking the `.mmd` and `.svg`. When you change a diagram, edit the `.mmd`, regenerate the
SVG, and paste the new source into every Markdown file that embeds it.

| Diagram | Used in |
|---|---|
| `crate-graph`, `runtime-flow`, `notebook-pipeline`, `rsa-sequence`, `dh-sequence`, `mlkem-hybrid`, `threat-model`, `emulator-pipeline`, `persistence` | this file |
| `notebook-grammar` | [NOTEBOOK.md](NOTEBOOK.md) |
| `emulator-pipeline`, `emulator-machine` | [EMULATOR.md](EMULATOR.md) |
| `security-model` | [SECURITY_MODEL.md](SECURITY_MODEL.md) |
| `dev-workflow` | [DEVELOPMENT.md](DEVELOPMENT.md) |
| `build-release-pipeline` | [RELEASING.md](RELEASING.md) |
| `symmetric-vs-asymmetric`, `hybrid-encryption` | [CRYPTO_PRIMER.md](CRYPTO_PRIMER.md) |
| `docs-map` | [README.md](README.md) (docs index) |
| `mission-pipeline` | [MISSION.md](MISSION.md) |
| `case-studies-timeline` | [CASE_STUDIES.md](CASE_STUDIES.md) |
