# CryptoLab architecture

CryptoLab is a two-crate Cargo workspace:

| Crate | Kind | Responsibility |
|---|---|---|
| `crates/cryptolab-core` | library | All math and crypto logic: number theory, toy RSA/DH, the Notebook language, toy cipher builder, benchmarks, elliptic curves, lattices, threat knowledge base. **No GUI code.** Unit-tested. |
| `crates/cryptolab-app` | binary (`cryptolab-app`) | The desktop GUI built with `eframe` / `egui` / `egui_plot`. One file per tab in `src/tabs/`, routed by `src/app.rs`. |

Keeping the core GUI-free means every algorithm can be tested with plain `cargo test`, and a future front end
(for example a WASM web build) can reuse it unchanged.

All diagrams below are [Mermaid](https://mermaid.js.org/) and render directly on GitHub. The sources live in
[`docs/diagrams/`](diagrams/) as `.mmd` files, with pre-rendered `.svg` copies next to them.

## 1. Workspace and crate graph

```mermaid
flowchart LR
    subgraph APP["cryptolab-app (GUI binary)"]
        direction TB
        main["main.rs<br/>--tab argument"] --> appmod["app.rs<br/>CryptoLabApp + Tab enum"]
        appmod --> tabs["tabs/*.rs<br/>8 workspaces"]
        tabs --> widgets["widgets.rs<br/>shared UI helpers"]
    end

    subgraph GUI["GUI crates"]
        eframe["eframe"]
        egui["egui"]
        plot["egui_plot"]
    end

    subgraph CORE["cryptolab-core (pure library, no GUI)"]
        direction TB
        nt["nt<br/>number theory"]
        toy["toy<br/>textbook RSA / DH"]
        notebook["notebook<br/>expression language"]
        cipher["cipher<br/>toy block-cipher builder"]
        bench["bench<br/>vetted-algorithm benchmarks"]
        ec["ec<br/>elliptic curves"]
        lattice["lattice<br/>2D lattices + LWE"]
        threats["threats<br/>threat-model knowledge base"]
        emu["emu<br/>sandboxed VM + assembler"]
        emu --> cipher
        notebook --> nt
        notebook --> toy
        toy --> nt
    end

    subgraph EXT["External crates"]
        bigint["num-bigint / num-integer / num-traits"]
        nalg["nalgebra"]
        rc["RustCrypto: aes-gcm, sha2, sha3, rsa, p256"]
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
```

<sub>Source: [`docs/diagrams/crate-graph.mmd`](diagrams/crate-graph.mmd) · Rendered: [`crate-graph.svg`](diagrams/crate-graph.svg)</sub>

Core modules (`cryptolab_core::…`):

| Module | Contents |
|---|---|
| `nt` | gcd / extended Euclid, modular inverse, square-and-multiply with traces, Miller–Rabin, sieve, factoring, Euler φ, order, primitive roots, CRT, discrete log (baby-step giant-step) |
| `toy` | Step-by-step textbook RSA (incl. CRT decryption, sign/verify) and Diffie–Hellman — **EXPERIMENTAL** |
| `notebook` | The MATLAB-style expression language used by the Notebook tab |
| `cipher` | Toy block-cipher builder and statistical tests — **EXPERIMENTAL** |
| `bench` | Benchmarks of vetted algorithms (AES-GCM, SHA-2/3, RSA, P-256, X25519, ML-KEM, ML-DSA) |
| `ec` | Elliptic curves over the reals and small finite fields |
| `lattice` | 2D lattices and Learning With Errors (LWE) toys |
| `threats` | Threat-model knowledge base for the Threat Map |

The constant `cryptolab_core::EXPERIMENTAL` holds the banner text shown wherever toy or user-designed crypto appears.

## 2. Application runtime flow

`egui` is an *immediate-mode* GUI: every frame, `CryptoLabApp::ui` redraws the whole window from the current state.
Long-running work (benchmarks) runs on a background thread so the UI never freezes; the tab polls for results and
requests repaints while the work is in progress.

```mermaid
flowchart TD
    start(["cargo run --release -- --tab notebook"]) --> mainfn["main(): parse --tab → Tab::from_arg"]
    mainfn --> native["eframe::run_native"]
    native --> loop{{"eframe event loop<br/>(one pass per frame)"}}
    loop --> appui["CryptoLabApp::ui"]
    appui --> top["Top panel: tab bar<br/>(selectable_value per Tab)"]
    appui --> bottom["Bottom panel: safety status line"]
    appui --> central["CentralPanel: match self.tab"]
    central --> tabui["Active tab: XxxTab::ui(ui)"]
    tabui --> corecall["cryptolab-core call<br/>(nt, toy, notebook, cipher, ec, lattice, threats)"]
    corecall --> tabui
    tabui -->|"Run benchmark"| spawn["std::thread::spawn<br/>cryptolab_core::bench"]
    spawn -->|"results via mpsc / Arc&lt;Mutex&gt;"| poll["Benchmark tab polls each frame"]
    poll -->|"while running: request_repaint()"| loop
    tabui --> loop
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
    lexer --> parser["Precedence-climbing parser<br/>unary, postfix [i], calls, lists"]
    parser --> ast["AST (Expr)"]
    ast --> eval["Evaluator"]
    env[("Env<br/>variables + ans")] <--> eval
    eval --> funcs["Built-in functions<br/>modpow, egcd, factor, crt, rsa, ..."]
    funcs --> eval
    eval --> value["Value<br/>Int | Bool | Str | List"]
    value --> cell["History cell<br/>(input, output or error)"]
    builtin --> cell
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
the test bench (`cryptolab_core::emu`), which reuses the randomness tests from `cipher`.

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
```

<sub>Source: [`docs/diagrams/emulator-pipeline.mmd`](diagrams/emulator-pipeline.mmd) · Rendered: [`emulator-pipeline.svg`](diagrams/emulator-pipeline.svg)</sub>

## Regenerating the SVGs

```bash
npm install -g @mermaid-js/mermaid-cli     # provides `mmdc` (downloads a headless Chromium)
cd docs/diagrams
for f in *.mmd; do mmdc -i "$f" -o "${f%.mmd}.svg" -b white; done
```
