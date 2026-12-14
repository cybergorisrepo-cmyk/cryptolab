# CryptoLab user guide

A beginner-friendly tour of the ten tabs, with a few **Try this** exercises for each. You don't need to know any
cryptography to start; you'll pick it up as you go.

> **Safety first.** Anything marked **EXPERIMENTAL** (textbook RSA, small Diffie–Hellman groups, ciphers you design,
> toy LWE, toy hashes) is for learning only and is deliberately weak. To protect real data, use vetted standards from
> established libraries: AES-256-GCM, SHA-3, X25519, ML-KEM, ML-DSA, SLH-DSA, and Argon2id for passwords.

**Getting started:** download and open CryptoLab with the [install guide](INSTALL.md) (or, from the source code, run
`cargo run --release`; open a tab directly with e.g. `cargo run --release -- --tab notebook`). Switch tabs using the bar at the top of the window or with
**Ctrl+1 … Ctrl+9, Ctrl+0** (Cmd on macOS); **F1** opens the Help/About window. The **☀ Light / ☾ Dark** button in the
status bar switches the theme (or start with `--light` / `--dark`). Your last tab, the theme, your Notebook history and
your Emulator program are saved automatically between runs; start with `--reset` to start fresh and erase them (see the
[FAQ](FAQ.md#how-do-i-reset-cryptolab)).

The ideas behind every tab are explained in the [cryptography primer](CRYPTO_PRIMER.md); unfamiliar words are in the
[glossary](GLOSSARY.md).

Exact labels and layout inside each tab may differ slightly from this guide as the app evolves; the exercises use only
the values you type in.

---

## 1. Number Theory Lab (`--tab nt`)

The math that public-key cryptography is built on, shown step by step: gcd and extended Euclid, modular inverses,
fast modular exponentiation, primality tests, factoring, the Chinese Remainder Theorem, discrete logarithms — plus
complete walkthroughs of textbook RSA and Diffie–Hellman.

**Try this — RSA by hand (EXPERIMENTAL)**

1. In the RSA walkthrough, enter **p = 61**, **q = 53**, **e = 17**.
2. Check each step: n = p·q = **3233**, φ(n) = (p−1)(q−1) = **3120**, and d = e⁻¹ mod φ(n) = **2753** (found with the
   extended Euclidean algorithm — look at its step table).
3. Encrypt the message **m = 65**: c = 65¹⁷ mod 3233 = **2790**. Decrypt it back: 2790²⁷⁵³ mod 3233 = **65**.
4. Compare normal decryption with the **CRT** path: two small exponentiations mod p and mod q, then recombined. Same
   answer, about 4× less work — real RSA libraries do this.
5. *Why is this toy insecure?* n = 3233 factors instantly, and textbook RSA has no padding, so the same message always
   gives the same ciphertext. Real RSA uses ≥ 2048-bit keys with OAEP (encryption) or PSS (signatures).

**Try this — Diffie–Hellman (EXPERIMENTAL)**

1. In the Diffie–Hellman walkthrough, use **p = 23**, **g = 5**, Alice's secret **a = 6**, Bob's secret **b = 15**.
2. Alice sends A = 5⁶ mod 23 = **8**; Bob sends B = 5¹⁵ mod 23 = **19**. Both compute the shared secret **2**.
3. Play Eve: she only sees p, g, A and B. Solve the discrete log 5ˣ ≡ 8 (mod 23) — with p this small it's instant
   (x = 6). With a 2048-bit group or X25519 it is infeasible.

**Try this — primes**

- Test **561** for primality. It passes the old Fermat test for every base coprime to it (it is a *Carmichael number*),
  but Miller–Rabin catches it. Then factor it: 3 · 11 · 17.

---

## 2. Notebook (`--tab notebook`)

A MATLAB-style calculator for huge integers. Type a line, press Enter, and the result appears in the history. Type
`help` for all functions, `vars` to see your variables, `clear` to start over. **↑ / ↓** recall earlier inputs, and
the side panel lists your variables, ready-made examples and every function (click to insert). The full language
reference is [NOTEBOOK.md](NOTEBOOK.md).

The toolbar can **Open script…** (run every line of a `.cln` or `.txt` file, up to 5,000 lines), **Save script…**
(your inputs as a `.cln` file), **Export session…** (a Markdown transcript with outputs and errors) and **Copy all**.

**Try this — warm-up**

```text
2^100
0xff + 0b1010
-7 % 3                     # always non-negative: 2
factor(360)
isprime(2^127 - 1)         # a famous Mersenne prime
```

**Try this — redo RSA in one go**

```text
p = 61; q = 53; n = p*q; phi = (p-1)*(q-1); e = 17
d = modinv(e, phi)
c = modpow(65, e, n)
modpow(c, d, n)
```

**Try this — RSA on text with a random key (EXPERIMENTAL)**

```text
k = rsa(64)                # [n, e, d, p, q]
m = text2int("hi")
c = modpow(m, k[1], k[0])
int2text(modpow(c, k[2], k[0]))
```

**Try this — more number theory**

```text
egcd(240, 46)              # [g, x, y] with 240x + 46y = g
crt([2, 3, 2], [3, 5, 7])  # x ≡ 2 mod 3, 3 mod 5, 2 mod 7 → [23, 105]
primroot(23)               # a generator mod 23
dlog(5, 8, 23)             # Eve's attack on the DH exercise above
len(primes(1000))          # how many primes below 1000?
```

**Try this — tables and plots**

There are no loops; instead `table("expr", a, b)` evaluates an expression for every `x` from `a` to `b`, and
`map("expr", list)` for every element of a list. `plot`, `scatter` and `bar` draw the result right in the history.

```text
ys = table("modpow(5, x, 23)", 0, 21)
plot(ys, "5^x mod 23")              # jumps around: why discrete logs are hard
bar(powers(5, 23))                  # same values: 5 is a generator, every residue appears once
scatter(primes(200), "primes")      # x = index, y = the n-th prime
```

**Try this — bits and hashes**

```text
sha256("abc")                       # the FIPS 180-4 test vector, starts ba7816bf…
hamming(hex2int("0x" + sha256("abc")), hex2int("0x" + sha256("abd")))   # ≈ 128 of 256 bits differ
xor(bytes("hi"), [1, 1])            # byte-wise XOR → [105, 104]
popcount(255)                       # 8
```

---

## 3. Cipher Sandbox (`--tab cipher`) — EXPERIMENTAL

Design your own toy block cipher and put it through statistical tests. This is the best way to learn *why* real
ciphers look the way they do — and why you should never trust a homemade one.

**Try this — the avalanche effect**

A good cipher should change about **50 %** of its output bits when you flip a single input bit (the *avalanche
effect*). The S-box (substitution box) is the main source of this "confusion".

1. Build the cipher with a **linear** S-box (one where output bits are just XORs of input bits) and run the avalanche
   test. Note the result.
2. Switch to the **PRESENT** S-box (from the lightweight block cipher PRESENT, standardized in ISO/IEC 29192-2) and run
   the test again.
3. Compare the two results (and the per-bit details, if shown). Whatever the avalanche numbers say, a cipher whose
   only S-box is linear is linear as a whole, so it can be broken with simple linear algebra. The non-linear PRESENT
   S-box is designed to resist linear and differential cryptanalysis.
4. *Lesson:* passing a few statistical tests does **not** make a cipher secure. Real ciphers like AES survive decades of
   public cryptanalysis. Use AES-256-GCM.

---

## 3b. Algorithm Emulator (`--tab emu`) — EXPERIMENTAL

The Cipher Sandbox lets you pick from ready-made building blocks; the Emulator lets you write the whole cipher yourself,
instruction by instruction, in a tiny assembly language — and then debug it like a real CPU. The full instruction set
is in [EMULATOR.md](EMULATOR.md) and in the tab's **Instruction set** view. The views are **Editor & debugger**,
**Test bench**, **Attack**, **AI attack** and **Instruction set** (which also holds the challenges). **Open .casm… / Save .casm…**
load and save your program; the key and plaintext are stored in `; @key` / `; @plaintext` header comments.

**Try this — watch a Feistel round happen**

1. Open the tab: the **Toy Feistel** template is loaded and the debugger is paused inside the round function `F`.
2. Press **Step** a few times. The highlighted line moves, the register that just changed lights up, and the trace on the
   right lists every change (`r2: 89abcdef → 98c9fb2b`).
3. Click the line number next to `swap r0, r1` to set a breakpoint, then press **Run to breakpoint/end** — the machine
   stops after each round so you can watch the halves swap.

**Try this — break the XOR cipher**

1. Choose the **XOR-only** template and open **Test bench**.
2. It is flagged **AFFINE** and the avalanche is just 1.6 % (one flipped input bit flips exactly one output bit).
3. With one known plaintext `P` and ciphertext `C`, the key is simply `P ⊕ C`. Linear ciphers fall to a handful of
   known plaintexts.

**Try this — Break it**

1. Choose the **Linear-only SPN (breakable)** template. It has 12 rounds, a key schedule, S-boxes and a mixing layer —
   it *looks* serious — and the test bench even reports a healthy-looking avalanche.
2. Open the **Attack** view and press **▶ Run attack**. The attack only uses the encryption oracle: it asks for
   `E(0)` and for `E(eᵢ)` for each of the 64 single-bit plaintexts (65 chosen plaintexts in total), builds the 64 × 64
   bit matrix `A` with `E(x) = A·x ⊕ c`, inverts it by Gaussian elimination over GF(2), and checks the model on 100
   random blocks.
3. Paste any ciphertext into **Decrypt any ciphertext without the key** — the plaintext comes back, no key needed.
4. Run the same attack on **Toy Feistel**: the verification fails, because modular addition and multiplication are not
   linear. (That doesn't make the Feistel secure — only immune to *this* attack.)

**Try this — how many rounds are enough?**

1. Back on **Toy Feistel**, change `.const ROUNDS 8` to `1`, run the test bench, and note the avalanche and the shape of
   the bit-difference histogram.
2. Repeat with 2, 3, 4 rounds. Where does the histogram match the ideal binomial curve? Real ciphers add a big safety
   margin on top of that point (AES-256 has 14 rounds).

**Try this — verify a real cipher**

1. Choose **Speck64/128**. The status line shows ciphertext `8c6fa548454e028b` for plaintext `3b7265747475432d` — the
   value published by Speck's designers. Your emulator just ran a real cipher correctly.
2. Step through the `setup:` entry to watch the key schedule write the 27 round keys into memory (`RK`).

**Try this — the AI attack**

1. Load **Toy Feistel** and set `.const ROUNDS 2`. Open the **AI attack** view and press **▶ Run AI attack**.
   A one-neuron network learns, from pairs of outputs, to tell "this pair came from plaintexts differing in one bit"
   from "random pair" — about 99% of the time (z ≈ 80). The top output bits (around 11–15) show where it leaks: the
   odd multiplier in `F` keeps the lowest difference bit, and `rol 11` moves it to bit 11.
2. Try `ROUNDS 3`: still a clear win (≈ 68%). Then `ROUNDS 4` and `8`: the accuracy drops to ≈ 50%, a coin flip.
3. Move the **input bit to flip (Δ)** slider and increase the training pairs: does any setting win at 4 rounds?
4. *Lesson:* AI-assisted attackers learn statistical patterns automatically (a neural network did this against
   reduced-round Speck in 2019 — see the [case study](CASE_STUDIES.md#13-ai-finds-cipher-weaknesses-gohrs-neural-distinguisher-2019)).
   Surviving this small model is necessary, not sufficient: real ciphers keep a big margin of extra rounds. Details in
   [EMULATOR.md § 17](EMULATOR.md#17-ai-attack-machine-learning-distinguisher).

**Challenges:** the **Instruction set** view lists five challenges, each with a **Check** button that tests the
program and key currently in the editor:

1. *Fewest-round Feistel* — lower `ROUNDS` in Toy Feistel as far as possible while avalanche stays ≥ 49% and decrypt
   still works.
2. *Decrypt the Toy SPN* — write the missing `decrypt:` routine.
3. *Break the Linear-only SPN* — show the attack recovers the cipher and decrypts without the key.
4. *Unbreakable (by this attack)* — a cipher of *your own* (the stock Speck/XTEA templates don't count) that Break-it
   can't break and that passes every test-bench verdict. (Still EXPERIMENTAL!)
5. *Beat the AI* — your own cipher must decrypt, resist Break-it, and keep the AI attack at a coin flip (z ≤ 5) for
   three input differences. It reports the instructions per block, so designers compete on **efficiency**: the stock
   Toy Feistel passes at 6 rounds (87 instructions/block) — can you do better?

**Share your design:** **Export report…** (or **Copy report**) turns your cipher, key and its latest test-bench,
Break-it, AI-attack and challenge results into a Markdown post. Post it in the project's GitHub Discussions under
*Show and tell* and invite others to break it — that is how real cryptography earns trust.

*Lesson:* the test bench catches obvious mistakes, but **passing it proves nothing about security**. Use AES-256-GCM.

---

## 3c. Hash & Password Lab (`--tab hash`)

Hash functions and password storage, in three views: **Hash explorer**, **Collisions (birthday)** and
**Password storage**. The real hashes (SHA-256, SHA-512, SHA3-256, SHA3-512) and password schemes (PBKDF2, Argon2id)
come from vetted RustCrypto crates; the short toy hashes are EXPERIMENTAL. Background:
[primer § 6](CRYPTO_PRIMER.md#6-hash-functions) and [§ 13](CRYPTO_PRIMER.md#13-password-hashing).

**Try this — the avalanche effect**

1. In **Hash explorer**, type a message and pick a bit to flip. The two digests are shown with the changed bits
   highlighted — about half of them change.
2. Switch between SHA-256 and SHA3-256: completely different designs (Merkle–Damgård vs sponge), same behaviour. The
   average over many single-bit flips sits right at 50%.

**Try this — the birthday paradox**

1. In **Collisions (birthday)**, choose *SHA-256 truncated to n bits* with a small `n` (say 24) and search. A collision
   appears after roughly `2^(n/2)` tries — a few thousand, not 16 million.
2. Increase `n` a few bits at a time and watch the number of tries grow by about √2 per bit. Extrapolate to `n = 256`:
   about 2¹²⁸ tries, which is why real digests are 256 bits long.
3. Pick the *toy poly-31 string hash*: it can be collided on purpose with zero search ("Aa" and "BB" hash alike), the
   way Java's `String.hashCode` does.

**Try this — storing passwords**

1. In **Password storage**, type a password. CryptoLab stores it four ways and times each on your machine: plain
   SHA-256, salted SHA-256, PBKDF2-HMAC-SHA256 (600,000 iterations) and Argon2id (19 MiB memory, 2 passes,
   parallelism 1 — the OWASP minimums).
2. Compare the estimated time for an attacker to try every password of that shape. The attacker speeds are
   illustrative round numbers (for example 10¹⁰ SHA-256 guesses per second on a GPU rig), not measurements — look at the
   orders of magnitude.
3. Make the password longer instead of "more complex" and watch which change helps more. Common passwords are flagged
   regardless of length.
4. Use **Log in** to check a password against the stored Argon2id hash (a PHC string such as
   `$argon2id$v=19$m=19456,t=2,p=1$…`).

*Lesson:* fast hashes are for data, not for passwords. Store passwords with Argon2id — and prefer passkeys over
passwords altogether ([primer § 14](CRYPTO_PRIMER.md#14-passkeys)).

---

## 4. Algorithm Benchmark (`--tab bench`)

Measures **real, vetted** implementations on your own machine: AES-GCM, SHA-2, SHA-3, RSA, P-256, X25519, ML-KEM and
ML-DSA. Benchmarks run in the background, so the window stays responsive.

**Try this**

1. Run the benchmarks and compare **RSA** with **X25519** for key agreement / key generation. Elliptic curves give the
   same security with much smaller keys and much faster operations.
2. Compare **ML-KEM** (post-quantum) with **X25519**. ML-KEM is fast too — its cost is mainly in larger keys and
   ciphertexts. That is why TLS now uses the hybrid **X25519MLKEM768** (see
   [ARCHITECTURE.md](ARCHITECTURE.md#5-the-real-world-counterpart-hybrid-post-quantum-tls)).
3. Compare **SHA-2** with **SHA-3** throughput.
4. Build in release mode (`cargo run --release`) for meaningful numbers — debug builds are many times slower.

---

## 5. Elliptic Curve Explorer (`--tab ec`)

Elliptic curves power X25519, P-256, ECDSA and Ed25519. Here you can see them over the real numbers (smooth curves) and
over small finite fields (scattered points).

**Try this — a curve over F₁₇**

1. Set up the curve **y² = x³ + 2x + 2** over the field with **p = 17** (that is, a = 2, b = 2).
2. Count the points: there are **18** points with coordinates, plus the *point at infinity* — **19** in total.
3. Take **P = (5, 1)**. Add it to itself: **2P = (6, 3)**, then 3P = (10, 6), 4P = (3, 1), …
4. Keep going: **19P** is the point at infinity, so P generates the whole group (its order is 19).
5. *The hard problem:* given P and Q = kP, find k. That is easy for 19 points and infeasible on curves with ~2²⁵⁵
   points like Curve25519.

---

## 6. Lattice Lab (`--tab lattice`)

Lattices are the foundation of the new post-quantum standards **ML-KEM** (key exchange) and **ML-DSA** (signatures).

**Try this — bases**

- Look at a 2D lattice drawn from a "nice" (short, nearly perpendicular) basis and from a "bad" (long, skewed) basis of
  the same lattice. Same grid of points — but finding short vectors from the bad basis is hard. That asymmetry is the
  core idea.

**Try this — LWE noise (EXPERIMENTAL)**

*Learning With Errors* hides a secret inside linear equations with a little random noise added.

1. Start with **no noise**: the secret can be recovered by ordinary linear algebra (Gaussian elimination).
2. Add a **small amount of noise**: decryption still works, but the secret can no longer simply be solved for.
3. Increase the noise until decryption **starts failing**. Real schemes choose parameters so that noise is big
   enough for security but small enough to always decrypt correctly.

---

## 7. Threat Map (`--tab threat`)

Cryptography is one part of security. The Threat Map connects **targets** to the **attacks** they face and the
**defenses** that counter them.

**Try this — a bank**

1. Select the **Bank** target.
2. Go through its attacks. For each, ask: is this stopped by cryptography (e.g. eavesdropping → TLS 1.3), or by
   something else (e.g. phishing → MFA and user training, ransomware → backups and least privilege)?
3. Find where *post-quantum* threats appear ("harvest now, decrypt later") and which defenses address them
   (ML-KEM, ML-DSA, SLH-DSA).
4. Compare with another target and notice which threats are shared.

**Try this — AI agents (copilots, support bots, coding and autonomous agents)**

The sixth target, **AI agents**, covers systems where an AI model reads data and calls tools. Its 10 attacks follow the
[OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/) (LLM01–LLM10) and show
[MITRE ATLAS](https://atlas.mitre.org/) technique IDs (e.g. `AML.T0051.001` Indirect Prompt Injection) next to MITRE
ATT&CK IDs.

1. Select **AI agents** and open the top attack, *indirect prompt injection → data exfiltration through tool calls*.
   Notice that the fixes are mostly *architecture*, not crypto: treat retrieved content as data, scope and shorten tool
   credentials, require human approval for risky actions, log every agent action.
2. Find where cryptography *does* help: signed model artifacts and provenance (supply chain), mTLS workload identity for
   agents, and post-quantum protection for stored conversations ("harvest now, decrypt later").
3. Read the matching section of the [best-practices guide](BEST_PRACTICES.md) ("Defending against AI and AI agents").

---

## 8. Hippo Coins (`--tab coins`) — pretend coins, EXPERIMENTAL

A practice blockchain that lives only in this window. The coins (ticker **PLAYHIPPO**) are play money: they are worth
nothing, are never saved or sent anywhere, and have nothing to do with any real cryptocurrency or token. The lesson
shows how coins are created and moved, why signatures and proof of work matter, and why "a brand-new coin" is no
reason to trust anything.

![Hippo Coins](screenshots/hippo-coins.png)

**Play it like a game.** The lesson has five stages, cleared in order. Each one gives a **LEVEL UP** with 100 XP and
a one-line lesson; the level bar at the top shows where you are, the next goal is marked ▶, and later stages stay 🔒
locked:

| Stage | Name | Goal |
|---|---|---|
| 1 | Coin Maker | mint some coins |
| 2 | Block Miner | mine a block |
| 3 | Big Spender | send coins and get the payment mined (unlocks **Be the attacker**) |
| 4 | Double-Spend Stopper | try to spend the same coins twice |
| 5 | Chain Detective | edit an old payment and re-mine: still rejected |

Clearing all five earns the free **Coin Detective** badge (no cash value). **↺ Start over** resets the chain and the
levels.

The tab has five sections, top to bottom:

1. **Pretend wallets.** *Hippo Mint*, *Momo* and *Pip* each have a real ECDSA P-256 key pair (made from a fixed seed so
   the lesson is repeatable). An address is a hash of the public key. Only Hippo Mint may create coins, and the supply is
   capped at 1,000,000.
2. **Mint and send.** Every action is a signed message: "pay N coins from A to B, payment #k". The payment number
   (nonce) stops replays and double-spends. New payments wait in a queue until they are mined.
3. **Mine a block.** Mining puts the waiting payments in a block that links to the previous block's hash, then tries
   nonce after nonce until the block's SHA-256 hash starts with enough zero bits. Each extra bit doubles the work.
4. **The chain.** Every block is shown newest first, with its link, hash and payments. The checker replays the whole
   chain: hashes, links, proof of work, signatures, balances and payment numbers.
5. **Be the attacker.** Edit an old payment, re-mine the chain, try a double-spend, or forge a mint, and read why each
   one fails.

**Try this**

1. Mint 100 PLAYHIPPO to Momo, send 25 to Pip, then press **⛏ Mine block**. The balances move from *After waiting
   payments* to *Confirmed*.
2. Move the difficulty slider from 10 to 16 bits and mine again: about 64 times more tries for one block.
3. Press **Edit an old payment**. Block 1 now claims 999,999 coins, and the chain turns red from that block on.
   ![Hippo Coins after an edit](screenshots/hippo-coins-attack.png)
4. Press **Re-mine everything after it**. The hashes and links are fixed, but the chain is still rejected: the edited
   payment's signature no longer matches. Changing history needs the secret key *and* the most mining power.
5. Press **Try a double-spend**: the second payment with the same payment number is refused.

> **Why this matters.** Anyone can create a coin with a name, a logo and a blockchain in minutes, exactly as you just
> did. That says nothing about its value. "Get in early" pitches for new tokens are a classic scam.

---

## Where next?

- The [cryptography primer](CRYPTO_PRIMER.md) explains the concepts behind every exercise, and the
  [FAQ](FAQ.md) answers common questions.
- The [Notebook](NOTEBOOK.md) and [Emulator](EMULATOR.md) references specify every function and instruction.
- Read [ARCHITECTURE.md](ARCHITECTURE.md) for diagrams of how RSA, Diffie–Hellman and hybrid post-quantum TLS fit
  together.
- Want to add an exercise or a whole new tab? See [CONTRIBUTING.md](../CONTRIBUTING.md).
