# CryptoLab user guide

A beginner-friendly tour of the seven tabs, with a few **Try this** exercises for each. You don't need to know any
cryptography to start; you'll pick it up as you go.

> **Safety first.** Anything marked **EXPERIMENTAL** (textbook RSA, small Diffie–Hellman groups, ciphers you design,
> toy LWE) is for learning only and is deliberately weak. To protect real data, use vetted standards from established
> libraries: AES-256-GCM, SHA-3, X25519, ML-KEM, ML-DSA, SLH-DSA.

**Getting started:** run `cargo run --release` (see the [README](../README.md#quick-start)), or open a tab directly,
e.g. `cargo run --release -- --tab notebook`. Switch tabs using the bar at the top of the window.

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
`help` for all functions, `vars` to see your variables, `clear` to start over. The full language reference is in the
[README](../README.md#notebook-language-reference).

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
is in the README ([Algorithm Emulator reference](../README.md#algorithm-emulator-reference)) and in the tab's
**Instruction set** view.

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

**Try this — how many rounds are enough?**

1. Back on **Toy Feistel**, change `.const ROUNDS 8` to `1`, run the test bench, and note the avalanche and the shape of
   the bit-difference histogram.
2. Repeat with 2, 3, 4 rounds. Where does the histogram match the ideal binomial curve? Real ciphers add a big safety
   margin on top of that point (AES-256 has 14 rounds).

**Try this — verify a real cipher**

1. Choose **Speck64/128**. The status line shows ciphertext `8c6fa548454e028b` for plaintext `3b7265747475432d` — the
   value published by Speck's designers. Your emulator just ran a real cipher correctly.
2. Step through the `setup:` entry to watch the key schedule write the 27 round keys into memory (`RK`).

**Design challenge:** write the missing `decrypt:` for **Toy SPN**, then confirm the round-trip check turns green.

*Lesson:* the test bench catches obvious mistakes, but **passing it proves nothing about security**. Use AES-256-GCM.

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

---

## Where next?

- Read [ARCHITECTURE.md](ARCHITECTURE.md) for diagrams of how RSA, Diffie–Hellman and hybrid post-quantum TLS fit
  together.
- Want to add an exercise or a whole new tab? See [CONTRIBUTING.md](../CONTRIBUTING.md).
