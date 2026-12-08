# Algorithm Emulator reference

The **Algorithm Emulator** tab (`--tab emu`) lets you design a block cipher in a small assembly language, run it on a
sandboxed virtual CPU with a step debugger, put it through a statistical **test bench** next to AES-256, and attack it
with a chosen-plaintext **Break it** attack that defeats any affine cipher and an **AI attack** — a
machine-learning distinguisher in the spirit of AI-assisted cryptanalysis.

Its purpose, in line with the [mission](MISSION.md): to prototype new algorithms meant to withstand AI-driven attacks,
and to test them with AI-style attacks. Anything designed here stays EXPERIMENTAL until it has survived years of open
cryptanalysis.

The tab has five views: **Editor & debugger**, **Test bench**, **Attack**, **AI attack** and **Instruction set** (the in-app
reference, with the design **challenges** beside it). **Open .casm… / Save .casm…** load and save programs;
**Export report… / Copy report** turn the current design and its results into a Markdown write-up to
[share and get attacked](#18-share-your-design-markdown-report).

This page is the complete specification: the machine model, the calling convention, every instruction with its exact
semantics, addressing, directives, the sandbox limits and faults, the formulas behind every test-bench metric, and a
line-by-line walkthrough of the Toy Feistel template.

The implementation is [`crates/cryptolab-core/src/emu.rs`](../crates/cryptolab-core/src/emu.rs) (assembler, VM, test
bench, templates); the statistical tests are shared with the Cipher Sandbox in
[`cipher.rs`](../crates/cryptolab-core/src/cipher.rs). The GUI is
[`crates/cryptolab-app/src/tabs/emulator.rs`](../crates/cryptolab-app/src/tabs/emulator.rs).

> [!WARNING]
> Everything you build here is **EXPERIMENTAL — educational only, not for production.** Passing every test on this
> page does **not** make a cipher secure: the tests catch gross mistakes, not clever attacks. Real ciphers earn trust
> through years of public cryptanalysis. To protect data, use AES-256-GCM (or ChaCha20-Poly1305) from a vetted library.

## Contents

- [1. Execution pipeline](#1-execution-pipeline)
- [2. Machine model](#2-machine-model)
- [3. Calling convention](#3-calling-convention)
- [4. Source format](#4-source-format)
- [5. Operands and addressing](#5-operands-and-addressing)
- [6. Directives](#6-directives)
- [7. Instruction set](#7-instruction-set)
- [8. Sandbox limits and faults](#8-sandbox-limits-and-faults)
- [9. Assembler errors](#9-assembler-errors)
- [10. Test bench](#10-test-bench)
- [11. Worked example: Toy Feistel, line by line](#11-worked-example-toy-feistel-line-by-line)
- [12. Templates](#12-templates)
- [13. Tips and exercises](#13-tips-and-exercises)
- [14. Break it: the affine-recovery attack](#14-break-it-the-affine-recovery-attack)
- [15. `.casm` files](#15-casm-files)
- [16. Challenges](#16-challenges)
- [17. AI attack: machine-learning distinguisher](#17-ai-attack-machine-learning-distinguisher)
- [18. Share your design: Markdown report](#18-share-your-design-markdown-report)

## 1. Execution pipeline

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

<sub>Source: [`diagrams/emulator-pipeline.mmd`](diagrams/emulator-pipeline.mmd) · Rendered: [`emulator-pipeline.svg`](diagrams/emulator-pipeline.svg)</sub>

1. **Assemble.** The source is assembled in two passes. Pass 1 reads directives, records labels and lays out data in
   memory; pass 2 turns every instruction line into an `Op`, resolving labels, constants and symbols. *All* errors are
   collected and reported with line numbers (not just the first one).
2. **Key setup.** A fresh VM is created from the assembled memory image, the key is written to `K`, and — if the
   program has a `setup:` label — `setup` runs once. The resulting memory becomes the **snapshot**.
3. **Encrypt / decrypt.** Every block starts from a fresh copy of the snapshot with all registers cleared and the
   block in `r0..`. Memory written while encrypting one block is therefore *not* visible to the next block.
4. **Debug or test.** The debugger single-steps the same VM; the test bench calls encrypt thousands of times.

## 2. Machine model

```mermaid
flowchart LR
    subgraph CPU["CPU"]
        direction TB
        regs["registers r0 ... r15<br/>32-bit, wrapping arithmetic"]
        block["block in/out:<br/>r0 (most significant) .. r3"]
        pc["pc: index of next instruction"]
        stack["call stack<br/>max depth 64 (return addresses)"]
        steps["step counter<br/>limit 200,000 per block<br/>(setup: 2,000,000)"]
    end

    subgraph MEM["Memory: 1024 words of 32 bits (addresses 0 .. 1023)"]
        direction TB
        k["0 .. 7: K - key words, big-endian<br/>(unused words = 0)"]
        gap["8 .. 15: free (zero at start)"]
        data["16 ...: .data / .table / .space<br/>allocated in source order"]
        rest["... up to 1023: zero"]
        k --- gap --- data --- rest
    end

    subgraph PROG["Program (separate from memory)"]
        direction TB
        instrs["instruction list<br/>(not addressable, not writable)"]
        entries["entry labels:<br/>setup: (optional)<br/>encrypt: (required)<br/>decrypt: (optional)"]
    end

    CPU -- "ld / st / sbox8 / sbox4<br/>every address bounds-checked" --> MEM
    PROG -- "fetch by pc" --> CPU
```

<sub>Source: [`diagrams/emulator-machine.mmd`](diagrams/emulator-machine.mmd) · Rendered: [`emulator-machine.svg`](diagrams/emulator-machine.svg)</sub>

| Component | Specification |
|---|---|
| Registers | 16 general-purpose registers `r0`–`r15`, each an unsigned 32-bit word. All arithmetic wraps modulo 2³². There are no flags. |
| Memory | 1024 words of 32 bits, word-addressed (address 0 … 1023). Constant `MEM_WORDS = 1024`. |
| Key area `K` | Words 0–7 (`KEY_BASE = 0`). The key is stored big-endian: the first 8 hex digits of the key go to `K[0]`. Words beyond the key size are zero. |
| Data area | Starts at word 16 (`DATA_BASE = 16`). `.data`, `.table` and `.space` allocate consecutive regions in the order they appear. Words 8–15 are free scratch space (zero at start). |
| Program | A list of instructions, separate from memory (Harvard architecture). Code cannot be read or modified by the program. `pc` is the index of the next instruction. |
| Call stack | Return addresses only, at most 64 entries (`MAX_CALL_DEPTH`). Not part of memory. |
| Step counter | Counts executed instructions (including the final `halt`). |

## 3. Calling convention

| Item | Convention |
|---|---|
| Block size | `.block 32`, `64` or `128` → 1, 2 or 4 words. Default 64. |
| Input | The plaintext (or ciphertext, for `decrypt`) is split into 32-bit words, **most significant word first**, and placed in `r0`, `r1`, `r2`, `r3`. A 64-bit block `0123456789abcdef` gives `r0 = 0x01234567`, `r1 = 0x89abcdef`. |
| Other registers | All other registers are **0** at entry. |
| Output | When `halt` executes, the result is read back from the same registers (`r0..r(words-1)`). |
| Memory at entry | The post-`setup` snapshot (or the initial image plus key if there is no `setup`). |
| `setup:` (optional) | Runs once per key with all registers 0 and no block. Typical use: expand the key into round keys stored in a `.space` area. Its register values are discarded; only memory is kept. |
| `encrypt:` (required) | Encrypts one block. Missing → assembler error `missing required 'encrypt:' label`. |
| `decrypt:` (optional) | Decrypts one block. Enables the round-trip test; without it the test bench reports that reversibility can't be checked. |
| Key size | `.key 32` … `.key 256` in steps of 32. Default 128. A shorter hex key in the UI is left-padded with zeros. |
| Subroutines | `call L` pushes the return index; `ret` pops it. There are no caller/callee-saved rules — document in comments which registers a routine uses (see `F:` in the [worked example](#11-worked-example-toy-feistel-line-by-line)). |

Entry labels are ordinary labels; execution starts at the instruction that follows them and runs until `halt`. Code
can be shared between entries (the XOR template's `decrypt:` is just `jmp encrypt`).

## 4. Source format

One statement per line:

```text
[label:] [label:] [instruction | directive]   [; comment]
```

- **Comments** start with `;` or `#` and run to the end of the line (a `;`/`#` inside the quoted `.name` string does
  not start a comment).
- **Labels** are identifiers followed by `:`. Several labels may precede one instruction, and a label may share a
  line with an instruction (`again: ld r4, [RC + r3]`). A label on a line of its own refers to the next instruction.
  Labels are case-sensitive and must be unique.
- **Identifiers** (labels, constants, symbols): an ASCII letter or `_`, then ASCII letters, digits or `_`. The names
  `r0`–`r15` (any case) and `K` are reserved.
- **Mnemonics, register names and directive names** are case-insensitive (`XOR R1, R2` is fine).
- **Operands** are separated by commas.
- **Numbers**: decimal (`42`), hexadecimal (`0x2A`), binary (`0b101010`), with optional `_` separators (`0xdead_beef`)
  and an optional leading `-` (two's complement: `-1` = `0xffffffff`). Every number must fit in 32 bits.

## 5. Operands and addressing

| Operand kind | Written as | Meaning |
|---|---|---|
| Register `rd`, `rs`, `ra`, `rb`, `rc` | `r0` … `r15` | a register |
| Source `src` | register, number, `.const` name, symbol name, or `K` | a register's value, or an immediate. A symbol name or `K` evaluates to its **address** (e.g. `mov r1, RK` puts the address of `RK` in `r1`). |
| Label `L` | identifier | an instruction index (defined anywhere in the file) |
| Table `T` | `.table`/`.data`/`.space` symbol | base address of a lookup table (`sbox8`/`sbox4` only) |
| Memory `[addr]` | `[term + term …]` | a word in memory, see below |

### Memory addressing

A memory operand is a sum of terms inside brackets:

```text
[ term (+|-) term (+|-) term ... ]
term = register | number | .const name | symbol name | K
```

- At most **two registers**, and registers can only be **added** (`[RK + r2 + r3]` is fine, `[RK - r2]` is not).
- Any number of constant terms can be added or subtracted; they are folded into one immediate at assembly time.
- The effective address is `imm + reg₁ + reg₂`, computed with 32-bit wrap-around, and then **bounds-checked** against
  0…1023 at run time.

| Mode | Example | Effective address |
|---|---|---|
| absolute | `[K]`, `[20]`, `[RK + 3]` | constant |
| register indirect | `[r5]` | `r5` |
| base + index | `[K + r4]`, `[RK + r2]` | symbol address + register |
| base + index + offset | `[RK + r2 + 1]`, `[L + r2 + 3]` | symbol address + register + constant |
| two registers | `[r1 + r2]`, `[T + r1 + r2]` | sum of both (+ constant) |

## 6. Directives

Directives start with `.`, are case-insensitive, and are processed in pass 1 (so a directive must appear **before**
any `.const`/`.data` that refers to it, but labels may be used before they are defined).

| Directive | Syntax | Effect |
|---|---|---|
| `.name` | `.name "My cipher"` | Display name shown in the test-bench report. Default `Untitled cipher`. |
| `.block` | `.block 32\|64\|128` | Block size in bits. Default 64. |
| `.key` | `.key N` | Key size in bits, a multiple of 32 from 32 to 256. Default 128. |
| `.const` | `.const NAME value` | Named 32-bit constant. `value` may be a number, an earlier constant, an earlier symbol (its address) or `K`. Constants take no memory. |
| `.data` | `.data NAME w w …` | Allocate one word per value and initialise it. Values are separated by spaces and/or commas and may be numbers, earlier constants or symbol addresses. |
| `.table` | `.table NAME v v …` | Same as `.data`; by convention used for S-boxes (`sbox8` needs ≥ 256 entries, `sbox4` ≥ 16). |
| `.space` | `.space NAME count` | Allocate `count` zero-initialised words (e.g. for round keys written by `setup`). `count` must be > 0. |

Allocation is sequential from address 16: in the Speck64/128 template, `.space RK 27` occupies 16–42 and `.space L 30`
occupies 43–72. Running out of memory gives `out of memory: only 1024 words available`.

## 7. Instruction set

Notation: `R[x]` is register `x`, `M[a]` is memory word `a`, `val(src)` is a register's value or the immediate, all
arithmetic is on `u32` modulo 2³², `pc` is the index of the current instruction, and `next = pc + 1` unless a jump
changes it. Every executed instruction (including `halt`) adds 1 to the step counter.

### Data movement

| Instruction | Semantics | Notes |
|---|---|---|
| `mov rd, src` | `R[rd] ← val(src)` | `mov r1, RK` loads the *address* of `RK` |
| `swap ra, rb` | `(R[ra], R[rb]) ← (R[rb], R[ra])` | |
| `ld rd, [addr]` | `a ← addr; if a ≥ 1024: fault; R[rd] ← M[a]` | |
| `st [addr], src` | `a ← addr; if a ≥ 1024: fault; M[a] ← val(src)` | |

### Arithmetic and logic (`op rd, src`)

| Instruction | Semantics |
|---|---|
| `add rd, src` | `R[rd] ← (R[rd] + val(src)) mod 2³²` |
| `sub rd, src` | `R[rd] ← (R[rd] − val(src)) mod 2³²` |
| `mul rd, src` | `R[rd] ← (R[rd] × val(src)) mod 2³²` (low 32 bits of the product) |
| `xor rd, src` | `R[rd] ← R[rd] ⊕ val(src)` |
| `and rd, src` | `R[rd] ← R[rd] & val(src)` |
| `or rd, src` | `R[rd] ← R[rd] \| val(src)` |
| `not rd` | `R[rd] ← ¬R[rd]` (bitwise complement) |
| `shl rd, src` | `n ← val(src); R[rd] ← (n < 32) ? R[rd] << n : 0` |
| `shr rd, src` | `n ← val(src); R[rd] ← (n < 32) ? R[rd] >> n : 0` (logical, zero-fill) |
| `rol rd, src` | `n ← val(src) & 31; R[rd] ← (R[rd] << n) \| (R[rd] >> (32 − n))` |
| `ror rd, src` | `n ← val(src) & 31; R[rd] ← (R[rd] >> n) \| (R[rd] << (32 − n))` |

### S-box substitution

| Instruction | Semantics |
|---|---|
| `sbox8 rd, T` | For each byte `i = 0..3` of `R[rd]`: `bᵢ ← (R[rd] >> 8i) & 0xff`; `outᵢ ← M[T + bᵢ] & 0xff`. Then `R[rd] ← Σ outᵢ << 8i`. `T` must have ≥ 256 entries. |
| `sbox4 rd, T` | For each nibble `i = 0..7`: `nᵢ ← (R[rd] >> 4i) & 0xf`; `outᵢ ← M[T + nᵢ] & 0xf`. Then `R[rd] ← Σ outᵢ << 4i`. `T` must have ≥ 16 entries. |

The minimum table length is checked by the assembler, so these instructions can never read outside the table. Only
the low 8 (or 4) bits of each table entry are used. Because the table lives in ordinary memory, `setup` may compute
or overwrite it (key-dependent S-boxes).

### Control flow

| Instruction | Semantics |
|---|---|
| `jmp L` | `next ← L` |
| `jz rs, L` | `if R[rs] = 0: next ← L` |
| `jnz rs, L` | `if R[rs] ≠ 0: next ← L` |
| `jeq ra, src, L` | `if R[ra] = val(src): next ← L` |
| `jlt ra, src, L` | `if R[ra] < val(src)` (**unsigned** comparison)`: next ← L` |
| `loop rc, L` | `R[rc] ← R[rc] − 1 (mod 2³²); if R[rc] ≠ 0: next ← L` — runs the body `rc` times when `rc ≥ 1` at entry. With `rc = 0` it wraps to 2³² − 1 and the step budget stops it. |
| `call L` | `if depth = 64: fault; push(next); next ← L` |
| `ret` | `if stack empty: fault; next ← pop()` |
| `halt` | stop; the block is read from `r0..` |
| `nop` | do nothing |

## 8. Sandbox limits and faults

User programs run in a pure interpreter with no access to the host: there are no I/O instructions, no system calls,
no way to allocate memory, and code is not addressable. Every way a program can go wrong is turned into a **fault**
with a line number — the app never crashes.

| Limit | Value | Constant |
|---|---|---|
| Memory | 1024 words, every `ld`/`st` bounds-checked | `MEM_WORDS` |
| Call depth | 64 nested `call`s | `MAX_CALL_DEPTH` |
| Steps per block (encrypt/decrypt) | 200,000 | `DEFAULT_MAX_STEPS` |
| Steps for `setup` | 2,000,000 (10×) | |
| Steps in the interactive debugger | 2,000,000 per run | |

| Fault message | Cause |
|---|---|
| `line N: load from address A is outside memory (0–1023)` | `ld` with an effective address ≥ 1024 |
| `line N: store to address A is outside memory (0–1023)` | `st` with an effective address ≥ 1024 |
| `line N: call stack overflow (depth 64) — runaway recursion?` | 65th nested `call` |
| `line N: 'ret' with an empty call stack` | `ret` outside a subroutine |
| `line N: step limit of 200000 reached — infinite loop?` | step budget exhausted |
| `line N: ran off the end of the program (pc = P) — missing 'halt'?` | execution continued past the last instruction (N is the last line that ran) |
| `setup: …` | any of the above while running `setup` (the cipher can't be built) |

## 9. Assembler errors

The assembler reports every problem it finds, sorted by line. Each erroneous instruction is replaced by `nop`
internally so that label positions stay correct. Examples:

```text
line 1: .block must be 32, 64 or 128
line 3: expected a register r0–r15, got 'r16'
line 4: registers can only be added in an address, not subtracted
line 5: unknown table 'T' (define it with .table)
line 6: unknown label 'nowhere'
line 7: unknown instruction 'frob'
line 8: 'add' takes 2 operand(s), got 1
line 9: unknown directive '.foo'
```

Others: `label 'x' defined twice`, `'K' is reserved and can't be a label`, `'X' already defined`,
`'foo' is not a number, register, constant or symbol`, `memory operand must look like [K + r1], got '…'`,
`at most two registers in an address`, `table 'S' has 16 entries; this instruction needs at least 256`,
`.key must be a multiple of 32 between 32 and 256`, `usage: .const NAME value`, `usage: .space NAME count`,
`missing required 'encrypt:' label`, `program has no instructions`.

## 10. Test bench

The test bench (`emu::analyze`) runs the following checks against your cipher with the key from the UI. Random
inputs come from a seeded SplitMix64 generator, so the same program, key and settings always give the same report.

| Setting | Default | Notes |
|---|---|---|
| Avalanche samples `S` | 64 | slider 8–512 in the UI; each sample costs `n + 1` encryptions |
| Keystream length | 32 KiB | for the randomness tests |
| Seed | 2026 | |

Notation: `n` = block size in bits, `E` = encryption under the current key, `HW(x)` = Hamming weight (number of 1
bits), `eᵢ` = the block with only bit `i` set (bit 0 is the least significant bit of the block).

### 10.1 Round trip

If the program has `decrypt:`, 256 random blocks `p` are checked: pass if `D(E(p)) = p` for all of them. The report
shows the count and one example (plaintext, ciphertext, decrypted).

### 10.2 Affine (linearity) detector

A cipher that is affine over GF(2) — built only from XOR, rotations, shifts and bit permutations, with no
non-linear step — satisfies `E(a) ⊕ E(b) ⊕ E(c) = E(a ⊕ b ⊕ c)` for all `a, b, c`. Such a cipher is broken by
solving a linear system from a handful of known plaintexts. The bench tests 32 random triples; the cipher is flagged
**AFFINE** if the identity holds for all 32. (A non-linear cipher fails it on the first triple with overwhelming
probability.) Note that modular addition (`add`), multiplication (`mul`) and S-boxes are the non-linear ingredients.

### 10.3 Plaintext avalanche and the avalanche matrix

For each of `S` random plaintexts `p` and each input bit `i`, compute the difference `d = E(p) ⊕ E(p ⊕ eᵢ)`.

- **Avalanche mean** = `Σ HW(d) / (S · n · n)` — the average fraction of output bits that flip when one input bit
  flips. Ideal: 0.5. **Verdict: good if |mean − 0.5| < 0.02.**
- **Histogram** of `HW(d)` over all `S · n` trials, drawn next to the ideal Binomial(n, ½) distribution.
- **Avalanche matrix** `M[i][j]` = fraction of the `S` samples in which flipping input bit `i` flipped output bit
  `j`. Shown as a heat-map; a good cipher is uniformly grey (≈ 0.5).
- **Strict avalanche criterion (SAC) deviation** = `max over i, j of |M[i][j] − 0.5|`. Ideal ≈ 0 (with finite `S`
  some deviation is pure noise: for S = 64 the standard error of one cell is about 0.06, so the maximum over
  thousands of cells is typically around 0.2). **Verdict: good if < 0.25.**

### 10.4 Key avalanche

For every key bit `b` (counted from the most significant bit of `K[0]`), flip it, rebuild the cipher (re-running
`setup`), and encrypt the same 4 random plaintexts:

`key avalanche = Σ HW(E_K(p) ⊕ E_{K⊕b}(p)) / (key_bits · 4 · n)`. Ideal: 0.5.
**Verdict: good if |value − 0.5| < 0.03.**

### 10.5 Randomness of a CTR keystream (NIST SP 800-22 style)

The cipher is run in counter mode — `E(0) ‖ E(1) ‖ E(2) ‖ …`, each block written big-endian — until 32 KiB of
keystream exist. Four tests adapted from [NIST SP 800-22 Rev. 1a](https://csrc.nist.gov/pubs/sp/800/22/r1/upd1/final)
are applied. Each produces a p-value; a test **passes if p ≥ 0.01** (`ALPHA`, the SP 800-22 significance level).
`N` is the number of bits, `ones` the number of 1 bits, `π = ones / N`. `erfc` is the complementary error function and
`igamc` the regularised upper incomplete gamma function Q(a, x), both implemented in `cipher.rs`.

| Test | Statistic | p-value |
|---|---|---|
| Monobit frequency | `S_obs = \|2·ones − N\| / √N` | `erfc(S_obs / √2)` |
| Runs | `V` = number of runs (maximal blocks of identical bits). Prerequisite: `\|π − ½\| < 2/√N`, otherwise p = 0. | `erfc(\|V − 2Nπ(1−π)\| / (2·√(2N)·π(1−π)))` |
| Block frequency (M = 128) | split into `B = ⌊N/128⌋` blocks; `πⱼ` = fraction of ones in block `j`; `χ² = 4·128·Σⱼ (πⱼ − ½)²` | `igamc(B/2, χ²/2)` |
| Chi-square on bytes (255 df) | `E = bytes/256`; `χ² = Σ_{v=0}^{255} (count(v) − E)² / E` | `igamc(255/2, χ²/2)` |

**Verdict: good if all four pass.** The report also shows the byte histogram of the keystream and its Shannon entropy
`H = −Σ p(v)·log₂ p(v)` in bits per byte (maximum 8.0).

Keep in mind that p-values are random too: even a perfect cipher fails a single test about 1% of the time.

### 10.6 Cost

`cost = total steps / number of encryptions` over the whole bench, reported per block and per byte
(`cost / (n / 8)`). It is a rough proxy for speed: the VM is an interpreter, so wall-clock time is not meaningful.
The report also shows `setup` steps and `E(0)`.

### 10.7 AES-256 comparison

Beside your results the tab shows the same avalanche measurement for AES-256 (a fixed, public demo key, via the
vetted `aes-gcm` crate) so you can see what a well-designed cipher looks like.

### 10.8 Reading the verdicts

| Verdict line | Good when |
|---|---|
| `decrypt(encrypt(x)) = x for all 256 random blocks` | round trip passes (a missing `decrypt:` is shown as not good) |
| `not affine over GF(2)` | affine check fails to find linearity |
| `plaintext avalanche X% (ideal 50%)` | \|X − 50\| < 2 |
| `worst single-bit bias X (strict avalanche: ideal ≈ 0)` | X < 0.25 |
| `key avalanche X% (ideal 50%)` | \|X − 50\| < 3 |
| `k/4 NIST-style randomness tests pass on the CTR keystream` | k = 4 |
| `cost: … instructions per block` | informational (always shown as good) |

## 11. Worked example: Toy Feistel, line by line

The default template, **Toy Feistel (start here)**, is a 64-bit, 8-round Feistel network. A Feistel network splits the
block into halves `L` and `R` and repeats `L ← L ⊕ F(R, kᵢ); swap(L, R)`. Decryption runs the same rounds in reverse
order, so the round function `F` does not need to be invertible.

```asm
 1  .name "Toy Feistel"
 2  ; EXPERIMENTAL — educational only. A 64-bit Feistel network with 8 rounds.
 3  ; Block: r0 = left half, r1 = right half.  Key: K[0..3] (128 bits).
 4  ; Try: change ROUNDS to 1 or 2, run the Test Bench, and watch avalanche collapse.
 5  .block 64
 6  .key 128
 7  .const ROUNDS 8
 8
 9  ; Round function F(x, k): mix x with a key word, then rotate and multiply.
10  ; It does NOT need to be invertible — the Feistel structure makes the cipher invertible anyway.
11  F:                      ; in: r2 = x, r3 = round index → out: r2
12      mov r4, r3
13      and r4, 3
14      ld r5, [K + r4]     ; key word K[i mod 4]
15      add r2, r5
16      xor r2, r3          ; round constant
17      mul r2, 0x9E3779B1  ; odd multiplier spreads low bits upward
18      rol r2, 11
19      ret
20
21  encrypt:
22      mov r3, 0
23  e_round:
24      mov r2, r1
25      call F
26      xor r0, r2          ; L ^= F(R)
27      swap r0, r1
28      add r3, 1
29      jlt r3, ROUNDS, e_round
30      swap r0, r1         ; undo the last swap
31      halt
32
33  decrypt:
34      mov r3, ROUNDS
35  d_round:
36      sub r3, 1
37      mov r2, r1
38      call F
39      xor r0, r2
40      swap r0, r1
41      jnz r3, d_round
42      swap r0, r1
43      halt
```

| Line | What happens |
|---|---|
| 1 | Names the cipher for the report. |
| 2–4 | Comments. Line 2 carries the mandatory EXPERIMENTAL label. |
| 5 | 64-bit block → the block arrives in `r0` (left half, high word) and `r1` (right half). |
| 6 | 128-bit key → `K[0]`…`K[3]` hold the key; `K[4]`…`K[7]` are 0. |
| 7 | `ROUNDS` is the constant 8; changing it here changes both `encrypt` and `decrypt`. |
| 11 | Label `F` marks a subroutine. Its contract (in the comment): input in `r2` and `r3`, output in `r2`; it also clobbers `r4` and `r5`. |
| 12–13 | `r4 ← r3 & 3` — the round index modulo 4, used to pick a key word. |
| 14 | `r5 ← M[K + r4]` — load key word `K[i mod 4]` (base + index addressing). |
| 15 | `r2 ← r2 + r5 mod 2³²` — key addition; modular addition is **non-linear** over GF(2) because of carries. |
| 16 | `r2 ← r2 ⊕ i` — a round constant, so the rounds are not identical (defeats slide attacks in principle). |
| 17 | `r2 ← r2 × 0x9E3779B1 mod 2³²` — multiplication by an odd constant (derived from the golden ratio) is invertible and pushes low bits towards the high bits. |
| 18 | `r2 ← rol(r2, 11)` — rotation brings the well-mixed high bits back down so the next round's low bits depend on them. |
| 19 | Return to the instruction after the `call`. |
| 21–22 | `encrypt:` entry. `r3` is the round counter `i = 0`. |
| 24 | Copy the right half `R` into `r2` as `F`'s input. |
| 25 | `r2 ← F(R, i)`. |
| 26 | `L ← L ⊕ F(R, i)`. |
| 27 | Swap halves so the next round works on the other side. |
| 28–29 | `i ← i + 1`; loop while `i < 8` (unsigned compare). |
| 30 | A Feistel network's last round traditionally has no swap; swapping again undoes it, which makes `decrypt` symmetric. |
| 31 | Stop; ciphertext = `r0 ‖ r1`. |
| 33–34 | `decrypt:` entry. Start with `i = 8`. |
| 36 | `i ← i − 1`, so the rounds run 7, 6, …, 0 — the reverse order. |
| 37–40 | Exactly the same round as in `encrypt`: XOR with `F(R, i)` is its own inverse. |
| 41 | Repeat while `i ≠ 0`. |
| 42–43 | Undo the final swap and stop. |

Running it with the template's key `0f1e2d3c4b5a69788796a5b4c3d2e1f0` and plaintext `0123456789abcdef`:

```text
ciphertext   624bd140d81549b9
decrypt      0123456789abcdef
✔ decrypt(encrypt(x)) = x for all 256 random blocks
✔ not affine over GF(2) (passes the linearity check)
✔ plaintext avalanche 50.1% (ideal 50%)
✔ worst single-bit bias 0.23 (strict avalanche: ideal ≈ 0)
✔ key avalanche 50.0% (ideal 50%)
✔ 4/4 NIST-style randomness tests pass on the CTR keystream
✔ cost: 115 instructions per block (14.4 per byte)
```

The cost is easy to verify by hand: each round executes 6 instructions in the loop body plus 8 inside `F`
(including `ret`), so 8 × 14 = 112, plus `mov r3, 0`, the final `swap` and `halt` = **115**.

And yet this cipher is still **not secure**: all the statistics above are necessary conditions, not sufficient ones.
For example, the key schedule just reuses `K[i mod 4]`, and 8 rounds of a simple ARX function are well within reach
of differential and linear cryptanalysis.

**Try this:** set `ROUNDS` to 1 or 2 and rerun the bench — avalanche collapses and the SAC bias jumps to 0.5.
Replace `add r2, r5` and `mul …` with XORs and the affine detector fires.

## 12. Templates

| Template | Block / key | What it shows |
|---|---|---|
| Toy Feistel (start here) | 64 / 128 | Feistel structure, subroutines, round counter — the walkthrough above |
| XOR-only (broken on purpose) | 64 / 128 | `C = P ⊕ K`. Flagged **AFFINE**, plaintext avalanche 1.6% (= 1/64), failing randomness tests; the attack recovers the key material directly |
| Toy SPN with PRESENT S-box | 32 / 128 | `sbox4` with the PRESENT S-box, rotate-XOR diffusion; no `decrypt:` (writing it is challenge 2) |
| Linear-only SPN (breakable) | 64 / 128 | 12 rounds, a key schedule in `setup:`, 4-bit S-boxes and a mixing layer — but the S-box is *affine* and every other step is XOR/rotate/NOT, so the whole cipher is `E(x) = A·x ⊕ c`. It even shows ~49% plaintext avalanche, yet the affine check flags it and [Break it](#14-break-it-the-affine-recovery-attack) decrypts without the key |
| Speck64/128 (real ARX design) | 64 / 128 | a real cipher re-implemented: `setup:` key schedule into `.space RK 27`; matches the published test vector (plaintext `3b7265747475432d` → ciphertext `8c6fa548454e028b`) |
| XTEA (real legacy cipher) | 64 / 128 | 32 cycles with `loop`, the `DELTA` constant; matches a reference implementation in the unit tests |
| Blank | 64 / 128 | an empty skeleton |

Speck and XTEA are *real* designs reimplemented for learning; their unit tests compare the emulator's output with
reference implementations. They are still shown as EXPERIMENTAL: a reimplementation in an educational VM is not a
vetted library, and XTEA's 64-bit block is too small for modern use.

## 13. Tips and exercises

- Start every subroutine with a comment listing its input, output and clobbered registers.
- Use `.const` for round counts and magic numbers so `encrypt` and `decrypt` stay in sync.
- Put round keys in a `.space` area written by `setup:` — then `encrypt` just loads `[RK + r2]`.
- A `loop rc, L` body runs `rc` times; make sure `rc` is not 0 on entry.
- Use breakpoints (click a line number) and the trace view to watch each register change.
- Exercise 1: write `decrypt:` for the Toy SPN (hint in the template's comments) — this is
  [challenge 2](#16-challenges).
- Exercise 2: make the Toy Feistel's key schedule depend on all key bits in every round, and compare key avalanche.
- Exercise 3: find the smallest number of Speck rounds that still passes every test — and then read about why
  designers add a large security margin on top of that.

## 14. Break it: the affine-recovery attack

The **Attack** view runs `emu::break_affine`, a **chosen-plaintext attack** that uses *only* the encryption oracle —
the key stays hidden inside the cipher object. It completely breaks any cipher that is affine over GF(2).

**Idea.** If `E(x) = A·x ⊕ c` for an `n × n` bit matrix `A` and constant `c`, then:

- `c = E(0)`;
- column `i` of `A` is `E(eᵢ) ⊕ c`, where `eᵢ` is the block with only bit `i` set.

So `n + 1` chosen plaintexts reveal `A` and `c`. If `A` is invertible, any ciphertext decrypts **without the key**:
`x = A⁻¹·(y ⊕ c)`.

**Steps** (each shown in the attack log):

| Step | Queries | Result |
|---|---|---|
| 1. query `E(0)` | 1 | `c` |
| 2. query `E(e₀) … E(e_{n−1})` | `n` | the columns of `A` (stored as bit-packed rows) |
| 3. Gauss–Jordan elimination over GF(2) | 0 | `rank(A)` and, if the rank is `n`, `A⁻¹` |
| 4. verify on 100 random blocks (`ATTACK_VERIFY_BLOCKS`) | 100 | the cipher is declared **affine** only if `E(x) = A·x ⊕ c` holds for all 100 |
| 5a. if `A` is the identity | 0 | `E(x) = x ⊕ c`, so `c` *is* the key material (the XOR-only template) |
| 5b. if affine and invertible | 0 | **BROKEN** — the **Decrypt any ciphertext without the key** box now works |

For a 64-bit block that is 65 recovery queries plus 100 verification queries. If the cipher is not affine (Toy
Feistel, Toy SPN, Speck, XTEA), verification fails and the report says so: this attack doesn't apply. That says
nothing about real security — differential, linear and algebraic attacks are far more powerful than this one.

Why it matters: the test bench's [affine detector](#102-affine-linearity-detector) only *flags* linearity; this
attack turns the flag into a concrete break and shows why every real cipher needs a non-linear component (S-boxes,
modular addition, multiplication).

## 15. `.casm` files

**Open .casm…** and **Save .casm…** read and write programs through a native file dialog. A `.casm` file is the
assembly source as plain UTF-8 text, optionally preceded by header comments that hold the key and plaintext from the
UI:

```asm
; @key 0f1e2d3c4b5a69788796a5b4c3d2e1f0
; @plaintext 0123456789abcdef
.name "Toy Feistel"
...
```

- Header lines have the form `; @key <hex>` or `; @plaintext <hex>` (an optional `0x` and `_` separators are
  accepted). Values that aren't hexadecimal are ignored. Because they are comments, the file still assembles as-is.
- On save, old header lines are replaced and only hex digits are written.
- Files larger than 1 MiB are refused; read and write errors are shown in the tab, never as a crash.

## 16. Challenges

The **Instruction set** view lists five design challenges. **Check** runs `emu::check_challenge` against the program
and key currently in the editor (in the background), and shows pass/fail with an explanation.

| # | Challenge | Passes when |
|---|---|---|
| 1 | Fewest-round Feistel | the program defines `.const ROUNDS n`; plaintext avalanche ≥ 49%; 64/64 random blocks round-trip; and `ROUNDS` is no more than the "par" — the fewest rounds with which the stock Toy Feistel reaches 49% avalanche under the same key |
| 2 | Decrypt the Toy SPN | `encrypt` gives the same output as the Toy SPN template on 32 random blocks, and `decrypt(encrypt(x)) = x` for 256/256 random blocks |
| 3 | Break the Linear-only SPN | the attack finds the cipher affine, `A` is not the identity (plain XOR doesn't count) and invertible, and key-free decryption recovers 100 fresh random blocks |
| 4 | Unbreakable (by this attack) | the design is your own (not a stock template, see below), the attack fails (not affine) **and** every test-bench verdict is good. It is still EXPERIMENTAL — passing tests is not security |
| 5 | Beat the AI | the design is your own; `decrypt:` exists and 256/256 random blocks round-trip; Break-it fails (not affine); and the [AI attack](#17-ai-attack-machine-learning-distinguisher) fails (`z ≤ 5`) for **three** input differences: `Δ` = bit 0, bit n/2 and bit n−1. The message lists each `Δ`'s accuracy and `z`, and the **instruction cost per block** |

**"Your own design".** Challenges 4 and 5 refuse the stock real-world templates — Speck64/128 and XTEA — with
"not your own design". `emu::stock_design` assembles each of them and compares the *instruction list* with yours
(operations and operands, ignoring comments, labels, spacing and `.name`), so renaming or re-commenting a template
doesn't count, while any change to the algorithm (round function, key schedule, a constant such as `ROUNDS`) does.
The teaching templates (Toy Feistel, Toy SPN, …) are starting points and are not refused.

### 16.1 Challenge 5: Beat the AI

The AI attack of [section 17](#17-ai-attack-machine-learning-distinguisher) runs three times, once per input
difference, with `emu::BEAT_THE_AI_CONFIG`:

| Setting | Value | Why |
|---|---|---|
| `train` / `test` | 8,000 / 3,000 pairs | `z`'s noise is ≈ ±1 when there is no pattern, so `z > 5` by luck is negligible |
| `epochs` | 6 | the learning curve has flattened by then on every template |
| `Δ` | bits 0, n/2, n−1 (`emu::beat_the_ai_deltas`) | a cipher can hide one difference and leak another |
| `seed` | 5005 | a check is reproducible |

That is `3 × 2 × 11,000 = 66,000` encryptions; on the 64-bit Toy Feistel the whole check takes about 0.6 s in a
debug build (the challenge runs on a background thread).

There is deliberately **no rounds rule**: anyone can pass by adding rounds. Instead the result reports the
**instruction cost per block** (`emu::instruction_cost`: VM instructions executed per `encrypt`, averaged over 64
random blocks — the same number as the test bench's "cost" verdict), so designers compete on **efficiency**: the
cheapest design that still beats the AI wins.

Measured with the stock Toy Feistel (three to five keys each, including all-zero and all-one; accuracies agree
within about ±3 %):

| `ROUNDS` | Δ = bit 0 | Δ = bit 32 | Δ = bit 63 | Cost (instr./block) | Result |
|---|---|---|---|---|---|
| 2 | ≈ 98 %, z ≈ 53 | 100 %, z ≈ 55 | 100 %, z ≈ 55 | 31 | AI wins |
| 3 | ≈ 68 %, z ≈ 20 | ≈ 98 %, z ≈ 53 | 100 %, z ≈ 55 | 45 | AI wins |
| 4 | ≈ 50 %, z < 3 | ≈ 66 %, z ≈ 18 | ≈ 99.6 %, z ≈ 54 | 59 | AI wins |
| 5 | ≈ 50 %, z < 2 | ≈ 50 %, z < 2 | ≈ 70 %, z ≈ 23 | 73 | AI wins |
| 6 | ≈ 50 % | ≈ 50 % | ≈ 50 % | 87 | passes |
| 8 (template) | ≈ 50 % | ≈ 50 % | ≈ 50 % | 115 | passes |

Note how `Δ` = bit 0 alone would already be fooled at 4 rounds: a difference in the *left* half (bit 63) passes
through one more round untouched, which is why the challenge tries three differences. **Par is 87 instructions per
block** (6-round Toy Feistel) — can you beat the AI for less? The unit tests check that the 8-round Toy Feistel
passes, the 2-round one fails with "AI wins", and the stock Speck template is rejected as not your own design.

Passing challenge 5 means **this** model with **this** data found nothing — not that the cipher is secure. Gohr's
deep networks, more `Δ`s, more data, or classical differential/linear cryptanalysis may still win.

## 17. AI attack: machine-learning distinguisher

![The AI attack distinguishing a 2-round Toy Feistel from random with 99.4 % accuracy](screenshots/emulator-ai.png)

The **AI attack** view runs `emu::ml_distinguisher`, a small machine-learning model that tries to tell your cipher's
outputs from random. It is inspired by Aron Gohr's "Improving Attacks on Round-Reduced Speck32/64 using Deep
Learning" (CRYPTO 2019), where neural networks beat classical distinguishers on reduced-round Speck
([case study](CASE_STUDIES.md#13-ai-finds-cipher-weaknesses-gohrs-neural-distinguisher-2019)). CryptoLab uses the
simplest possible model — **logistic regression**, a one-neuron network — so it runs in seconds and its decisions can
be inspected.

**Data.** Pick an input difference `Δ = 1 << delta_bit` (bit 0 = least significant bit of the block). Each sample is
an output difference `d`:

- **real** pair (label 1): `d = E(x) ⊕ E(x ⊕ Δ)` for random `x`;
- **random** pair (label 0): `d = E(x) ⊕ E(y)` for random `x`, `y`.

Real and random samples alternate, so the classes are balanced. Only the encryption oracle is used; the key stays
hidden.

**Model and training.** Each output bit `dⱼ` becomes a feature `±1`. The model predicts
`p = σ(b + Σⱼ wⱼ·featureⱼ(d))` with the sigmoid `σ`, and is trained by stochastic gradient descent on the log-loss,
with learning rate `0.05 / (1 + 0.5·epoch)`.

**Evaluation.** Accuracy is measured on **fresh test pairs the model never saw**. If the cipher hides every pattern
this model can see, test accuracy is a coin flip: Binomial(N, ½)/N with standard deviation `½/√N`. The report gives

`z = (test accuracy − 0.5) / (0.5 / √N)`

and declares **AI WINS** (a learnable statistical weakness) when `z > 5`, which happens by chance only about once in
3.5 million runs. Otherwise it reports **AI fails — not a proof of security**.

| Setting (`MlConfig`) | Default in core | In the UI |
|---|---|---|
| `train` — training pairs | 20,000 | slider 2,000–100,000 |
| `test` — fresh test pairs | 6,000 | `train / 3` (at least 1,000) |
| `epochs` | 10 | 10 |
| `delta_bit` — input bit flipped | 0 | slider over the block |
| `seed` | 2019 | 2019 |

`CRYPTOLAB_EMU_MODE=ai` opens this view on the Toy Feistel with `ROUNDS` set to 2 (useful for screenshots).

Errors: a `delta_bit` outside the block, or fewer than 100 training or test pairs. The run uses `2 × (train + test)`
encryptions (52,000 with the core defaults) and happens on a background thread.

**Report** (`MlReport`): train and test accuracy, `z`, the verdict, a learning curve (test accuracy per epoch), the
learned weight of every output bit, and the **top output bits** the model relies on — which point at where the
cipher leaks.

**Results with the core defaults** (template keys, `Δ` = bit 0; numbers vary slightly with settings):

| Cipher | Test accuracy | z | Verdict |
|---|---|---|---|
| XOR-only | 100% | 77.5 | AI wins |
| Linear-only SPN | 100% | 77.5 | AI wins |
| Toy Feistel, `ROUNDS 2` | 99.4% | 76.5 | AI wins |
| Toy Feistel, `ROUNDS 3` | 68.2% | 28.3 | AI wins |
| Toy Feistel, `ROUNDS 4` | 49.4% | −1.0 | AI fails |
| Toy Feistel, `ROUNDS 8` | 50.1% | 0.1 | AI fails |

In the app (default 20,000 training pairs, so 6,666 test pairs) the 2-round Toy Feistel scores about 99.4% with
z ≈ 80.6 — `z` grows with the number of test pairs. The unit tests also check that the full 27-round Speck64/128
template stays near 50% (z < 5).

**Why the 2-round Feistel leaks.** Its round function ends with `mul r2, 0x9E3779B1` then `rol r2, 11`. Multiplying
by an odd constant keeps the lowest bit of a difference unchanged (an odd number times `x` has the same low bit as
`x`), and the rotation moves that bit to position 11. So with `Δ` in the low bit, bit 11 of `F`'s output difference
is deterministic, and the model's top bits cluster around 11–15. That is exactly the kind of structure a
differential cryptanalyst would look for by hand — the model found it automatically.

**How to read it.**

- *AI wins* means an attacker with a learning algorithm and chosen plaintexts can tell your cipher from a random
  permutation — the first step of many key-recovery attacks. Add rounds or improve diffusion/non-linearity.
- *AI fails* only means **this** simple model, with **this** `Δ` and this much data, found nothing. Gohr used deep
  residual networks and carefully chosen differences; real cryptanalysts combine many techniques. Try other
  `delta_bit` values and more data, and treat the result as one more necessary — never sufficient — test, like the
  [test bench](#10-test-bench).
- The gap between "fails at 4 rounds" and "wins at 3" is exactly why real ciphers add a large **security margin**.

See also: [USER_GUIDE.md § Algorithm Emulator](USER_GUIDE.md#3b-algorithm-emulator---tab-emu--experimental) for a
guided tour of the UI, and [CRYPTO_PRIMER.md](CRYPTO_PRIMER.md#7-symmetric-block-ciphers-spn-feistel-arx) for the
concepts.

## 18. Share your design: Markdown report

**Export report…** (toolbar, next to *Save .casm…*) saves a Markdown file (`<name>-report.md`, native dialog);
**Copy report** puts the same text on the clipboard. Errors (e.g. assembly errors, a failed write) are shown in the
tab. The text is built by the pure core function `emu::design_report(&DesignReportInput { … })` and contains:

1. a title (`# <name> — a CryptoLab cipher design`) and the **EXPERIMENTAL — educational only, not for production**
   disclaimer;
2. a summary: block size, key size, **instruction cost per block** (from the test bench if it was run, otherwise
   measured on 64 random blocks), program size, entry points;
3. the full source in an `asm` code block with the `; @key` / `; @plaintext` header, so anyone can paste it into a
   `.casm` file and reproduce every number;
4. the latest **test-bench** verdicts and the NIST-style randomness table (p-values, PASS/FAIL), avalanche and
   entropy;
5. the **Break-it** result (run on the spot if it hasn't been — it costs only n + 101 encryptions);
6. the **AI attack** result: verdict, `Δ`, test accuracy, `z`, encryptions used and the top output bits;
7. the **challenge** results (pass/fail and explanation for each one checked);
8. the invitation **"Can you break it? Reply with your attack."**

Sections that haven't been run say **"Not run."** — the test bench and AI attack take seconds, so the report never
runs them silently; run them first for a complete report. Results computed for an *earlier* version of the program
or key are left out (the status line says which), so a report never mixes results from two designs.

### Share your design

The emulator's purpose is the [mission](MISSION.md): an open workbench where people learn, design and attack
cryptography, so we can defend our infrastructure against AI-accelerated attacks. A design only gets better when
other people attack it:

1. **Design and test.** Run the test bench, Break-it and the AI attack; try [challenge 5](#161-challenge-5-beat-the-ai).
2. **Export.** *Export report…* or *Copy report*.
3. **Post** it in the project's GitHub **Discussions** under **Show and tell** (paste the Markdown — GitHub renders
   the tables, the warning box and the `asm` block).
4. **Others attack it.** Readers load the source, try other `Δ`s, more data, deeper models or classical
   cryptanalysis, and reply with what they found.
5. **Iterate.** Fix what was found, lower the cost, export a new report and reply to the thread.

Every weakness found in the open is one an AI-accelerated attacker can't surprise us with. And the rule of the
workbench still holds: nothing designed here protects real data — use vetted standards (AES-256-GCM, ML-KEM, ML-DSA).
