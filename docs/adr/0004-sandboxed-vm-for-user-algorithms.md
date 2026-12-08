---
status: accepted
date: 2026-10-21
---

# 0004 — Run user-designed algorithms in a sandboxed virtual machine

## Context and Problem Statement

The Algorithm Emulator lets users write their *own* block ciphers and test them. User code is, by definition,
untrusted and frequently buggy (infinite loops, out-of-range table lookups, runaway recursion). It must never crash or
freeze the app, never touch the host, and still be fast enough to run tens of thousands of encryptions for the test
bench. It should also be *inspectable*: beginners need to step through it and watch registers change. How should
user algorithms be expressed and executed?

## Decision Drivers

- Safety: no access to files, network, processes or host memory; bounded CPU and memory.
- Every failure becomes a readable error pointing at a source line.
- Step-by-step debugging with register/memory views and breakpoints.
- Close enough to real hardware to teach ARX, S-boxes, rotations and key schedules.
- No extra dependencies or toolchains for users.

## Considered Options

1. Embed a general scripting language (Lua, Rhai, Python via an interpreter).
2. Compile user code to WebAssembly and run it in a Wasm runtime with fuel metering.
3. A purpose-built 32-bit register VM with a tiny assembly language, interpreted in safe Rust.
4. A graphical block editor only (like the Cipher Sandbox's layer list).

## Decision Outcome

Chosen option: **a purpose-built sandboxed VM** (`cryptolab_core::emu`):

- 16 × 32-bit registers, 1024 words of memory, a separate non-writable instruction list (Harvard architecture), a
  64-entry call stack;
- a two-pass assembler that reports every error with its line number;
- an interpreter in safe Rust where every memory access is bounds-checked, table sizes are checked at assembly time,
  and each run has a step budget (200,000 per block, 10× for `setup`);
- the same VM drives the step debugger and the statistical test bench.

### Consequences

- Good: the attack surface is tiny and fully under our control; there is no way to express I/O.
- Good: deterministic, reproducible results (no host differences); faults are data, not panics.
- Good: the instruction set maps directly onto cipher concepts (`rol`, `sbox4`, `[RK + r2]`), which is the point of
  the lesson.
- Bad: an interpreter is slow compared to native code; acceptable because blocks are small and step counts are
  bounded.
- Bad: users must learn a small assembly language; mitigated by templates (Toy Feistel, SPN, Speck, XTEA), a
  reference panel and [EMULATOR.md](../EMULATOR.md).
- Bad: a general scripting language would be more expressive; rejected because sandboxing and step-level debugging of
  a full language is much harder.

## More Information

[EMULATOR.md § 8](../EMULATOR.md#8-sandbox-limits-and-faults), [SECURITY_MODEL.md](../SECURITY_MODEL.md#64-the-emulator-sandbox).
