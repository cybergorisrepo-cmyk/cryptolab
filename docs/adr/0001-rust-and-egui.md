---
status: accepted
date: 2026-08-24
---

# 0001 — Use Rust with egui/eframe for a native desktop app

## Context and Problem Statement

CryptoLab is meant to be "MATLAB for security and cryptography": an interactive desktop workbench with plots,
step-by-step tables, a scripting notebook and live benchmarks of real algorithms. It must run on Windows, macOS and
Linux, be easy for beginners to install, and be trustworthy enough that a security-minded audience is happy to run it.
Which language and GUI toolkit should it use?

## Decision Drivers

- Memory safety — the app parses arbitrary user input (Notebook expressions, assembly programs).
- Access to high-quality, audited implementations of standard algorithms, including post-quantum ML-KEM and ML-DSA.
- Single, self-contained executable per platform; no runtime or interpreter to install.
- Fast enough for big-integer math and benchmarks without native extensions.
- A GUI toolkit that is quick to iterate on and supports plots, tables and code editors.
- Approachable for a maintainer who is new to the language.

## Considered Options

1. Rust + egui/eframe (+ egui_plot)
2. Python + Qt (PySide6) or Jupyter widgets
3. C++ + Qt
4. TypeScript + Electron (or Tauri with a web front end)
5. Rust + a retained-mode toolkit (Iced, Slint, GTK)

## Decision Outcome

Chosen option: **Rust + egui/eframe**, because it is the only option that combines memory safety, a single native
binary, direct access to the RustCrypto ecosystem (AES-GCM, SHA-2/3, RSA, P-256, X25519, ML-KEM, ML-DSA, Argon2) and a
GUI that can be built with very little code.

### Consequences

- Good: no garbage collector or runtime; one executable of a few MB per OS.
- Good: memory safety by default, and `unsafe` can be forbidden entirely ([ADR 0005](0005-forbid-unsafe-code.md)).
- Good: immediate-mode UI — each frame redraws from state — makes tabs simple structs with a `ui()` method, which suits
  contributors who are learning.
- Good: egui also targets WebAssembly, keeping a browser version possible.
- Bad: Rust has a steep learning curve and long first compile times; debug builds are slow for crypto code.
- Bad: egui's default fonts have limited glyph coverage (most emoji render as boxes), and native look-and-feel is not
  a goal of egui.
- Bad: egui releases are frequent and sometimes breaking; upgrades need attention (egui 0.38 also raised the MSRV to
  Rust 1.95).

## Pros and Cons of the Options

### Python + Qt / Jupyter

- Good: very approachable; huge scientific ecosystem (NumPy, SymPy, matplotlib).
- Bad: shipping a self-contained desktop app is fragile (PyInstaller bundles); performance for big-integer loops and
  benchmarks depends on native extensions; benchmarking Python wrappers measures the wrapper.

### C++ + Qt

- Good: mature, native widgets; fast.
- Bad: no memory safety for a parser-heavy app; complex cross-platform builds; Qt licensing considerations.

### TypeScript + Electron / Tauri

- Good: web skills, rich UI.
- Bad: Electron binaries are large; crypto would come from WebCrypto/JS libraries with no ML-KEM/ML-DSA in the
  platform; Tauri still needs Rust for the core.

### Rust + Iced / Slint / GTK

- Good: Rust benefits; more conventional widget models.
- Bad: at the time of the decision, plotting and code-editor support were weaker than egui + egui_plot, GTK adds
  system dependencies on Windows/macOS, and retained-mode state management is more code for each tab.

## More Information

See [ARCHITECTURE.md](../ARCHITECTURE.md) for how the immediate-mode runtime loop and background threads fit
together.
