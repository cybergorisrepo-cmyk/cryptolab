---
status: accepted
date: 2026-08-24
---

# 0002 — Split the code into a GUI-free core crate and an app crate

## Context and Problem Statement

CryptoLab contains a lot of mathematics (number theory, ciphers, curves, lattices, a VM) and a lot of UI. If both live
in one crate, the math becomes entangled with egui types, is hard to test without a window, and can't be reused by a
future front end (WebAssembly, command line). How should the code be organised?

## Decision Drivers

- All algorithms must be unit-testable with plain `cargo test`, quickly, on CI machines without a GPU.
- Contributors should be able to work on math without understanding egui, and vice versa.
- Keep the door open to other front ends.
- Keep the build simple (one workspace, no publishing requirement).

## Considered Options

1. One crate with modules.
2. Two crates: `cryptolab-core` (library, no GUI) and `cryptolab-app` (GUI).
3. Many crates (one per domain: `nt`, `cipher`, `emu`, …).

## Decision Outcome

Chosen option: **two crates in one Cargo workspace**.

- `crates/cryptolab-core` — pure library: `nt`, `toy`, `notebook`, `cipher`, `emu`, `hash`, `bench`, `ec`,
  `lattice`, `threats`. **No GUI dependencies.** Unit tests live next to the code, integration/property tests in
  `tests/`.
- `crates/cryptolab-app` — the egui application. It is itself split into a **library** (`src/lib.rs`: `app`, `tabs`,
  `widgets`) and a thin **binary** (`src/main.rs`: command line and window options), so GUI smoke tests can construct
  `CryptoLabApp` and drive `ui_body` headlessly with `egui_kittest`.

Shared metadata (version, edition, MSRV, license, lints) lives in `[workspace.package]` / `[workspace.lints]` in the
root `Cargo.toml`.

### Consequences

- Good: `cargo test -p cryptolab-core` runs hundreds of tests in seconds with no display.
- Good: a clear rule for reviewers — math or parsing in the app crate is a smell.
- Good: the core compiles for any target, including `wasm32`.
- Good: the app's lib/bin split makes the whole UI testable without opening a window.
- Bad: a feature usually touches two crates (core logic + tab), and core types must be designed for display
  (e.g. step traces) without knowing about egui.
- Neutral: per-domain crates were rejected as premature; modules can be split out later if one grows large.

## More Information

[ARCHITECTURE.md § 1](../ARCHITECTURE.md#1-workspace-and-crate-graph) shows the crate graph;
[DEVELOPMENT.md](../DEVELOPMENT.md#4-how-to-add-a-tab) shows how a feature spans both crates.
