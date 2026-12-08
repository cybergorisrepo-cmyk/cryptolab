---
status: accepted
date: 2026-12-08
---

# 0005 — Forbid `unsafe` code in CryptoLab's own crates

## Context and Problem Statement

CryptoLab is a security education tool that parses untrusted input. Rust guarantees memory safety only outside
`unsafe` blocks. Nothing in CryptoLab's own code needs `unsafe`: the heavy lifting (big integers, crypto, windowing)
happens in dependencies. Should the project allow `unsafe` code at all?

## Decision Drivers

- A credible security story for a security-themed project.
- Reviewers should not have to audit `unsafe` blocks in CryptoLab code.
- Contributors new to Rust shouldn't reach for `unsafe` to "fix" borrow-checker errors.

## Considered Options

1. Allow `unsafe` with review.
2. `#![deny(unsafe_code)]` per crate (can be overridden locally with `#[allow]`).
3. `unsafe_code = "forbid"` as a workspace lint (cannot be overridden).

## Decision Outcome

Chosen option: **workspace-wide `forbid`**:

```toml
# Cargo.toml
[workspace.lints.rust]
unsafe_code = "forbid"
```

Both crates inherit it with `[lints] workspace = true`. Any `unsafe` block, function or impl in CryptoLab's code is a
compile error, and `#[allow(unsafe_code)]` cannot re-enable it.

### Consequences

- Good: memory-safety bugs in CryptoLab's own code are ruled out by the compiler.
- Good: simple, checkable rule for reviewers and a clear statement in [SECURITY_MODEL.md](../SECURITY_MODEL.md).
- Bad: some micro-optimisations (unchecked indexing, transmutes) are unavailable; acceptable for an educational tool.
- Neutral: the lint does not cover dependencies. `eframe`, `winit`, `glow`, `rfd` and others contain `unsafe` to call
  OS APIs; that risk is managed with well-known crates, Dependabot and cargo-deny.

## More Information

If a future feature truly needs `unsafe` (for example, a platform API with no safe wrapper), it should live in a
separate, small crate with its own ADR, documented invariants and tests — not in core or app.
