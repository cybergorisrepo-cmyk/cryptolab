---
status: accepted
date: 2026-08-24
---

# 0006 — Label every toy construction EXPERIMENTAL and point to vetted standards

## Context and Problem Statement

CryptoLab deliberately contains insecure cryptography — textbook RSA, tiny Diffie–Hellman groups, toy LWE, small
curves, toy hashes and ciphers users design themselves — because seeing how things break is the lesson. The danger is
that a learner (or someone copying code) mistakes a toy for something usable. How do we keep the educational value
without misleading anyone?

## Decision Drivers

- Never present homemade or textbook crypto as secure — in the UI, docs, code comments or screenshots.
- Make the safe alternative obvious at the point of use.
- Consistent wording that can be checked in review and grepped in code.
- Keep the warnings visible but not so noisy that they're ignored.

## Considered Options

1. A disclaimer in the README only.
2. A one-time warning dialog at start-up.
3. Inline labelling at every point of use, with a single shared text, plus green "vetted" badges for real algorithms.

## Decision Outcome

Chosen option: **inline labelling at every point of use**:

1. The text **"EXPERIMENTAL — educational only, not for production."** is defined once, as
   `cryptolab_core::EXPERIMENTAL`.
2. Every screen region showing toy or user-designed crypto calls `widgets::experimental_banner(ui)` (an orange
   framed banner with that text). Module docs and templates of toy code say EXPERIMENTAL too.
3. Real, standardised algorithms come only from vetted crates and may be marked with `widgets::vetted_badge`.
4. Wherever sensible, the UI names the vetted alternative: AES-256-GCM, SHA-3, X25519, ML-KEM, ML-DSA, SLH-DSA, and
   Argon2id for passwords.
5. A status line on every screen and the About window repeat the rule.
6. A missing label, or wording that presents homemade crypto as secure, is treated as a **security bug**
   ([SECURITY.md](../../SECURITY.md)); PRs that blur the line are changed before merging
   ([CONTRIBUTING.md](../../CONTRIBUTING.md)).

### Consequences

- Good: the warning appears exactly where the risk is, including in screenshots that get shared out of context.
- Good: one constant → consistent wording; easy to audit (`grep EXPERIMENTAL`).
- Good: pairing every warning with a concrete alternative turns a "don't" into a "do this instead".
- Bad: some visual repetition; mitigated by a compact banner style.
- Bad: real algorithms reimplemented for teaching (Speck, XTEA in the emulator) must also be labelled EXPERIMENTAL,
  which needs explaining ("a reimplementation in a teaching VM is not a vetted library").

## More Information

[SECURITY_MODEL.md § 7](../SECURITY_MODEL.md#7-educational-crypto-is-deliberately-insecure),
[FAQ](../FAQ.md#what-does-experimental-mean).
