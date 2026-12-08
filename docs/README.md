# CryptoLab documentation

Welcome! This folder holds everything beyond the project [README](../README.md): how to use each part of CryptoLab,
the reference specifications, the ideas behind it, how it is built and released, and how it handles security.

## Map

```mermaid
flowchart TD
    readme["README.md<br/>overview + quick start"] --> idx["docs/README.md<br/>documentation index"]
    idx --> users["Users"]
    idx --> contrib["Contributors"]
    idx --> sec["Security reviewers"]

    users --> ug["USER_GUIDE.md<br/>tab tour + exercises"]
    users --> primer["CRYPTO_PRIMER.md<br/>concepts behind each tab"]
    users --> nb["NOTEBOOK.md<br/>language spec"]
    users --> emu["EMULATOR.md<br/>ISA + test bench"]
    users --> faq["FAQ.md"]
    primer --> gloss["GLOSSARY.md"]

    contrib --> contributing["CONTRIBUTING.md<br/>rules + PR process"]
    contrib --> dev["DEVELOPMENT.md<br/>setup, layout, how-tos"]
    contrib --> arch["ARCHITECTURE.md<br/>crates, runtime, diagrams"]
    contrib --> adr["adr/<br/>decision records"]
    contrib --> rel["RELEASING.md"]
    contrib --> road["ROADMAP.md"]

    sec --> secmd["SECURITY.md<br/>reporting policy"]
    sec --> model["SECURITY_MODEL.md<br/>threat model + trust boundaries"]
    sec --> rel
    sec --> adr
```

<sub>Source: [`diagrams/docs-map.mmd`](diagrams/docs-map.mmd) · Rendered: [`docs-map.svg`](diagrams/docs-map.svg)</sub>

## All documents

### Using CryptoLab

| Document | What it covers |
|---|---|
| [USER_GUIDE.md](USER_GUIDE.md) | A beginner-friendly tour of every tab with "Try this" exercises. |
| [CRYPTO_PRIMER.md](CRYPTO_PRIMER.md) | The cryptography behind each tab — modular arithmetic to post-quantum — with pointers into the app. |
| [GLOSSARY.md](GLOSSARY.md) | Short definitions of every technical term used in the app and docs. |
| [NOTEBOOK.md](NOTEBOOK.md) | Full Notebook language specification: tokens, grammar, precedence, types, every built-in function, limits. |
| [EMULATOR.md](EMULATOR.md) | Algorithm Emulator specification: machine model, instruction set, directives, sandbox, test-bench formulas, a line-by-line example. |
| [FAQ.md](FAQ.md) | Common questions: safety, SmartScreen, saved work and `--reset`, slow debug builds, constant time … |

### Contributing

| Document | What it covers |
|---|---|
| [CONTRIBUTING.md](../CONTRIBUTING.md) | Project rules (EXPERIMENTAL labelling, no panics, tests), code style and pull-request process. |
| [DEVELOPMENT.md](DEVELOPMENT.md) | Setting up Windows/macOS/Linux, repository layout, everyday commands, how to add a tab, a Notebook function or an emulator instruction, testing strategy, screenshots, debugging. |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Crate graph, runtime loop, persistence and the About window, Notebook and Emulator pipelines, protocol diagrams. |
| [adr/](adr/README.md) | Architecture Decision Records: why Rust + egui, the crate split, the Windows GNU toolchain, the sandboxed VM, forbidding `unsafe`, the labelling policy. |
| [RELEASING.md](RELEASING.md) | Versioning, changelog, release checklist, what the release workflow produces, and how to verify downloads. |
| [ROADMAP.md](ROADMAP.md) | What's done and what's next; ideas for contributions. |
| [CHANGELOG.md](../CHANGELOG.md) | Release history. |
| [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) | Community standards. |

### Security

| Document | What it covers |
|---|---|
| [SECURITY.md](../SECURITY.md) | How to report a vulnerability, and what is (and isn't) one. |
| [SECURITY_MODEL.md](SECURITY_MODEL.md) | CryptoLab's own threat model: trust boundaries, STRIDE table, saved-state locations, sandboxing, supply-chain controls. |

### Assets

- [`diagrams/`](diagrams/) — every diagram as Mermaid source (`.mmd`) plus a rendered `.svg`.
- [`screenshots/`](screenshots/) — PNG screenshots used in the README and guides.

## Suggested reading order

**I want to learn cryptography with CryptoLab**

1. [README](../README.md) → Quick start, then open the app.
2. [USER_GUIDE.md](USER_GUIDE.md) — do the exercises tab by tab.
3. [CRYPTO_PRIMER.md](CRYPTO_PRIMER.md) alongside it, with the [GLOSSARY.md](GLOSSARY.md) at hand.
4. [NOTEBOOK.md](NOTEBOOK.md) and [EMULATOR.md](EMULATOR.md) when you start scripting or designing ciphers.
5. [FAQ.md](FAQ.md) when something surprises you.

**I want to contribute code or docs**

1. [CONTRIBUTING.md](../CONTRIBUTING.md) — the rules.
2. [DEVELOPMENT.md](DEVELOPMENT.md) — set up, build, test.
3. [ARCHITECTURE.md](ARCHITECTURE.md) and the [ADRs](adr/README.md) — how and why it's built this way.
4. The reference for the area you touch: [NOTEBOOK.md](NOTEBOOK.md), [EMULATOR.md](EMULATOR.md).
5. [ROADMAP.md](ROADMAP.md) for ideas; [RELEASING.md](RELEASING.md) if you maintain releases.

**I'm reviewing CryptoLab's security**

1. [SECURITY_MODEL.md](SECURITY_MODEL.md) — scope, trust boundaries, STRIDE analysis, controls.
2. [SECURITY.md](../SECURITY.md) — reporting policy and what counts as a vulnerability.
3. [ADR 0004](adr/0004-sandboxed-vm-for-user-algorithms.md), [ADR 0005](adr/0005-forbid-unsafe-code.md),
   [ADR 0006](adr/0006-experimental-labelling-policy.md) — the key security decisions.
4. [RELEASING.md](RELEASING.md) — build pipeline, SBOM, checksums and provenance verification.
5. The limits in [NOTEBOOK.md § 10](NOTEBOOK.md#10-limits) and [EMULATOR.md § 8](EMULATOR.md#8-sandbox-limits-and-faults).

## Conventions

- Diagrams are written in [Mermaid](https://mermaid.js.org/) and render directly on GitHub. Each has a source file in
  [`diagrams/`](diagrams/) and a pre-rendered SVG; regenerate them as described in
  [ARCHITECTURE.md](ARCHITECTURE.md#regenerating-the-svgs).
- Toy constructions are always called **EXPERIMENTAL — educational only, not for production.**
- If the docs and the code disagree, the code is right and the docs have a bug — please open an issue or a PR.
