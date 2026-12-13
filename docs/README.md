# CryptoLab documentation

> **CryptoLab is an open workbench where people learn, design and attack cryptography — so we can defend our
> infrastructure against AI-accelerated attacks.** Start with **[MISSION.md](MISSION.md)**.

Welcome! This folder holds everything beyond the project [README](../README.md): how to use each part of CryptoLab,
the reference specifications, the ideas behind it, how it is built and released, and how it handles security.

## Map

```mermaid
flowchart TD
    readme["README.md<br/>overview + quick start"] --> mission["MISSION.md<br/>why: learn, design, attack<br/>to defend"]
    mission --> idx["docs/README.md<br/>documentation index"]
    idx --> users["Users"]
    idx --> contrib["Contributors"]
    idx --> sec["Security reviewers"]

    users --> ug["USER_GUIDE.md<br/>tab tour + exercises"]
    users --> primer["CRYPTO_PRIMER.md<br/>concepts behind each tab"]
    users --> nb["NOTEBOOK.md<br/>language spec"]
    users --> emu["EMULATOR.md<br/>ISA + test bench"]
    users --> faq["FAQ.md"]
    users --> cases["CASE_STUDIES.md<br/>real failures, sourced"]
    cases --> play["DEFENDER_PLAYBOOK.md<br/>sector checklists + examples"]
    play --> best["BEST_PRACTICES.md<br/>how it should work"]
    primer --> gloss["GLOSSARY.md"]

    contrib --> contributing["CONTRIBUTING.md<br/>ways to contribute, rules"]
    contrib --> gov["GOVERNANCE.md / SUPPORT.md"]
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

### Start here

| Document | What it covers |
|---|---|
| [MISSION.md](MISSION.md) | **Why CryptoLab exists:** an open workbench to learn, design and attack cryptography — so we can defend our infrastructure against AI-accelerated attacks. The idea → sandbox → test bench → Break-it → open cryptanalysis → standard → deployment pipeline. |

### Using CryptoLab

| Document | What it covers |
|---|---|
| [INSTALL.md](INSTALL.md) | **Download, open, update and uninstall** on Windows, Mac and Linux — including the one-time "unsigned app" warnings — and building from source. |
| [USER_GUIDE.md](USER_GUIDE.md) | A beginner-friendly tour of every tab with "Try this" exercises. |
| [CRYPTO_PRIMER.md](CRYPTO_PRIMER.md) | The cryptography behind each tab — modular arithmetic to post-quantum — with pointers into the app. |
| [GLOSSARY.md](GLOSSARY.md) | Short definitions of every technical term used in the app and docs. |
| [NOTEBOOK.md](NOTEBOOK.md) | Full Notebook language specification: tokens, grammar, precedence, types, every built-in function, limits. |
| [EMULATOR.md](EMULATOR.md) | Algorithm Emulator specification: machine model, instruction set, directives, sandbox, test-bench formulas, a line-by-line example. |
| [BEST_PRACTICES.md](BEST_PRACTICES.md) | How it should work: ✔/✖ rules with exact, sourced parameters (Argon2id, NIST SP 800-63B-4, AES-GCM nonce limits, sessions/JWT, hybrid TLS, NIST IR 8547) and defending against AI and AI agents. |
| [CASE_STUDIES.md](CASE_STUDIES.md) | Twelve sourced real-world cases (Debian RNG, PS3, LinkedIn, Adobe, Heartbleed, Logjam, SHAttered, ROCA, Rainbow, SIKE, a deepfake fraud, PQC standards) with a timeline and links into the labs. |
| [DEFENDER_PLAYBOOK.md](DEFENDER_PLAYBOOK.md) | Sector checklists (banks, e-commerce, healthcare, government, SaaS, individuals), AI-threat → defence table, PQ migration plan, runnable examples. |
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
| [GOVERNANCE.md](../GOVERNANCE.md) | Roles and how decisions are made (issues, ADRs). |
| [SUPPORT.md](../SUPPORT.md) | Where to get help: docs, Discussions, issue forms. |
| [CITATION.cff](../CITATION.cff) | How to cite CryptoLab in teaching or research. |

### Security

| Document | What it covers |
|---|---|
| [SECURITY.md](../SECURITY.md) | How to report a vulnerability, and what is (and isn't) one. |
| [SECURITY_MODEL.md](SECURITY_MODEL.md) | CryptoLab's own threat model: trust boundaries, STRIDE table, saved-state locations, sandboxing, supply-chain controls. |

### Assets

- [`diagrams/`](diagrams/) — every diagram as Mermaid source (`.mmd`) plus a rendered `.svg`.
- [`screenshots/`](screenshots/) — PNG screenshots used in the README and guides.
- [`assets/`](assets/) — the repository's social preview image.

## Suggested reading order

Everyone: start with [MISSION.md](MISSION.md).

**I want to learn cryptography with CryptoLab**

1. [INSTALL.md](INSTALL.md) — download and open the app (two minutes).
2. [USER_GUIDE.md](USER_GUIDE.md) — do the exercises tab by tab.
3. [CRYPTO_PRIMER.md](CRYPTO_PRIMER.md) alongside it, with the [GLOSSARY.md](GLOSSARY.md) at hand.
   [CASE_STUDIES.md](CASE_STUDIES.md) shows the same ideas failing in the real world.
4. [NOTEBOOK.md](NOTEBOOK.md) and [EMULATOR.md](EMULATOR.md) when you start scripting or designing ciphers.
5. [FAQ.md](FAQ.md) when something surprises you.

**I want to contribute code or docs**

1. [CONTRIBUTING.md](../CONTRIBUTING.md) — the rules.
2. [DEVELOPMENT.md](DEVELOPMENT.md) — set up, build, test.
3. [ARCHITECTURE.md](ARCHITECTURE.md) and the [ADRs](adr/README.md) — how and why it's built this way.
4. The reference for the area you touch: [NOTEBOOK.md](NOTEBOOK.md), [EMULATOR.md](EMULATOR.md).
5. [ROADMAP.md](ROADMAP.md) for ideas; [RELEASING.md](RELEASING.md) if you maintain releases.

**I defend real systems**

1. [BEST_PRACTICES.md](BEST_PRACTICES.md) — how it should work: exact, sourced parameters for passwords, keys,
   encryption, signatures, TLS, sessions, post-quantum migration and defending against AI and AI agents.
2. [MISSION.md](MISSION.md) and [CASE_STUDIES.md](CASE_STUDIES.md) — what goes wrong, and why now.
3. [DEFENDER_PLAYBOOK.md](DEFENDER_PLAYBOOK.md) — checklists for your sector and the runnable examples.
4. [CRYPTO_PRIMER.md § 12](CRYPTO_PRIMER.md#12-post-quantum-migration) — post-quantum migration background.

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
