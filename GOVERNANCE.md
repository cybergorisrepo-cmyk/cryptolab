# Governance

This document describes how decisions are made in the CryptoLab project. It is intentionally simple for a young
project and will evolve as the community grows.

## Mission

> CryptoLab is an open workbench where people learn, design and attack cryptography — so we can defend our
> infrastructure against AI-accelerated attacks.

See [docs/MISSION.md](docs/MISSION.md). Every decision is weighed against this mission and against the
[EXPERIMENTAL labelling policy](docs/adr/0006-experimental-labelling-policy.md): CryptoLab never presents a home-made
design as secure.

## Roles

| Role | Who | Responsibilities |
|---|---|---|
| **Project lead (maintainer)** | Wesly Goris ([CyberGoris](https://github.com/cybergorisrepo-cmyk)) | Sets direction and roadmap; reviews and merges pull requests; cuts releases; handles security reports; has the final say ("benevolent dictator for life" model, for now) |
| **Contributors** | anyone who opens an issue, discussion or pull request | Propose changes, review others' work, help users |
| **Reviewers / co-maintainers** | invited contributors (none yet) | Review and merge pull requests in agreed areas; triage issues |

## How decisions are made

1. **Everyday changes** (bug fixes, docs, small features) are proposed as pull requests and merged by a maintainer
   after review and green CI. [CODEOWNERS](.github/CODEOWNERS) requests the maintainer's review automatically.
2. **Larger changes** (a new tab, a new dependency, changes to the Notebook language or Emulator ISA, the saved-state
   format, the release process) start as an **issue or Discussion** so the approach can be agreed before work begins.
3. **Architectural decisions** are recorded as **Architecture Decision Records** in [docs/adr/](docs/adr/README.md):
   a proposed ADR is opened as a pull request, discussed there, and accepted (or rejected) by the project lead.
   Accepted ADRs are not rewritten; a later ADR supersedes them.
4. **Disagreements** are discussed openly in the issue or pull request. The project lead decides when consensus
   isn't reached, and explains the decision.
5. **Non-negotiables:** the EXPERIMENTAL labelling rule, the [Code of Conduct](CODE_OF_CONDUCT.md), the
   [security policy](SECURITY.md), and the licensing (GPL-3.0-or-later).

## Becoming a maintainer

Contributors who have made sustained, high-quality contributions and reviews — and who share the mission — may be
invited by the project lead to become reviewers or co-maintainers for specific areas. As the maintainer group grows,
this document will move to a more formal model (for example, lazy consensus among maintainers).

## Releases and security

Releases follow [docs/RELEASING.md](docs/RELEASING.md). Security reports follow [SECURITY.md](SECURITY.md) and are
handled privately by the maintainers.

## Changes to this document

Changes to governance are made by pull request and approved by the project lead.
