# Mission

> **CryptoLab is an open workbench where people learn, design and attack cryptography — so we can defend our
> infrastructure against AI-accelerated attacks.**

## Why now

Attacks are getting faster and cheaper, and much of that is driven by AI:

- **AI-written phishing and deepfakes** make convincing, personalised social engineering cheap to produce at scale.
- **Credential-stuffing bots** test leaked passwords against thousands of sites, quickly and adaptively.
- **AI-assisted vulnerability discovery** shortens the time between a bug existing and a bug being exploited.
- **"Harvest now, decrypt later"**: encrypted traffic recorded today could be decrypted once large quantum computers
  exist, so long-lived secrets need post-quantum protection now.

Cryptography won't stop all of these on its own, but it is the foundation of most defences: authenticated
encryption, password storage, key exchange, signatures, phishing-resistant login. Defenders need **more people who
understand cryptography well enough** to:

1. **Choose and deploy the right vetted standards today.** That means AES-256-GCM for data, Argon2id for passwords,
   hybrid X25519 + ML-KEM key exchange in TLS, ML-DSA (or SLH-DSA) for signatures, and passkeys instead of passwords.
   It also means knowing *why* these are the right choices and how they fail when misused.
2. **Invent, prototype and publicly break new ideas.** Trustworthy algorithms come from an open process: someone
   publishes a design, many people attack it in public for years, and only the survivors are standardised. NIST's
   post-quantum competition (2016–2024) is the best recent example: dozens of submissions, several broken along the
   way, and three standards at the end — ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205).

## The pipeline, and where CryptoLab fits

```mermaid
flowchart LR
    idea["1. Idea<br/>a new cipher, mode,<br/>protocol or attack"] --> sandbox["2. Sandbox<br/>Emulator, Cipher Sandbox,<br/>Notebook"]
    sandbox --> bench["3. Test bench<br/>round trip, affine check,<br/>avalanche, NIST tests"]
    bench --> breakit["4. Break it<br/>affine recovery, AI distinguisher,<br/>birthday search, DH / lattice attacks"]
    breakit -- "broken: learn why,<br/>redesign" --> idea
    breakit --> open["5. Open cryptanalysis<br/>papers, competitions,<br/>years of public attack"]
    open -- "broken" --> idea
    open --> std["6. Standard<br/>e.g. NIST PQC competition →<br/>FIPS 203 / 204 / 205"]
    std --> deploy["7. Deployment<br/>vetted libraries: AES-256-GCM,<br/>Argon2id, X25519+ML-KEM, ML-DSA,<br/>passkeys"]
    subgraph CL["CryptoLab: steps 2-4, all EXPERIMENTAL (and it teaches step 7)"]
        sandbox
        bench
        breakit
    end
```

<sub>Source: [`diagrams/mission-pipeline.mmd`](diagrams/mission-pipeline.mmd) · Rendered: [`mission-pipeline.svg`](diagrams/mission-pipeline.svg)</sub>

CryptoLab is **the first steps of that pipeline**, on your own computer:

| Step | In CryptoLab |
|---|---|
| **Sandbox** — build it | [Algorithm Emulator](EMULATOR.md) (write a cipher in assembly), Cipher Sandbox (assemble an SPN from layers), [Notebook](NOTEBOOK.md) (big-integer experiments, tables, plots) |
| **Test bench** — measure it | round trip, affine detector, avalanche and SAC, key avalanche, NIST SP 800-22-style randomness tests, side by side with AES-256 |
| **Break it** — attack it | the emulator's affine-recovery attack (key-free decryption) and its AI attack (a machine-learning distinguisher), birthday collisions on short hashes, Eve's discrete-log attack on toy Diffie–Hellman, factoring toy RSA, the noise-free LWE attack, Babai with a bad basis |
| **Deploy** — the real thing | the Algorithm Benchmark and Hash & Password Lab run *vetted* implementations (AES-256-GCM, SHA-2/3, X25519, ML-KEM, ML-DSA, PBKDF2, Argon2id); the [Threat Map](USER_GUIDE.md#7-threat-map---tab-threat) connects concrete attacks (including AI-driven ones) to the defences that stop them |

### The Emulator: designing algorithms for an age of AI-driven attacks

The Algorithm Emulator exists to let people **create new algorithms meant to protect against AI and AI agents** — and
to test them with **AI-style attacks** from the start. Next to the classical test bench and the Break-it attack, its
**AI attack** trains a machine-learning distinguisher on your cipher, the same idea that let a neural network beat
classical analysis of reduced-round Speck in 2019
([case study](CASE_STUDIES.md#13-ai-finds-cipher-weaknesses-gohrs-neural-distinguisher-2019),
[how it works](EMULATOR.md#17-ai-attack-machine-learning-distinguisher)). A design that loses to it has a learnable
weakness; a design that survives it has passed *one more* test. Every design stays **EXPERIMENTAL** until it has
survived years of open cryptanalysis by many people.

Steps 5 and 6 — years of open cryptanalysis by the research community, then standardisation — **cannot happen inside
any tool**. CryptoLab's job is to produce more people who can take part in them, and to show what those steps protect
against.

## What CryptoLab is — and is not

**CryptoLab is:**

- a place to **learn** how real cryptography works, step by step and visually;
- a **sandbox** to design toy ciphers and protocols and see their structure;
- a set of **attack tools** that show *why* weak designs fail;
- a **map from threats to defences**, pointing at the vetted standards to deploy;
- open source (GNU GPL v3 or later), offline, and free.

**CryptoLab is not:**

- a source of secure algorithms. **Every home-made or toy design in it is labelled
  "EXPERIMENTAL — educational only, not for production."** Passing CryptoLab's tests, or surviving its attacks, does
  **not** make a design secure. New designs earn trust only through years of open cryptanalysis by many people
  ([ADR 0006](adr/0006-experimental-labelling-policy.md));
- an encryption tool for your files or messages;
- an offensive tool against other people's systems. All attacks run on toy constructions inside the app, on your own
  inputs.

## How you can help

You don't need to be a Rust programmer or a cryptographer to contribute. See
[CONTRIBUTING.md](../CONTRIBUTING.md#ways-to-contribute) for details.

| Contribution | Why it serves the mission |
|---|---|
| **New attack demos** — e.g. ECDSA nonce reuse, padding oracles, a differential trail on a toy SPN, timing leaks | people learn to recognise broken crypto by breaking it themselves |
| **New Threat Map entries** — an attack and its defences, with sources (use the *Threat Map entry* issue form) | keeps the attacks→defences map current as AI-driven attacks evolve |
| **New Emulator challenges and "cipher to break" designs** (the *New challenge* issue form) | practice in the design → break loop |
| **Teaching material** — exercises for the [user guide](USER_GUIDE.md), primer sections, worked Notebook scripts, classroom notes | turns the tool into lessons |
| **Translations** of the primer, guide or UI text | more defenders, in more languages |
| **Show and tell** — share a design you built *and* how you broke it, in GitHub Discussions | the open process in miniature |
| **Bug reports, code and reviews** | keeps the workbench trustworthy |

See what goes wrong in practice in the [case studies](CASE_STUDIES.md), and what to deploy in the
[defender playbook](DEFENDER_PLAYBOOK.md). Ready to contribute? Read the [docs index](README.md), then pick a
[good first issue](../CONTRIBUTING.md#good-first-issues).
