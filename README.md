<div align="center">

<img src="docs/assets/brand/cryptolab-logo.png" alt="CryptoLab by KoolHippo LLC: the KoolHippo hippo holding a golden key next to a padlock" width="460">

# CryptoLab

**A free desktop app for learning how encryption works — by building it, and by breaking it.**

[![CI](https://github.com/cybergorisrepo-cmyk/cryptolab/actions/workflows/ci.yml/badge.svg)](https://github.com/cybergorisrepo-cmyk/cryptolab/actions/workflows/ci.yml)
[![License: GPL v3+](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)
[![Windows · macOS · Linux](https://img.shields.io/badge/runs%20on-Windows%20·%20macOS%20·%20Linux-informational.svg)](#download)

[**Download**](#download) · [**First time opening it**](docs/INSTALL.md#opening-it-the-first-time) ·
[**What you can do**](#what-you-can-do) · [**User guide**](docs/USER_GUIDE.md) · [**FAQ**](docs/FAQ.md) ·
[**What's new**](#whats-new) · [**Feedback**](#feedback)

<img src="docs/screenshots/welcome.png" alt="CryptoLab's welcome screen with three learning paths" width="900">

</div>

---

## What is CryptoLab?

Every time you bank online, shop, or send a message, encryption keeps your data safe. CryptoLab lets you **see how that
works from the inside**: you do the math step by step, build small ciphers of your own, and then try to break them —
the same way real security researchers test new ideas.

- **For students, teachers, and curious people** — no cryptography or programming knowledge needed to start.
- **For defenders** — learn which real standards to use (and why) to protect banks, shops, laptops, phones and email,
  including against new AI-powered attacks.
- **Private by design** — no internet connection, no account, no tracking. Everything stays on your computer.
- **Free and open source** — published by [KoolHippo LLC](https://koolhippo.com/open-source) under the GPL.

## Download

### **[⬇ Download CryptoLab for Windows](https://github.com/cybergorisrepo-cmyk/cryptolab/releases/latest/download/CryptoLab-Setup.exe)**

Free, Windows 10 and 11. Double-click **CryptoLab-Setup.exe** and it installs by itself in seconds (no password).
The first time, Windows may say "Windows protected your PC": click **More info**, then **Run anyway**
([step-by-step help](docs/INSTALL.md#opening-it-the-first-time)).

Other computers:

| Your computer | Download | Then |
|---|---|---|
| **Windows 10 / 11** | [**CryptoLab-Setup.exe**](https://github.com/cybergorisrepo-cmyk/cryptolab/releases/latest/download/CryptoLab-Setup.exe) | Double-click it. It installs by itself in seconds (no password) and CryptoLab appears in Start and on your desktop. |
| **Mac** (Apple Silicon or Intel, macOS 11 or newer) | [**CryptoLab-macOS.zip**](https://github.com/cybergorisrepo-cmyk/cryptolab/releases/download/v0.3.0/CryptoLab-macOS.zip) (version 0.3.0; the 0.4.0 Mac build is coming soon) | Double-click the zip and drag **CryptoLab** into **Applications**. |
| **Linux** (64-bit) | [**CryptoLab-Linux.AppImage**](https://github.com/cybergorisrepo-cmyk/cryptolab/releases/latest/download/CryptoLab-Linux.AppImage) | Right-click → **Properties** → allow it to run, then double-click it. |

No account, no internet needed once downloaded. Prefer no installer on Windows? Use
[CryptoLab-Windows.exe](https://github.com/cybergorisrepo-cmyk/cryptolab/releases/latest/download/CryptoLab-Windows.exe), a single file you just double-click.
All versions and checksums are on the [**Releases page**](https://github.com/cybergorisrepo-cmyk/cryptolab/releases).

> [!NOTE]
> **Seeing a warning the first time?** That's normal: CryptoLab isn't code-signed yet, so Windows and macOS ask you
> to confirm once:
>
> - **Windows** — "Windows protected your PC": click **More info → Run anyway**; it then installs by itself.
> - **Mac** — "Apple could not verify…": click **Done**, then open **System Settings → Privacy & Security**, scroll
>   down and click **Open Anyway**.
>
> After that it opens normally. Step-by-step help for every system:
> [**How to open CryptoLab the first time**](docs/INSTALL.md#opening-it-the-first-time).

## What you can do

Ten workspaces, one window. Each one teaches an idea, lets you try it, and shows how attackers break it.

| Workspace | In plain words |
|---|---|
| **∑ Number Theory** | The math behind RSA and secure key exchange, shown one step at a time. |
| **» Notebook** | A calculator for huge numbers, with 45+ functions and charts. |
| **⚙ Cipher Sandbox** | Build your own simple cipher from blocks and see how well it scrambles data. |
| **▶ Algorithm Emulator** | Invent a cipher, run it step by step, then attack it — even with a small AI model. |
| **# Hash & Password Lab** | See why one changed letter changes a whole fingerprint, and how fast weak password storage cracks. |
| **⏱ Benchmark** | Time real encryption on *your* computer, including new quantum-safe algorithms. |
| **∿ Elliptic Curves** | The curves behind most phone and web keys, drawn and explained. |
| **⊞ Lattice Lab** | The idea behind quantum-safe encryption, made visual. |
| **🛡 Threat Map** | Pick a bank, shop, laptop, phone, email or AI agent and get a ranked list of defenses. |
| **◎ Hippo Coins** | Mint pretend coins on a practice blockchain, mine blocks, then try to cheat and watch it fail. Play money only. |

<details>
<summary><b>📸 More screenshots</b></summary>

| | |
|---|---|
| **Number Theory — textbook RSA**<br>![Number Theory Lab](docs/screenshots/number-theory.png) | **Notebook with charts**<br>![Notebook](docs/screenshots/notebook.png) |
| **Algorithm Emulator — breaking a cipher**<br>![Emulator Break-it](docs/screenshots/emulator-attack.png) | **AI attack — a model learns your cipher's weakness**<br>![Emulator AI attack](docs/screenshots/emulator-ai.png) |
| **Hash & Password Lab**<br>![Hash Lab](docs/screenshots/hash.png) | **Password storage — time to crack**<br>![Password storage](docs/screenshots/hash-passwords.png) |
| **Benchmark — classic vs quantum-safe**<br>![Benchmark](docs/screenshots/bench.png) | **Threat Map — AI agents**<br>![Threat Map AI agents](docs/screenshots/threat-ai.png) |
| **Elliptic Curves**<br>![Elliptic Curve Explorer](docs/screenshots/ec.png) | **Light theme**<br>![Light theme](docs/screenshots/light-theme.png) |
| **Hippo Coins — a practice blockchain**<br>![Hippo Coins](docs/screenshots/hippo-coins.png) | **Hippo Coins — an edited payment breaks the chain**<br>![Hippo Coins attack](docs/screenshots/hippo-coins-attack.png) |

</details>

### Your first five minutes

1. **Open CryptoLab.** The welcome screen offers three paths: *New to crypto*, *Design & attack*, or *Defend systems*.
   Pick one, or close it and explore.
2. **Switch workspaces** with the tabs at the top (or **Ctrl+1 … Ctrl+9, Ctrl+0**; **Cmd** on a Mac).
3. **Try an exercise.** Every tab has "try this" ideas in the [user guide](docs/USER_GUIDE.md). Press **F1** for help
   any time.
4. **Relax — your work saves itself.** CryptoLab remembers your tab, theme, Notebook and Emulator program.

> [!IMPORTANT]
> **The one rule:** the toy ciphers in CryptoLab — and any cipher you invent in it — are **for learning only** and
> are deliberately weak. To protect real data, use proven standards such as AES-256-GCM, SHA-3, X25519 + ML-KEM,
> ML-DSA and Argon2id. The [best-practices guide](docs/BEST_PRACTICES.md) shows exactly how.

## What's new

**Version 0.4.1** — Hippo Coins:

- **New Hippo Coins tab:** a pretend blockchain you can play with. Make play coins (`PLAYHIPPO`), send signed
  payments, mine blocks, then try to cheat and watch the chain catch you. It plays like a game, with five stages, a
  level bar and a Coin Detective badge. Nothing leaves your computer and the coins are worth nothing.

**Version 0.4.0** — even easier to get:

- **Windows installer, Mac disk image and Linux AppImage:** download, double-click, done.
- **New KoolHippo look:** a new hippo icon and logo, a short "Getting CryptoLab ready…" splash, and friendly messages
  (with a log file you can send us) if something goes wrong.

**Version 0.3.0** — the first version you could simply download and open:

- **One-click downloads** for Windows, Mac (one app for Apple Silicon and Intel) and Linux (with an app-menu entry).
- **New Hash & Password Lab:** watch fingerprints change, and see how fast weak password storage cracks.
- **Algorithm Emulator upgrades:** "Break-it" attacks, an AI attack, and five design challenges including *Beat the AI*.
- **Threat Map for AI agents:** copilots, chat bots and autonomous agents, with the defenses that stop their attacks.
- **Friendlier app:** welcome screen with learning paths, light and dark themes, keyboard shortcuts, and your work
  saved automatically.
- Many fixes and much stricter testing behind the scenes.

Full details for developers: [CHANGELOG.md](CHANGELOG.md).

## Build it yourself (optional)

You only need this if you want to change the code or prefer building from source.

1. Get the code: click **Code → Download ZIP** above and unzip it (or `git clone https://github.com/cybergorisrepo-cmyk/cryptolab.git`).
2. Run the build script for your system — it installs Rust for you if it's missing:

| System | Do this | You get |
|---|---|---|
| **Windows** | Double-click **`run-windows.bat`** (builds and starts) or **`build-windows.bat`** (build only). No Visual Studio needed. | `dist\CryptoLab.exe` |
| **Mac / Linux** | In a terminal: `scripts/build-macos-linux.sh --run` | `dist/cryptolab` |
| **Already have Rust** | `cargo run --release` | the app starts |

Smart App Control on Windows 11, Linux packages you might need, and other details:
[install guide](docs/INSTALL.md#building-it-yourself) and [development guide](docs/DEVELOPMENT.md).

## Help and documentation

| I want to… | Read |
|---|---|
| Install or open CryptoLab | [Install guide](docs/INSTALL.md) |
| Learn each workspace with exercises | [User guide](docs/USER_GUIDE.md) |
| Understand the ideas, in plain words | [Cryptography primer](docs/CRYPTO_PRIMER.md) · [Glossary](docs/GLOSSARY.md) |
| Protect a real system | [Best practices](docs/BEST_PRACTICES.md) · [Defender playbook](docs/DEFENDER_PLAYBOOK.md) · [Real-world code examples](docs/EXAMPLES.md) |
| See real attacks that happened | [Case studies](docs/CASE_STUDIES.md) |
| Get answers to common questions | [FAQ](docs/FAQ.md) · [Support](SUPPORT.md) |
| Know why this project exists | [Mission](docs/MISSION.md) |
| Everything else (specs, architecture, releases) | [Documentation index](docs/README.md) |

## Feedback

We'd love to hear what you like, what confused you, and what you wish CryptoLab could do — it decides what we improve
next.

- **Something broke?** [Report a bug](https://github.com/cybergorisrepo-cmyk/cryptolab/issues/new?template=bug_report.yml)
  (a short form; tell us your system and what you saw).
- **Have an idea?** [Suggest a feature](https://github.com/cybergorisrepo-cmyk/cryptolab/issues/new?template=feature_request.yml)
  or [suggest a better explanation](https://github.com/cybergorisrepo-cmyk/cryptolab/issues/new?template=docs_improvement.yml).
- **Rather not use GitHub?** Email KoolHippo LLC at [koolhippollc@gmail.com](mailto:koolhippollc@gmail.com?subject=CryptoLab%20feedback).
- **Like it?** A ⭐ on GitHub helps other learners find it.

## Contributing

You don't need to be a cryptographer — or even a programmer — to help. Fix a confusing sentence, suggest an exercise,
propose a cipher to break, or add a defense to the Threat Map. Start with [CONTRIBUTING.md](CONTRIBUTING.md), follow
the [Code of Conduct](CODE_OF_CONDUCT.md), and ask questions in
[Discussions](https://github.com/cybergorisrepo-cmyk/cryptolab/discussions).

Found a security problem in CryptoLab itself? Please report it privately — see [SECURITY.md](SECURITY.md).

## License

CryptoLab is **free and open-source software** under the
[GNU General Public License v3.0 or later](LICENSE) (`GPL-3.0-or-later`). You may use, study, share and change it; if
you share a changed version, you must share its source code under the same license.

CryptoLab is published by **KoolHippo LLC**, which holds the copyright. It was created by Wesly Goris
([CyberGoris](https://github.com/cybergorisrepo-cmyk)). If CryptoLab helps your teaching or research, GitHub's
"Cite this repository" button gives a ready-made citation ([CITATION.cff](CITATION.cff)).

More free tools from KoolHippo, including [Masukaba](https://github.com/cybergorisrepo-cmyk/masukaba) (a QR code
maker whose codes never expire), are at [koolhippo.com/open-source](https://koolhippo.com/open-source).

    Copyright (C) 2026 KoolHippo LLC and CryptoLab contributors

    This program is free software: you can redistribute it and/or modify it under the terms of the GNU General
    Public License as published by the Free Software Foundation, either version 3 of the License, or (at your
    option) any later version. This program is distributed in the hope that it will be useful, but WITHOUT ANY
    WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

Built with [RustCrypto](https://github.com/RustCrypto), [egui](https://github.com/emilk/egui),
[num-bigint](https://github.com/rust-num/num-bigint) and [nalgebra](https://nalgebra.org).

"CryptoLab", "KoolHippo" and the hippo mascot, icon and logo are trademarks of KoolHippo LLC; the GPL covers the
code, not these marks ([BRAND-NOTICE.md](BRAND-NOTICE.md)). MATLAB is a registered trademark of The MathWorks,
Inc.; the Notebook is only "MATLAB-style", and CryptoLab is not affiliated with or endorsed by MathWorks.

**Disclaimer:** CryptoLab is provided "as is", for education and research. It is not a security product and has not
been audited. Always use vetted libraries and standards — and qualified review — to protect real systems and data.

CryptoLab collects no data at all; see [PRIVACY.md](PRIVACY.md). Export notes: [docs/EXPORT.md](docs/EXPORT.md).
