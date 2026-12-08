---
status: accepted
date: 2026-10-21
---

# 0003 — Build Windows binaries with the GNU toolchain by default

## Context and Problem Statement

Rust's default toolchain on Windows, `x86_64-pc-windows-msvc`, uses Microsoft's `link.exe` from the Visual C++ Build
Tools. Many CryptoLab users are beginners on Windows; asking them to install a multi-gigabyte Visual Studio component
(with administrator rights) before they can build a small educational app is a major barrier. Microsoft's license also
doesn't allow the project to redistribute or bundle the Build Tools. How should Windows users build CryptoLab, and how
should official Windows binaries be produced?

## Decision Drivers

- "Double-click and it builds" on a fresh Windows 10/11 machine.
- No proprietary components that we can't legally bundle or install silently.
- Official binaries built the same way users build locally.
- Keep MSVC available for those who prefer it.

## Considered Options

1. MSVC only; document installing the Build Tools.
2. GNU toolchain (`x86_64-pc-windows-gnu`, self-contained MinGW linker via `rust-mingw`) by default, MSVC optional.
3. Cross-compile Windows binaries from Linux only; no local Windows builds.

## Decision Outcome

Chosen option: **GNU by default, MSVC optional**.

- `build-windows.bat` → `scripts/build-windows.ps1` installs rustup with the GNU host if needed, installs the
  `stable-x86_64-pc-windows-gnu` toolchain, builds in release mode and writes `dist\CryptoLab.exe`. `-Msvc` switches
  to MSVC and offers (asking first) to install the Build Tools with `winget`.
- CI has a `windows-gnu` job so this path can't silently break.
- The release workflow publishes `CryptoLab.exe` (GNU) as the main Windows binary and `CryptoLab-msvc.exe` as an
  alternative.

### Consequences

- Good: a fresh Windows machine needs nothing but the repository; no administrator rights.
- Good: users and CI build the published binary the same way.
- Bad: GNU-target binaries use MinGW's C runtime start-up code instead of Microsoft's; some Windows tooling (Visual
  Studio's debugger, PDB symbols, some profilers) works better with MSVC builds — which remain available.
- Bad: crates with C/C++ code that assume MSVC could fail on GNU; the dependency set is checked by the CI job.
- Neutral: performance is equivalent for CryptoLab's workloads.

## More Information

[DEVELOPMENT.md § 1](../DEVELOPMENT.md#windows-no-visual-studio-needed), [FAQ](../FAQ.md#why-does-cryptolab-use-the-gnu-toolchain-on-windows),
[RELEASING.md § 5](../RELEASING.md#5-what-the-release-workflow-produces).

## Update (v0.3.0, December 2026): `dlltool`

Running `build-windows.bat` on a real Windows 11 PC showed that the self-contained GNU toolchain is no longer enough:
recent `windows-link` releases (used by egui's windowing, clipboard and GPU crates) use `raw-dylib`, which on
`windows-gnu` calls binutils' `dlltool` plus an assembler. Rust's bundled `dlltool` cannot find an assembler, so the
build fails with `error calling dlltool`. We keep the GNU decision (still no Visual Studio, no administrator rights),
and the build script now detects this and offers to install the standalone WinLibs MinGW-w64 toolchain with `winget`
(about 250 MB, per-user), adding it to `PATH` only for the build. Release binaries are built in CI, where MinGW-w64 is
preinstalled, so people who download `CryptoLab.exe` need nothing at all.

