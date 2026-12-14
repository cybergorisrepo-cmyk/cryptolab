# Releasing CryptoLab

This page is for maintainers who publish a release, and for users who want to **verify** a downloaded binary.

## Contents

- [1. Pipeline overview](#1-pipeline-overview)
- [2. Versioning](#2-versioning)
- [3. Changelog](#3-changelog)
- [4. Release checklist](#4-release-checklist)
- [5. What the release workflow produces](#5-what-the-release-workflow-produces)
- [6. Verifying a release](#verifying-a-release)
- [7. Fixing a bad release](#7-fixing-a-bad-release)
- [8. Repository presentation (one-time setup)](#8-repository-presentation-one-time-setup)

## 1. Pipeline overview

```mermaid
flowchart LR
    dev["contributor<br/>branch + PR"] --> ci{"CI workflow<br/>(every push / PR)"}
    ci --> fmt["cargo fmt --check<br/>(Linux)"]
    ci --> clippy["cargo clippy -D warnings<br/>Linux, Windows, macOS"]
    ci --> test["cargo test --workspace<br/>Linux, Windows, macOS"]
    ci --> gnu["windows-gnu build<br/>(no Visual Studio path)"]
    ci --> extra["MSRV 1.95, rustdoc,<br/>cargo-deny, CodeQL"]
    fmt & clippy & test & gnu & extra --> merge["merge to main"]
    merge --> tag["maintainer: bump version,<br/>CHANGELOG, git tag vX.Y.Z"]
    tag --> rel{"Release workflow<br/>(tag v*)"}
    rel --> b1["CryptoLab-Setup.exe + CryptoLab-Windows.exe<br/>x86_64-pc-windows-gnu"]
    rel --> b2["CryptoLab-Windows-MSVC.exe<br/>x86_64-pc-windows-msvc"]
    rel --> b3["CryptoLab-Mac.dmg + CryptoLab-macOS.zip<br/>universal CryptoLab.app"]
    rel --> b4["CryptoLab-Linux.AppImage +<br/>CryptoLab-Linux-x86_64.tar.gz"]
    rel --> sbom["SBOM job<br/>cargo-cyclonedx"]
    b1 & b2 & b3 & b4 & sbom --> sums["SHA256SUMS.txt<br/>+ provenance and SBOM attestations"]
    sums --> gh["GitHub Release<br/>(assets + generated notes)"]
    gh --> user["user: sha256sum -c,<br/>gh attestation verify"]
```

<sub>Source: [`diagrams/build-release-pipeline.mmd`](diagrams/build-release-pipeline.mmd) · Rendered: [`build-release-pipeline.svg`](diagrams/build-release-pipeline.svg)</sub>

The workflows are:

| Workflow | Runs on | Jobs |
|---|---|---|
| [`ci.yml`](../.github/workflows/ci.yml) | every push and pull request, manual | `rustfmt`; `clippy` and `test` (unit, property, known-answer, GUI smoke and doc tests) on Ubuntu, Windows and macOS; `MSRV` (`cargo check` with Rust 1.95); `rustdoc` (`cargo doc` with warnings as errors); `real-world examples` (runs every example, each asserts its own result); `cargo-deny` (advisories — non-blocking — and bans/licenses/sources); `windows-gnu` release build. Every Cargo command uses `--locked`; a new push to a pull request cancels its outdated run |
| [`codeql.yml`](../.github/workflows/codeql.yml) | pushes/PRs to `main`, weekly, manual | GitHub CodeQL static analysis of the Rust code and of the workflow files themselves |
| [`release.yml`](../.github/workflows/release.yml) | tags matching `v*`, manual | release binaries, SBOM, checksums, attestations, GitHub Release |

## 2. Versioning

CryptoLab follows [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html): `MAJOR.MINOR.PATCH`.

- The version lives in **one place**: `[workspace.package] version` in the root [`Cargo.toml`](../Cargo.toml). Both
  crates inherit it (`version.workspace = true`). The app shows it in the status bar, the About window and
  `cryptolab-app --version`.
- The app crate also depends on `cryptolab-core = { version = "X.Y.Z", path = … }` — keep that version requirement in
  step when bumping.
- While the major version is **0**, the project is in initial development:
  - bump **MINOR** (0.3 → 0.4) for new features or anything that changes behaviour users rely on (Notebook syntax,
    emulator ISA, saved-state format, command-line options);
  - bump **PATCH** (0.3.0 → 0.3.1) for bug fixes and documentation only.
- From 1.0 on, the "public API" for SemVer purposes is: the command-line interface, the Notebook language, the emulator
  assembly language, and the ability to load saved state from the previous minor version. The Rust API of
  `cryptolab-core` is not (yet) promised to be stable.
- Pre-releases use a suffix: `v0.4.0-rc.1`.

## 3. Changelog

[CHANGELOG.md](../CHANGELOG.md) follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/):

- Every PR that changes behaviour adds a line under **`## [Unreleased]`**, in one of the sections *Added*, *Changed*,
  *Deprecated*, *Removed*, *Fixed*, *Security*.
- At release time, rename `[Unreleased]` to `[X.Y.Z] - YYYY-MM-DD`, add a fresh empty `[Unreleased]` section above it,
  and update the comparison links at the bottom.
- Mention anything security-relevant (dependency advisories, sandbox fixes) under **Security**.

## 4. Release checklist

Copy this list into the release PR or issue.

**Prepare**

- [ ] `main` is green in CI on all three OSes.
- [ ] `cargo update` (optional) and review the `Cargo.lock` diff; Dependabot PRs merged or deliberately deferred.
- [ ] `cargo deny check` passes (advisories, licenses, sources).
- [ ] Bump `version` in the root `Cargo.toml` and the `cryptolab-core` version requirement in
      `crates/cryptolab-app/Cargo.toml`; run `cargo check` so `Cargo.lock` updates.
- [ ] Update `CHANGELOG.md` (move *Unreleased* to the new version with today's date).
- [ ] Update docs affected by the release: README features table, [USER_GUIDE.md](USER_GUIDE.md),
      [NOTEBOOK.md](NOTEBOOK.md), [EMULATOR.md](EMULATOR.md), [ROADMAP.md](ROADMAP.md), screenshots.
- [ ] Every new toy construction carries the EXPERIMENTAL label ([ADR 0006](adr/0006-experimental-labelling-policy.md)).

**Verify locally**

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `cargo build --release` and click through every tab in light and dark theme; `--version` prints the new
      version; F1 opens the About window.
- [ ] On Windows, `build-windows.bat` produces a working `dist\CryptoLab.exe`.

**Tag and publish**

- [ ] Merge the release PR. Then, on an up-to-date `main`:

  ```bash
  git tag -s v0.4.0 -m "CryptoLab 0.4.0"     # -s signs the tag (recommended); use -a if you have no signing key
  git push origin v0.4.0
  ```

- [ ] Watch the **Release** workflow in the *Actions* tab. When it finishes, a GitHub Release exists with the assets
      listed below and auto-generated notes.
- [ ] Edit the release notes: the download table is already on top; paste the plain-language "What's new" from the
      README under it; mark pre-releases as such.
- [ ] Keep the asset names unchanged (`CryptoLab-Setup.exe`, `CryptoLab-Mac.dmg`, `CryptoLab-Linux.AppImage`,
      `CryptoLab-Windows.exe`, `CryptoLab-macOS.zip`, `CryptoLab-Linux-x86_64.tar.gz`): the README,
      [INSTALL.md](INSTALL.md) and the [download page](https://cybergorisrepo-cmyk.github.io/cryptolab/) link to
      `releases/latest/download/<name>`, so they always point at the newest release.
- [ ] On a Windows PC, run `CryptoLab-Setup.exe` once: it installs without a password prompt, adds Start and desktop
      shortcuts with the hippo icon, and opens CryptoLab with its splash.
- [ ] Download at least one asset and run the [verification steps](#verifying-a-release).
- [ ] Announce (optional) and close the milestone.

## Releasing without GitHub Actions

If GitHub Actions is unavailable (for example while the account's Actions billing is locked), the Windows and Linux
downloads can be built on any Linux machine. The Mac app needs a Mac, so it waits for Actions or a Mac.

```bash
sudo apt-get install -y mingw-w64 nsis        # Windows cross-compiler + installer builder
rustup target add x86_64-pc-windows-gnu
pip install ziglang && cargo install --locked cargo-zigbuild   # Linux build for glibc 2.35 (Ubuntu 22.04+)

git checkout vX.Y.Z
CRYPTOLAB_REQUIRE_ICON=1 cargo build --release --locked -p cryptolab-app --target x86_64-pc-windows-gnu
cargo zigbuild --release --locked -p cryptolab-app --target x86_64-unknown-linux-gnu.2.35

V=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
mkdir -p dist
cp target/x86_64-pc-windows-gnu/release/cryptolab-app.exe dist/CryptoLab-Windows.exe
makensis -DVERSION=$V -DSOURCE_EXE=$PWD/dist/CryptoLab-Windows.exe -DOUTFILE=$PWD/dist/CryptoLab-Setup.exe \
  packaging/windows/CryptoLab.nsi
scripts/package-linux.sh target/x86_64-unknown-linux-gnu/release/cryptolab-app
APPIMAGE_EXTRACT_AND_RUN=1 scripts/package-appimage.sh path/to/appimagetool \
  target/x86_64-unknown-linux-gnu/release/cryptolab-app
(cd dist && sha256sum * > SHA256SUMS.txt)
```

Then create the release on GitHub (*Releases → Draft a new release*), choose the tag, and attach the files in
`dist/`. Say in the notes that the files were built without Actions (so there are no provenance attestations).

## 5. What the release workflow produces

The `build` job runs a matrix of four builds, each with `cargo build --release -p cryptolab-app` and the release
profile from the root `Cargo.toml` (`opt-level = 3`, thin LTO, one codegen unit, symbols stripped):

| Asset | Runner | Toolchain / target | Contents |
|---|---|---|---|
| `CryptoLab-Setup.exe` | `windows-latest` | the GNU build below + [NSIS 3](https://nsis.sourceforge.io) | one-click per-user installer from `packaging/windows/CryptoLab.nsi`: installs to `%LOCALAPPDATA%\Programs\KoolHippoApps\CryptoLab`, Start menu + desktop shortcuts, uninstaller in *Settings → Apps*, no admin rights |
| `CryptoLab-Windows.exe` | `windows-latest` | `stable-x86_64-pc-windows-gnu` (MinGW linker, no Visual Studio) | the single executable (icon and version info embedded by `build.rs`) — the same way users build it with `build-windows.bat` |
| `CryptoLab-Windows-MSVC.exe` | `windows-latest` | `stable-x86_64-pc-windows-msvc` | the same program linked with Microsoft's toolchain, for users who prefer it |
| `CryptoLab-Mac.dmg`, `CryptoLab-macOS.zip` | `macos-15-intel` | stable, `aarch64-apple-darwin` + `x86_64-apple-darwin` joined with `lipo` (macOS 11+) | `CryptoLab.app`: universal binary, icon, `Info.plist`, ad-hoc signature; the `.dmg` adds an Applications shortcut for drag-to-install — made by `scripts/package-macos.sh` |
| `CryptoLab-Linux-x86_64.tar.gz` | `ubuntu-22.04` (glibc 2.35, so it runs on older distributions too) | stable | `CryptoLab/` folder: `cryptolab` binary, icon, `.desktop` entry, `install.sh`, `README.md`, `LICENSE`, `COPYRIGHT` — made by `scripts/package-linux.sh`; plus `CryptoLab-Linux.AppImage`, a single runnable file made by `scripts/package-appimage.sh` |
| `cryptolab-app.sbom.cdx.json`, `cryptolab-core.sbom.cdx.json` | `ubuntu-latest` (`sbom` job) | `cargo-cyclonedx` | CycloneDX JSON SBOMs |
| `SHA256SUMS.txt` | `ubuntu-latest` (`release` job) | `sha256sum` | checksums of all the files above |

Each build is uploaded as a workflow artifact. For tag pushes the `release` job then:

1. downloads all artifacts into one folder;
2. computes **SHA-256 checksums** of every file into `SHA256SUMS.txt`;
3. includes the **SBOMs** (software bills of materials) produced by the separate `sbom` job with
   [`cargo-cyclonedx`](https://crates.io/crates/cargo-cyclonedx): `cryptolab-app.sbom.cdx.json` and
   `cryptolab-core.sbom.cdx.json` (CycloneDX JSON — every crate's name, version, license and checksum);
4. creates **build provenance attestations** for every `.exe`, `.zip` and `.tar.gz` with `actions/attest-build-provenance`,
   which records — and signs via Sigstore — which repository, workflow, commit and runner produced each file;
5. creates an **SBOM attestation** (`actions/attest-sbom`) that links the app SBOM to the same binaries;
6. creates the GitHub Release with all files; the notes start with a plain-language download table (with links to
   [INSTALL.md](INSTALL.md)) followed by GitHub's auto-generated notes.

All release builds use `--locked`, so the binaries contain exactly the dependency versions in `Cargo.lock` — the same
versions cargo-deny audited and the SBOM lists.

A manual run (`workflow_dispatch`) builds the same binaries as workflow artifacts but does not create a release —
useful for testing the pipeline.

> [!NOTE]
> The binaries are **not code-signed** (no Authenticode certificate on Windows, no Apple Developer ID / notarisation
> on macOS). Windows SmartScreen and macOS Gatekeeper will warn on first launch; see the [FAQ](FAQ.md). Checksums and
> attestations are how you verify that a file really came from this repository.

<a id="verifying-a-release"></a>

## 6. Verifying a release

### Checksums

Download the asset(s) **and** `SHA256SUMS.txt` into the same folder, then:

```bash
# Linux
sha256sum -c SHA256SUMS.txt --ignore-missing
# macOS
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

Each file you downloaded should be reported as `OK`. On Windows (PowerShell):

```powershell
Get-FileHash .\CryptoLab-Windows.exe -Algorithm SHA256
# compare the hash with the line for CryptoLab-Windows.exe in SHA256SUMS.txt
```

Checksums prove the file wasn't corrupted or swapped *after* the release was published, provided you trust the page
you downloaded `SHA256SUMS.txt` from.

### Build provenance

With the [GitHub CLI](https://cli.github.com/) (`gh`), verify that a file was built by this repository's workflow:

```bash
gh attestation verify CryptoLab-Windows.exe --repo cybergorisrepo-cmyk/cryptolab
gh attestation verify CryptoLab-Linux-x86_64.tar.gz --repo cybergorisrepo-cmyk/cryptolab
```

A successful result shows the repository, the workflow file and the commit the binary was built from. This is
stronger than a checksum: it ties the bytes to a specific CI run on a specific commit, so you can inspect exactly
which source produced them.

To check the SBOM attestation as well:

```bash
gh attestation verify CryptoLab-Windows.exe --repo cybergorisrepo-cmyk/cryptolab --predicate-type https://cyclonedx.org/bom
```

### Build it yourself

The strongest check is to build from the tagged source:

```bash
git clone https://github.com/cybergorisrepo-cmyk/cryptolab.git
cd cryptolab
git checkout v0.4.0           # optionally: git tag -v v0.4.0 to check a signed tag
cargo build --release --locked
```

Rust builds are not bit-for-bit reproducible across machines by default, so compare behaviour rather than hashes.

## 7. Fixing a bad release

- **Broken build or wrong asset:** delete the GitHub Release *and* the tag (`git push --delete origin vX.Y.Z`), fix
  the problem on `main`, and tag again — preferably with a new patch version, so nobody ends up with two different
  files under the same version.
- **Security problem in a published release:** publish a patched version as soon as possible, add a *Security* entry
  to the changelog, and (if relevant) a GitHub security advisory as described in [SECURITY.md](../SECURITY.md).
- Never edit assets of an existing release in place; checksums and attestations would no longer match.

## 8. Repository presentation (one-time setup)

These settings live in the GitHub UI, not in files, so they are listed here for maintainers.

- **Social preview image:** *Settings → General → Social preview → Edit → Upload an image* and choose
  [`docs/assets/social-preview.png`](assets/social-preview.png) (1280 × 640 PNG). It is shown when the repository link
  is shared on social media and chat apps.

  ![CryptoLab social preview](assets/social-preview.png)

- **About box:** description *"Learn, design and attack cryptography — to defend infrastructure against
  AI-accelerated attacks. Rust desktop workbench: number theory, cipher emulator + attacks, post-quantum benchmarks."*
  Website: the docs index or releases page.
- **Topics** (suggested): `cryptography`, `cryptanalysis`, `education`, `post-quantum-cryptography`, `ml-kem`,
  `ml-dsa`, `number-theory`, `rsa`, `elliptic-curves`, `lattice-cryptography`, `password-hashing`, `argon2`,
  `threat-modeling`, `security-education`, `ai-security`, `rust`, `egui`, `desktop-app`.
- **Features:** enable *Discussions* (categories **Q&A**, **Ideas**, **Show and tell** match the forms in
  `.github/DISCUSSION_TEMPLATE/`), *Private vulnerability reporting* (*Settings → Code security*), and Dependabot
  alerts.
- **Labels:** sync from [`.github/labels.yml`](../.github/labels.yml) (see
  [CONTRIBUTING.md](../CONTRIBUTING.md#labels)).
- **Branch protection for `main`:** require pull requests, the CI checks and a code-owner review
  ([`.github/CODEOWNERS`](../.github/CODEOWNERS)).
