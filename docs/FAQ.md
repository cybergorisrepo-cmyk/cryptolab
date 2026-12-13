# Frequently asked questions

## Contents

**Using CryptoLab safely**
- [Can I use the ciphers I design in CryptoLab to protect real data?](#can-i-use-the-ciphers-i-design-in-cryptolab-to-protect-real-data)
- [My cipher passes every test in the test bench. Is it secure?](#my-cipher-passes-every-test-in-the-test-bench-is-it-secure)
- [Is CryptoLab constant-time?](#is-cryptolab-constant-time)
- [Are the "real" algorithms in the Benchmark tab safe to rely on?](#are-the-real-algorithms-in-the-benchmark-tab-safe-to-rely-on)
- [Does CryptoLab connect to the internet or collect data?](#does-cryptolab-connect-to-the-internet-or-collect-data)
- [What does EXPERIMENTAL mean?](#what-does-experimental-mean)

**Installing and running**
- [Windows shows "Windows protected your PC". Is CryptoLab safe?](#windows-shows-windows-protected-your-pc-is-cryptolab-safe)
- [macOS says the app "cannot be opened"](#macos-says-the-app-cannot-be-opened)
- [Why does CryptoLab use the GNU toolchain on Windows?](#why-does-cryptolab-use-the-gnu-toolchain-on-windows)
- [The Windows build fails with "os error 4551" / "Application Control policy"](#the-windows-build-fails-with-os-error-4551--application-control-policy)
- [How do I check that my download is genuine?](#how-do-i-check-that-my-download-is-genuine)
- [The window doesn't open on Linux](#the-window-doesnt-open-on-linux)
- [Why are debug builds so slow?](#why-are-debug-builds-so-slow)
- [Which command-line options are there?](#which-command-line-options-are-there)

**Your work**
- [Where is my work saved?](#where-is-my-work-saved)
- [How do I reset CryptoLab?](#how-do-i-reset-cryptolab)
- [Are there keyboard shortcuts?](#are-there-keyboard-shortcuts)

**Notebook and Emulator**
- [Why does `2^100000000` give an error?](#why-does-2100000000-give-an-error)
- [Why is `factor` so slow, or why does it give up?](#why-is-factor-so-slow-or-why-does-it-give-up)
- [My emulator program says "step limit reached"](#my-emulator-program-says-step-limit-reached)

**Project**
- [Why Rust and egui?](#why-rust-and-egui)
- [Will there be a web version?](#will-there-be-a-web-version)
- [How can I contribute?](#how-can-i-contribute)

---

## Using CryptoLab safely

### Can I use the ciphers I design in CryptoLab to protect real data?

**No.** Everything you build in the Cipher Sandbox or the Algorithm Emulator — and every toy in the other tabs
(textbook RSA, small Diffie–Hellman groups, toy LWE, small elliptic curves, toy hashes) — is
**EXPERIMENTAL — educational only, not for production.** Designing a secure cipher takes experts years of public
cryptanalysis, and even then most candidates are broken. CryptoLab is where you learn *why*.

For real data use vetted standards from a well-reviewed library (exact parameters in
[BEST_PRACTICES.md](BEST_PRACTICES.md)): **AES-256-GCM** or ChaCha20-Poly1305 for
encryption, **SHA-3**/SHA-2 for hashing, **X25519** + **ML-KEM** for key exchange, **ML-DSA** or **SLH-DSA** for
signatures, and **Argon2id** for passwords.

### My cipher passes every test in the test bench. Is it secure?

No. The tests (round trip, affine check, avalanche, SAC, NIST-style randomness), the Break-it attack and the AI
attack (a machine-learning distinguisher) catch *gross* mistakes. Passing them
is necessary but nowhere near sufficient: differential, linear, algebraic, related-key, slide and side-channel attacks
are not tested at all. Even the textbook Toy Feistel template passes every test. See
[EMULATOR.md § 10](EMULATOR.md#10-test-bench).

### Is CryptoLab constant-time?

**No, and it doesn't try to be.** The big-integer number theory (`num-bigint`), square-and-multiply, Miller–Rabin,
the toy ciphers and the emulator all take time that depends on the data. In a real product that would leak secret
keys through timing side channels. It is acceptable here because CryptoLab never handles real secrets — and readable
code matters more for teaching. The vetted algorithms in the Benchmark come from RustCrypto crates, which are written
with side channels in mind. Details: [SECURITY_MODEL.md § 7](SECURITY_MODEL.md#7-educational-crypto-is-deliberately-insecure).

### Are the "real" algorithms in the Benchmark tab safe to rely on?

They are real, standardised algorithms called through well-known RustCrypto/dalek crates (AES-GCM, SHA-2, SHA-3, RSA,
P-256, X25519, ML-KEM, ML-DSA, Argon2, PBKDF2). CryptoLab only times them or uses them as a reference for comparison;
it never reimplements them. CryptoLab is still not a tool for encrypting your files — use an established application
for that.

### Does CryptoLab connect to the internet or collect data?

No. There is no network code, no telemetry, no update check and no account. The only network-related action is the
repository link in the About window, which opens your browser when you click it. See
[SECURITY_MODEL.md](SECURITY_MODEL.md#3-what-cryptolab-does-and-does-not-do).

### What does EXPERIMENTAL mean?

It is CryptoLab's label for anything toy, textbook or user-designed. Wherever such a construction appears, an orange
banner says *"EXPERIMENTAL — educational only, not for production."* Vetted algorithms get a green badge instead. The
rule is explained in [ADR 0006](adr/0006-experimental-labelling-policy.md); a missing label counts as a bug.

## Installing and running

New to CryptoLab? The [install guide](INSTALL.md) covers downloading, opening, updating and removing it on Windows,
Mac and Linux, step by step.

### Windows shows "Windows protected your PC". Is CryptoLab safe?

That is **Microsoft Defender SmartScreen**. It appears for programs that are not code-signed with a (paid) certificate
and have not yet built up a download reputation — CryptoLab's release binaries are not code-signed. Click
**More info → Run anyway** if you trust the source.

To make sure the file is genuine, download it only from the project's GitHub Releases page and verify it (next
questions). Or build it yourself with `build-windows.bat` — locally built programs don't trigger SmartScreen.

### macOS says the app "cannot be opened"

Gatekeeper blocks downloaded programs that are not signed and notarised by an Apple Developer ID. CryptoLab is
not notarised yet, so the first launch needs one confirmation: open the app once, click **Done**, then go to
**System Settings → Privacy & Security** and click **Open Anyway** (on macOS 14 and older: right-click the app →
**Open**). Or remove the quarantine flag in Terminal:

```bash
xattr -dr com.apple.quarantine /Applications/CryptoLab.app
```

Step-by-step: [INSTALL.md § Mac](INSTALL.md#mac-1).

Building from source with `scripts/build-macos-linux.sh` avoids the prompt.

### Why does CryptoLab use the GNU toolchain on Windows?

Rust's default Windows toolchain (MSVC) needs Microsoft's **Visual C++ Build Tools** for its linker — a multi-gigabyte
download whose license doesn't allow us to bundle it. Rust's `x86_64-pc-windows-gnu` toolchain avoids that.
The one catch: recent Windows API crates need GNU binutils' `dlltool`, and the copy bundled with Rust can't run on its
own, so `build-windows.bat` offers to install the free, standalone **WinLibs** MinGW-w64 tools with `winget` (about
250 MB, per-user, no administrator rights) — far smaller than Visual Studio, and only used during the build. The program behaves the
same either way; the release also contains an MSVC build (`CryptoLab-Windows-MSVC.exe`). Background:
[ADR 0003](adr/0003-gnu-toolchain-on-windows.md).

### The Windows build fails with "os error 4551" / "Application Control policy"

That is Windows 11 **Smart App Control** (or an organisation's App Control / WDAC policy) blocking the unsigned helper
programs that Rust compiles and runs during a build. Smart App Control has no per-app exceptions, and turning it off may
need a Windows reset to undo, so CryptoLab's build script never touches it — it only reads the setting and stops early
with this explanation. Build and run CryptoLab inside WSL instead (step-by-step in
[DEVELOPMENT.md](DEVELOPMENT.md#windows-with-smart-app-control-use-wsl)); on a work PC, ask your IT team. Unsigned
downloaded `.exe` files are affected too, which is why code-signed releases are the top item on the
[roadmap](ROADMAP.md).

### How do I check that my download is genuine?

Every release includes `SHA256SUMS.txt` and signed build-provenance attestations:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing                  # Linux (macOS: shasum -a 256 -c …)
gh attestation verify CryptoLab-Windows.exe --repo cybergorisrepo-cmyk/cryptolab
```

On Windows without these tools, `Get-FileHash .\CryptoLab-Windows.exe` in PowerShell prints the SHA-256 to compare. Full
instructions: [RELEASING.md § Verifying a release](RELEASING.md#verifying-a-release).

### The window doesn't open on Linux

Install the windowing/OpenGL libraries listed in the [development guide](DEVELOPMENT.md#linux-debianubuntu-adapt-package-names-for-other-distributions). In a VM or over
remote desktop, try `LIBGL_ALWAYS_SOFTWARE=1 ./cryptolab`. The downloaded Linux build needs glibc 2.35 or newer
(Ubuntu 22.04, Debian 12, Fedora 36 or later); on older systems, build from source. On Wayland, `WAYLAND_DISPLAY= ./cryptolab` forces X11
(XWayland). More tips in [DEVELOPMENT.md § 10](DEVELOPMENT.md#10-debugging-tips).

### Why are debug builds so slow?

`cargo run` builds CryptoLab's own code without optimisation. The project already compiles all *dependencies*
(big integers, RustCrypto, egui) with full optimisation even in debug builds, but CryptoLab's own loops — the
emulator VM and test bench, Pollard's rho in `factor`, the statistical tests — are still several times slower, and
the Benchmark tab's numbers are only meaningful in a release build. Use `cargo run --release` (or the `build-*`
scripts, which always build in release mode).

### Which command-line options are there?

```text
cryptolab-app [--tab <TAB>] [--reset]
  --tab <TAB>   open on a tab: nt, notebook, cipher, emu, hash, bench, ec, lattice, threat
  --reset       start fresh and erase saved work (tab, theme, Notebook history, Emulator program)
  --light       start in the light theme (--dark for dark)
  --version     print the version
  --help        print this help
Environment: CRYPTOLAB_NO_PERSIST=1   don't load or save your work (screenshots, tests)
```

When running from source, put the options after `--`: `cargo run --release -- --tab emu`.

## Your work

### Where is my work saved?

CryptoLab remembers your last tab, the theme, your Notebook inputs and your Emulator source/key/plaintext. They are
written on exit (and every 30 seconds) to `app.ron` in:

| OS | Folder |
|---|---|
| Windows | `%APPDATA%\cryptolab\data\` |
| macOS | `~/Library/Application Support/cryptolab/` |
| Linux | `~/.local/share/cryptolab/` (or `$XDG_DATA_HOME/cryptolab/`) |

Files you save explicitly go wherever you choose in the file dialog. Note that the saved state is plain text — don't
type real secrets into CryptoLab. Details: [SECURITY_MODEL.md § Saved state](SECURITY_MODEL.md#saved-state).

### How do I reset CryptoLab?

- **Start fresh and erase saved work:** `cryptolab-app --reset` (or `cargo run --release -- --reset`). CryptoLab
  opens with its defaults and does not load your old work; the next save (within 30 seconds, and on exit) overwrites
  it with the new, fresh session. Your old Notebook history and Emulator program are then gone — save them first with
  **Save script…** / **Save .casm…** if you want to keep them.
- **Try something without touching your saved work:** set the environment variable `CRYPTOLAB_NO_PERSIST=1`.
  CryptoLab neither loads nor saves your work (or the window position); your saved work is still there next time.
- **Clear the Notebook only:** type `clear` (the cleared state is saved on exit).
- **Delete the file yourself:** close CryptoLab and delete the folder from the previous answer.

### Are there keyboard shortcuts?

`Ctrl+1` … `Ctrl+9` (`Cmd` on macOS) switch between the nine tabs in order, and **F1** opens the Help/About window,
which lists them. The Notebook and Emulator have their own shortcuts, described in the
[user guide](USER_GUIDE.md).

## Notebook and Emulator

### Why does `2^100000000` give an error?

The result would have 100 million bits. To keep the app responsive, `^` refuses results larger than 4,000,000 bits
(and `primes`, `range`, `factorial`, `randprime`, `rsa` and `dlog` have similar limits). For cryptography you almost
always want **modular** exponentiation anyway: `modpow(2, 100000000, n)` is instant. All limits:
[NOTEBOOK.md § 10](NOTEBOOK.md#10-limits).

### Why is `factor` so slow, or why does it give up?

Factoring is *hard* — that is the whole point of RSA. `factor` uses trial division and Pollard's rho, which find small
factors quickly but struggle when `n` is the product of two large primes. After 2,000,000 iterations it stops with
`could not factor … within budget`. That can take a long time (especially in a debug build), and the Notebook
waits for it; use a release build, and prefer smaller examples.

### My emulator program says "step limit reached"

Every encryption may run at most 200,000 instructions (2,000,000 for `setup:`), so an infinite loop becomes an error
instead of a frozen app. Common causes: a loop counter that never reaches its limit, `loop rc, L` with `rc = 0`
(it wraps around to 4 billion), or a missing `halt`. Use breakpoints and single-stepping to find it. See
[EMULATOR.md § 8](EMULATOR.md#8-sandbox-limits-and-faults).

## Project

### Why Rust and egui?

Rust gives memory safety without a garbage collector, a single self-contained executable per OS, and excellent
crypto libraries (RustCrypto). egui is an immediate-mode GUI that is simple to learn and fast to iterate on. The
reasoning is recorded in [ADR 0001](adr/0001-rust-and-egui.md).

### Will there be a web version?

It's on the [roadmap](ROADMAP.md). The core library has no GUI or OS dependencies, which makes a WebAssembly build
feasible.

### How can I contribute?

Read [CONTRIBUTING.md](../CONTRIBUTING.md) and [DEVELOPMENT.md](DEVELOPMENT.md). Exercises, documentation fixes,
translations of explanations, new Notebook functions and whole new tabs are all welcome.
