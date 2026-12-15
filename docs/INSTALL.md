# Install and open CryptoLab

This page walks you through getting CryptoLab onto your computer and opening it, one step at a time. It takes about
two minutes. If you get stuck, see [Something went wrong?](#something-went-wrong) at the end.

**Contents:** [Download](#1-download) · [Windows](#windows) · [Mac](#mac) · [Linux](#linux) ·
[Opening it the first time](#opening-it-the-first-time) · [Updating](#updating) · [Uninstalling](#uninstalling) ·
[Building it yourself](#building-it-yourself) · [Checking your download](#checking-your-download-optional) ·
[Something went wrong?](#something-went-wrong)

## 1. Download

**Windows (easiest):** [download CryptoLab-Setup.exe](https://github.com/cybergorisrepo-cmyk/cryptolab/releases/latest/download/CryptoLab-Setup.exe) and double-click it.

| Your computer | Download this file |
|---|---|
| **Windows 10 or 11** (64-bit) | [CryptoLab-Setup.exe](https://github.com/cybergorisrepo-cmyk/cryptolab/releases/latest/download/CryptoLab-Setup.exe) |
| **Mac** with Apple Silicon (M1 and newer) or Intel, macOS 11 Big Sur or newer | [CryptoLab-macOS.zip](https://github.com/cybergorisrepo-cmyk/cryptolab/releases/download/v0.3.0/CryptoLab-macOS.zip) — version 0.3.0 for now; the 0.4.0 `CryptoLab-Mac.dmg` is coming soon. Double-click the zip to get the app, then continue below from step 2. |
| **Linux**, 64-bit (x86_64): Ubuntu 22.04, Debian 12, Fedora 36 or newer | [CryptoLab-Linux.AppImage](https://github.com/cybergorisrepo-cmyk/cryptolab/releases/latest/download/CryptoLab-Linux.AppImage) |

These links always point to the newest version. Older versions are on the
[Releases page](https://github.com/cybergorisrepo-cmyk/cryptolab/releases).

CryptoLab needs no administrator rights, no account and no internet connection once downloaded.

<details>
<summary>Other download formats</summary>

| File | What it is |
|---|---|
| [CryptoLab-Windows.exe](https://github.com/cybergorisrepo-cmyk/cryptolab/releases/latest/download/CryptoLab-Windows.exe) | Windows, no installer: one file you double-click (handy on a USB stick). |
| [CryptoLab-macOS.zip](https://github.com/cybergorisrepo-cmyk/cryptolab/releases/latest/download/CryptoLab-macOS.zip) | The same Mac app as the `.dmg`, zipped. |
| [CryptoLab-Linux-x86_64.tar.gz](https://github.com/cybergorisrepo-cmyk/cryptolab/releases/latest/download/CryptoLab-Linux-x86_64.tar.gz) | Linux folder with the program and an `install.sh` that adds a menu entry. |
| `CryptoLab-Windows-MSVC.exe` | Same Windows app built with Microsoft's toolchain. |

</details>

## 2. Install and open it

### Windows

1. Double-click **CryptoLab-Setup.exe** in *Downloads*.
2. The first time, Windows may warn you — see [Opening it the first time → Windows](#windows-1).
3. It installs by itself in a few seconds. There's no password prompt and nothing to choose: CryptoLab installs just for you into
   `%LOCALAPPDATA%\Programs\KoolHippoApps\CryptoLab`, adds itself to the **Start** menu and your desktop, and opens.

You can delete *CryptoLab-Setup.exe* afterwards.

### Mac

1. Double-click **CryptoLab-Mac.dmg** in *Downloads*. A window opens showing **CryptoLab** and **Applications**.
2. Drag **CryptoLab** onto **Applications**.
3. Open it from *Applications* or Launchpad.
4. The first time, macOS will stop you once — see [Opening it the first time → Mac](#mac-1).

You can eject the CryptoLab disk (in Finder's sidebar) and delete the `.dmg` afterwards.

### Linux

1. Download **CryptoLab-Linux.AppImage**.
2. Allow it to run: right-click it → **Properties** → **Permissions** → turn on **Allow executing file as program**
   (or run `chmod +x CryptoLab-Linux.AppImage`).
3. Double-click it.

If nothing happens on Ubuntu, install FUSE once: `sudo apt install libfuse2t64` (on Ubuntu 22.04: `libfuse2`).
CryptoLab works on X11 and Wayland desktops and needs a graphics driver with OpenGL or Vulkan (any normal desktop
install has one).

## Opening it the first time

CryptoLab is free software from a small publisher, and it is **not code-signed yet** — signing certificates for
Windows and Apple cost money every year. Your computer therefore can't tell who made it and asks you to confirm
**once**. This is expected. If you want to be sure the file really came from us, see
[Checking your download](#checking-your-download-optional).

### Windows

**"Windows protected your PC"** (blue Microsoft Defender SmartScreen box):

1. Click **More info**.
2. Click **Run anyway**.
3. The installer runs by itself; click **Finish** to open CryptoLab.

Your browser may warn first, too. In **Microsoft Edge**, if the download says *"isn't commonly downloaded"*: hover
over it, click **⋯ → Keep**, then **Show more → Keep anyway**. In **Chrome**, click **Keep**.

**"Smart App Control blocked an app"** (Windows 11 only): Smart App Control blocks *every* unsigned app and has no
"run anyway" button. You can either use CryptoLab through WSL without changing any settings — see
[Windows with Smart App Control](#windows-with-smart-app-control) — or wait for a signed release (on the
[roadmap](ROADMAP.md)).

### Mac

On **macOS 15 Sequoia and newer**:

1. Open CryptoLab. A box says *"Apple could not verify “CryptoLab” is free of malware…"*. Click **Done**
   (not *Move to Trash*).
2. Open **System Settings → Privacy & Security**.
3. Scroll down to the **Security** section. Next to *"CryptoLab was blocked…"* click **Open Anyway**.
4. Confirm with your password or Touch ID, then click **Open Anyway** once more.

On **macOS 14 Sonoma and older**: in *Applications*, **right-click** (or Control-click) CryptoLab → **Open** → **Open**.

After this, CryptoLab opens normally with a double-click.

<details>
<summary>Comfortable with Terminal? One command does the same.</summary>

```bash
xattr -dr com.apple.quarantine /Applications/CryptoLab.app
```

This removes the "downloaded from the internet" flag from CryptoLab only.
</details>

### Linux

Linux doesn't show a warning. If double-clicking does nothing, your file manager may open files as text instead of
running them: right-click **cryptolab** → **Run as a program** (or **Properties → Permissions → Allow executing**), or
start it from a terminal with `./cryptolab`.

## Updating

Download the newest file again (same links as above):

- **Windows:** run the new **CryptoLab-Setup.exe**. It replaces the old version (closing CryptoLab first if it's open).
- **Mac:** drag the new CryptoLab into *Applications* and choose **Replace**.
- **Linux:** replace the old AppImage with the new one.

Your saved work (last tab, theme, Notebook history, Emulator program) is kept — it is stored separately from the app.

## Uninstalling

1. Remove the app:
   - **Windows:** **Settings → Apps → Installed apps → CryptoLab → Uninstall**. (Used the no-installer `.exe`? Just
     delete it.)
   - **Mac:** drag **CryptoLab** from *Applications* to the Trash.
   - **Linux:** delete the AppImage (or the `CryptoLab` folder; run `./install.sh --uninstall` first if you added the
     menu entry).
2. Optional — also delete your saved work and CryptoLab's log:

| System | Folder |
|---|---|
| Windows | `%APPDATA%\CryptoLab` (paste it into the File Explorer address bar) |
| Mac | `~/Library/Application Support/CryptoLab` (Finder → **Go → Go to Folder…**) |
| Linux | `~/.local/share/cryptolab` |

CryptoLab doesn't write anywhere else (except files you save yourself through a dialog).

## Building it yourself

You only need this if you want to change CryptoLab or prefer to build from the source code. The scripts install Rust
for you if it's missing; the first build takes a few minutes.

1. Get the code: on the [GitHub page](https://github.com/cybergorisrepo-cmyk/cryptolab) click **Code → Download ZIP**
   and unzip it, or run `git clone https://github.com/cybergorisrepo-cmyk/cryptolab.git`.
2. Build:

| System | Do this | You get |
|---|---|---|
| **Windows** | Double-click **`run-windows.bat`** (build + start) or **`build-windows.bat`** (build only). | `dist\CryptoLab.exe` |
| **Mac** | Install Apple's tools once: `xcode-select --install`. Then in Terminal: `scripts/build-macos-linux.sh --run` | `dist/cryptolab` |
| **Linux** | Install the build packages once (below). Then: `scripts/build-macos-linux.sh --run` | `dist/cryptolab` |
| **Already have Rust 1.95+** | `cargo run --release` | the app starts |

Linux build packages (Debian/Ubuntu; other distributions have the same libraries under similar names):

```bash
sudo apt-get install -y build-essential pkg-config libxkbcommon-dev libgl1-mesa-dev libx11-dev \
  libxcursor-dev libxrandr-dev libxi-dev libwayland-dev
```

**Windows: no Visual Studio needed.** `build-windows.bat` uses Rust's GNU toolchain. If it's missing a couple of small
tools, it offers to install [WinLibs](https://winlibs.com) (free, ≈250 MB, no administrator rights) with `winget` —
it asks first; add `-Yes` to skip the question. Prefer Microsoft's toolchain? Run `build-windows.bat -Msvc`. Background:
[ADR 0003](adr/0003-gnu-toolchain-on-windows.md).

To make the same files the downloads contain, run `scripts/package-macos.sh` (on a Mac: `.dmg` and `.zip`),
`scripts/package-linux.sh` / `scripts/package-appimage.sh` (Linux), or build `packaging/windows/CryptoLab.nsi` with
[NSIS](https://nsis.sourceforge.io) (Windows installer; `makensis` also runs on Linux and macOS) after building.

More detail for developers: [DEVELOPMENT.md](DEVELOPMENT.md).

### Windows with Smart App Control

Windows 11's Smart App Control blocks unsigned programs it has never seen — the downloaded `.exe`, a freshly built one,
and even the build tools (error `os error 4551`). You don't have to turn it off; run CryptoLab inside WSL instead:

1. Once, in an administrator terminal: `wsl --install`, then restart your PC.
2. Double-click **`install-wsl.bat`** from the source code. It installs everything CryptoLab needs inside WSL (Ubuntu)
   and builds it (first time ≈ 2 minutes).
3. From then on, double-click **`run-wsl.bat`** to start CryptoLab. Its window appears on your normal Windows desktop.

Run `install-wsl.bat` again after downloading newer source code to update.

## Checking your download (optional)

Every release includes `SHA256SUMS.txt` with a fingerprint (SHA-256 checksum) of each file. Download it next to your
file and compare:

- **Windows** (PowerShell): `Get-FileHash .\CryptoLab-Setup.exe` — the long code must match the line for
  `CryptoLab-Setup.exe`.
- **Mac:** `shasum -a 256 -c SHA256SUMS.txt --ignore-missing` — should say `OK`.
- **Linux:** `sha256sum -c SHA256SUMS.txt --ignore-missing` — should say `OK`.

Stronger: every file also has a signed record of exactly which source code and GitHub workflow built it. With the
[GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify CryptoLab-Setup.exe --repo cybergorisrepo-cmyk/cryptolab
```

More: [Releasing & verifying downloads](RELEASING.md#verifying-a-release).

## Something went wrong?

| What you see | What to do |
|---|---|
| A CryptoLab message: "CryptoLab couldn't open its window" or "ran into a problem" | Click **Open log folder**. Usually installing system updates (graphics driver) and restarting fixes it. If not, email `cryptolab.log` to koolhippollc@gmail.com. |
| Windows: nothing happens, or "Smart App Control blocked…" | Smart App Control is on: use [WSL](#windows-with-smart-app-control). |
| Windows: antivirus removed the file | Unsigned new programs are sometimes flagged by mistake. [Check the checksum](#checking-your-download-optional), then restore it or add an exception. |
| Mac: "CryptoLab is damaged and can't be opened" | The download was changed on the way (often by an unzip tool). Download the `.dmg` again and drag CryptoLab from it, or use the Terminal command in [Mac](#mac-1). |
| Linux: double-clicking the AppImage does nothing | Allow it to run (step 2 above) and install FUSE: `sudo apt install libfuse2t64` (22.04: `libfuse2`). |
| Mac: no *Open Anyway* button | Open CryptoLab once first (step 1), then look again in *Privacy & Security* within an hour. |
| Linux: `error while loading shared libraries` or no window | Install your distribution's OpenGL/Mesa and xkbcommon packages (`libgl1`, `libxkbcommon0` on Debian/Ubuntu). |
| The window is blank or garbled | Update your graphics driver. On a virtual machine, enable 3D acceleration. |
| Something looks wrong inside the app | Start fresh with `--reset` (see the [FAQ](FAQ.md#how-do-i-reset-cryptolab)) — this erases your saved work. |

Still stuck? Open an [issue](https://github.com/cybergorisrepo-cmyk/cryptolab/issues/new/choose) or email
koolhippollc@gmail.com — tell us your system and what you see, and attach the log if you have one:

| System | Log file |
|---|---|
| Windows | `%APPDATA%\CryptoLab\data\logs\cryptolab.log` |
| Mac | `~/Library/Application Support/CryptoLab/logs/cryptolab.log` |
| Linux | `~/.local/share/cryptolab/logs/cryptolab.log` |

The log only holds start/stop times, your system type and error details. It never contains your work.
See also [SUPPORT.md](../SUPPORT.md) and the [FAQ](FAQ.md).

---

<sub>CryptoLab — Copyright © 2026 KoolHippo LLC and CryptoLab contributors. Free software under the
[GNU GPL v3.0 or later](../LICENSE).</sub>
