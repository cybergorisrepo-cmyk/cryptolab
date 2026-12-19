# CryptoLab: Quick start

*Seven minutes. No cryptography or programming knowledge needed.*

## What is CryptoLab, in one sentence?

**CryptoLab lets you see how encryption works from the inside: do the math step by step, build a small cipher, try to break it, and learn which real standards to use.**

![How CryptoLab teaches](diagrams/how-it-works.png)

## Step 1. Install and open it

| Your computer | Download from the Releases page | Then |
|---|---|---|
| Windows 10 / 11 | `CryptoLab-Setup.exe` | Double-click it. It installs by itself in seconds (no password). If Windows says "Windows protected your PC", click **More info**, then **Run anyway** |
| Mac | `CryptoLab-macOS.zip` | Drag **CryptoLab** into **Applications**. If macOS says it could not verify the app, open **System Settings > Privacy & Security** and click **Open Anyway** |
| Linux | `CryptoLab-Linux.AppImage` | Right-click > **Properties** > allow it to run, then double-click it |

The first time, a welcome screen offers three paths: **New to crypto**, **Design & attack** or **Defend systems**. Pick one, or close it and explore.

![Welcome](images/01-welcome.png)

Switch workspaces with the tabs at the top, or **Ctrl+1 … Ctrl+9, Ctrl+0** (Cmd on a Mac). **F1** opens help.

## Experiment 1. RSA by hand (2 minutes)

1. Open **Number Theory** and click **RSA walkthrough**.
2. Click **Classic example (61, 53, 17)**.
3. Read down the left column: n = 61 × 53 = **3233**, φ(n) = **3120**, private exponent d = **2753**.
4. On the right, message m = **65** encrypts to c = **2790** and decrypts back to **65**.
5. Scroll to **Why textbook RSA is unsafe**: an attacker changes the message without knowing it. That is why real systems use padding (RSA-OAEP) or newer algorithms.

![RSA walkthrough](images/02-number-theory-rsa.png)

## Experiment 2. How long does a password last? (2 minutes)

1. Open **Hash Lab** and choose **Password storage**.
2. Type a password and look at **Time to try all**: plain SHA-256 falls in days, Argon2id takes thousands of years for the same password.
3. Read the green **Recommendation** box: it is the advice real websites should follow.

![Password storage](images/07-hash-passwords.png)

## Experiment 3. Cheat on a blockchain, and fail (3 minutes)

1. Open **Hippo Coins** (pretend coins, play money only, nothing leaves the window).
2. Follow **Stage 1: Coin Maker**: mint some coins, send some to Momo or Pip, and **Mine block**.
3. In a later stage, edit an old payment: the chain turns red because every block's fingerprint depends on the one before.

| Honest chain | After editing a payment |
|---|---|
| ![Hippo Coins](images/12-hippo-coins.png) | ![Broken chain](images/13-hippo-coins-attack.png) |

## Try the calculator

The **Notebook** is a calculator for huge numbers. Type these one per line and press Enter:

```text
2^100
factor(360)
p = 61; q = 53; n = p*q; phi = (p-1)*(q-1); e = 17
d = modinv(e, phi)
modpow(modpow(65, e, n), d, n)
sha256("abc")
```

![Notebook](images/03-notebook.png)

## Good to know

- **Your work saves itself:** tab, theme, Notebook and Emulator program. Start with `--reset` to erase them.
- **Light or dark:** the **Light / Dark** button at the bottom right.
- **Offline:** no internet connection, no account, no tracking.
- Anything marked **EXPERIMENTAL** is deliberately weak, for learning only.

Next: the [Technical guide](technical.md), or the tab-by-tab [user guide](../USER_GUIDE.md).
