#!/usr/bin/env bash
# Build CryptoLab inside WSL (works with Windows Smart App Control left ON).
# Run from Windows with install-wsl.bat, or inside WSL: bash scripts/install-wsl.sh
set -euo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$HOME/CryptoLab"
git config --global --get-all safe.directory 2>/dev/null | grep -qxF "$SRC" || git config --global --add safe.directory "$SRC"
echo "==> Source: $SRC"
if ! command -v cargo >/dev/null 2>&1 && [ ! -x "$HOME/.cargo/bin/cargo" ]; then
  echo "==> Installing Rust (rustup, official installer)"
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
fi
. "$HOME/.cargo/env"
if [ -d "$DEST/.git" ]; then
  echo "==> Updating $DEST"
  git -C "$DEST" pull --ff-only "$SRC" HEAD || true
else
  echo "==> Copying project to $DEST (Linux filesystem = much faster builds)"
  git clone "$SRC" "$DEST"
fi
cd "$DEST"
echo "==> Building (first build takes a few minutes)"
cargo build --release -p cryptolab-app
echo
echo "==> Done: $DEST/target/release/cryptolab-app"
