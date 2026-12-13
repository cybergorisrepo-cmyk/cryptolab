#!/usr/bin/env bash
# Package CryptoLab for Linux: dist/CryptoLab-Linux-x86_64.tar.gz with a CryptoLab/ folder holding the
# program, its icon, a menu entry and an optional install.sh.
#
# Usage (from anywhere):  scripts/package-linux.sh [BINARY]   (default: target/release/cryptolab-app)
set -euo pipefail

cd "$(dirname "$0")/.."
BIN=${1:-target/release/cryptolab-app}
[ -x "$BIN" ] || { echo "ERROR: $BIN not found - build it first (cargo build --release -p cryptolab-app)." >&2; exit 1; }
ARCH=$(uname -m)

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
OUT="$WORK/CryptoLab"
mkdir -p "$OUT"
install -m 755 "$BIN" "$OUT/cryptolab"
install -m 755 packaging/linux/install.sh "$OUT/install.sh"
install -m 644 packaging/linux/cryptolab.desktop "$OUT/cryptolab.desktop"
install -m 644 crates/cryptolab-app/assets/icon-256.png "$OUT/cryptolab.png"
install -m 644 README.md LICENSE COPYRIGHT "$OUT/"

mkdir -p dist
tar -czf "dist/CryptoLab-Linux-$ARCH.tar.gz" -C "$WORK" CryptoLab
echo "Created dist/CryptoLab-Linux-$ARCH.tar.gz"
