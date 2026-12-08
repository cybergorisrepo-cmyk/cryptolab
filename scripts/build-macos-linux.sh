#!/usr/bin/env bash
# Build CryptoLab on macOS or Linux and copy the program to dist/cryptolab.
#
# Usage (from anywhere):  scripts/build-macos-linux.sh [--run]
#
# Steps:
#   1. Install Rust (rustup) if it is missing.
#   2. macOS: check the Apple command-line tools (compiler + linker) are installed.
#      Linux: check the system libraries egui needs for windowing/OpenGL are installed.
#   3. cargo build --release, then copy the binary to dist/cryptolab.
set -euo pipefail

RUN=0
for arg in "$@"; do
  case "$arg" in
    --run) RUN=1 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "Unknown option: $arg (use --run or --help)" >&2; exit 2 ;;
  esac
done

# Always work from the repository root (the folder above scripts/).
cd "$(dirname "$0")/.."
REPO_ROOT=$(pwd)

step() { printf '\n\033[36m==> %s\033[0m\n' "$1"; }
die() { printf '\n\033[31mERROR: %s\033[0m\n' "$1" >&2; exit 1; }

# --- 1. Rust ---------------------------------------------------------------------------------
step "Checking for Rust (rustup / cargo)"
# rustup installs into ~/.cargo/bin; make it visible even if this shell's PATH is stale.
CARGO_BIN="${CARGO_HOME:-$HOME/.cargo}/bin"
export PATH="$CARGO_BIN:$PATH"
if ! command -v cargo >/dev/null 2>&1; then
  command -v curl >/dev/null 2>&1 || die "curl is required to install Rust. Install curl and try again."
  echo "    Rust not found - installing it with rustup (https://rustup.rs)."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
  command -v cargo >/dev/null 2>&1 || die "Rust was installed but cargo is not on PATH. Open a new terminal and run this script again."
else
  echo "    $(cargo --version)"
fi

# --- 2. Platform prerequisites ---------------------------------------------------------------
case "$(uname -s)" in
  Darwin)
    step "Checking Apple command-line tools"
    if ! xcode-select -p >/dev/null 2>&1; then
      die "Apple command-line tools are missing. Run:  xcode-select --install   then run this script again."
    fi
    echo "    found at $(xcode-select -p)"
    ;;
  Linux)
    step "Checking system libraries for egui"
    if ! command -v pkg-config >/dev/null 2>&1 || ! pkg-config --exists xkbcommon; then
      printf '\033[33m    Some libraries egui needs may be missing. On Debian/Ubuntu install them with:\033[0m\n'
      echo "    sudo apt-get install -y build-essential pkg-config libxkbcommon-dev libgl1-mesa-dev libx11-dev libxcursor-dev libxrandr-dev libxi-dev libwayland-dev"
      echo "    (Continuing anyway - the build will tell you if something is really missing.)"
    else
      echo "    xkbcommon found."
    fi
    ;;
esac

# --- 3. Build --------------------------------------------------------------------------------
step "Building CryptoLab (release mode - the first build takes a few minutes)"
cargo build --release -p cryptolab-app || die "cargo build failed - scroll up for the compiler error."

mkdir -p dist
cp target/release/cryptolab-app dist/cryptolab
chmod +x dist/cryptolab
printf '\n\033[32mDone! CryptoLab is ready: %s/dist/cryptolab\033[0m\n' "$REPO_ROOT"

if [ "$RUN" -eq 1 ]; then
  step "Starting CryptoLab"
  exec ./dist/cryptolab
fi
