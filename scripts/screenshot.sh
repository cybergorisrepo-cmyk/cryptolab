#!/usr/bin/env bash
# Render one CryptoLab tab headlessly (Linux, needs Xvfb + ImageMagick) and save a PNG.
# Usage: scripts/screenshot.sh <tab> <out.png> [binary]
#   tabs (all 10): nt notebook cipher emu hash bench ec lattice threat coins
#   optional env: CRYPTOLAB_SECTION=modular|primes|gcd|modpow|dlog|rsa|dh  (Number Theory section)
#                 CRYPTOLAB_EC_MODE=finite|keys                            (Elliptic Curve mode)
#                 CRYPTOLAB_EMU_MODE=bench|reference|attack|ai             (Emulator view)
#                 CRYPTOLAB_HASH_MODE=collisions|passwords                 (Hash & Password Lab view)
#                 CRYPTOLAB_COINS_MODE=demo|attack                         (Hippo Coins example chain)
#                 SHOT_ARGS="--light"   extra app arguments, e.g. --light / --dark for the theme
#                 SHOT_WAIT=seconds to wait before capturing (default 6)
# Example: SHOT_ARGS=--light CRYPTOLAB_EMU_MODE=attack scripts/screenshot.sh emu docs/screenshots/emu-attack.png
set -euo pipefail
if [ $# -lt 2 ]; then
  sed -n '2,12p' "$0" >&2
  exit 2
fi
TAB=$1; OUT=$2; BIN=${3:-target/release/cryptolab-app}
[ -x "$BIN" ] || { echo "error: $BIN not found - run 'cargo build --release' first" >&2; exit 1; }
for tool in Xvfb import; do
  command -v "$tool" >/dev/null 2>&1 || { echo "error: '$tool' is missing (install xvfb and imagemagick)" >&2; exit 1; }
done
export LIBGL_ALWAYS_SOFTWARE=1 CRYPTOLAB_NO_PERSIST=1
D=$((90 + RANDOM % 400))
XP=""; AP=""
# Stop the app and the virtual display even if a step fails.
trap 'kill $AP $XP 2>/dev/null || true' EXIT
Xvfb ":$D" -screen 0 1280x820x24 >/dev/null 2>&1 & XP=$!
sleep 1
# SHOT_ARGS is intentionally unquoted so it can hold several arguments.
# shellcheck disable=SC2086
DISPLAY=":$D" "$BIN" --tab "$TAB" ${SHOT_ARGS:-} >/dev/null 2>&1 & AP=$!
sleep "${SHOT_WAIT:-6}"
DISPLAY=":$D" import -window root "$OUT"
echo "saved $OUT"
