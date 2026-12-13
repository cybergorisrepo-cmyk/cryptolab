#!/usr/bin/env bash
# Package CryptoLab as a double-clickable macOS app: dist/CryptoLab-macOS.zip containing CryptoLab.app.
#
# Usage (on a Mac, from anywhere):  scripts/package-macos.sh [BINARY]
#
#   BINARY  the compiled cryptolab-app executable to put inside the app
#           (default: target/release/cryptolab-app). The release workflow passes a universal
#           (Apple Silicon + Intel) binary made with `lipo`.
#
# The app is ad-hoc signed (codesign -s -) so it runs on Apple Silicon, but it is NOT notarised by
# Apple, so the first launch needs the one-time "Open Anyway" step described in docs/INSTALL.md.
set -euo pipefail

cd "$(dirname "$0")/.."
BIN=${1:-target/release/cryptolab-app}
[ -x "$BIN" ] || { echo "ERROR: $BIN not found - build it first (cargo build --release -p cryptolab-app)." >&2; exit 1; }

VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
[ -n "$VERSION" ] || { echo "ERROR: could not read the version from Cargo.toml" >&2; exit 1; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
APP="$WORK/CryptoLab.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

cp "$BIN" "$APP/Contents/MacOS/CryptoLab"
chmod 755 "$APP/Contents/MacOS/CryptoLab"

# App icon: build an .iconset from the 256 px PNG and convert it with Apple's iconutil.
ICONSET="$WORK/CryptoLab.iconset"
mkdir -p "$ICONSET"
SRC=crates/cryptolab-app/assets/icon-256.png
for size in 16 32 128 256 512; do
  sips -z "$size" "$size" "$SRC" --out "$ICONSET/icon_${size}x${size}.png" >/dev/null
  double=$((size * 2))
  sips -z "$double" "$double" "$SRC" --out "$ICONSET/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/CryptoLab.icns"

sed "s/@VERSION@/$VERSION/g" packaging/macos/Info.plist > "$APP/Contents/Info.plist"
plutil -lint "$APP/Contents/Info.plist" >/dev/null

# Ad-hoc signature: required for Apple Silicon, gives the bundle a consistent seal.
codesign --force --deep --sign - "$APP"
codesign --verify --deep --strict "$APP"

mkdir -p dist
rm -f dist/CryptoLab-macOS.zip
# ditto keeps the bundle's permissions, symlinks and signature intact (plain zip can break them).
ditto -c -k --sequesterRsrc --keepParent "$APP" dist/CryptoLab-macOS.zip
echo "Created dist/CryptoLab-macOS.zip (CryptoLab $VERSION)"
