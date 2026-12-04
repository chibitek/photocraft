#!/usr/bin/env bash
# Build, sign and notarize the macOS release artifacts:
#
#   $DIST/chieos-photo-<version>-macos-<arch>.dmg          chieOS Photo.app on a drag-to-Applications DMG
#   $DIST/chieos-photo-cli-<version>-macos-<arch>.zip      the headless CLI
#
# Usage: packaging/macos/package.sh [--arch universal|aarch64|x86_64] [--skip-build]
#
# Author: Chibitek. Updated: 2026-12-04.
# Requires MACOS_SIGN_IDENTITY, CHIEOS_PHOTO_ICON (.icns), and the existing
# Atomic 1Password notarization access used by notarize.mjs.
# MACOS_KEYCHAIN optionally selects the signing keychain.
set -euo pipefail
# shellcheck source=../env.sh
. "$(dirname "${BASH_SOURCE[0]}")/../env.sh"
HERE="$ROOT/packaging/macos"

ARCH=universal
SKIP_BUILD=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch) ARCH="$2"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    -h | --help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
case "$ARCH" in
  universal) TARGETS=(aarch64-apple-darwin x86_64-apple-darwin) ;;
  aarch64) TARGETS=(aarch64-apple-darwin) ;;
  x86_64) TARGETS=(x86_64-apple-darwin) ;;
  *) echo "unknown --arch $ARCH" >&2; exit 2 ;;
esac

# Keep in sync with LSMinimumSystemVersion in Info.plist.in.
export MACOSX_DEPLOYMENT_TARGET=11.0
IDENTITY="${MACOS_SIGN_IDENTITY:--}"
SHORT_VERSION="${VERSION%%-*}"
DMG="$DIST/chieos-photo-$VERSION-macos-$ARCH.dmg"
CLI_ZIP="$DIST/chieos-photo-cli-$VERSION-macos-$ARCH.zip"

# Chibitek releases always require Developer ID and Apple notarization.
[[ "$IDENTITY" != "-" ]] || { echo 'Developer ID signing identity required.' >&2; exit 1; }
RELEASE_NOTES="$ROOT/docs/chieos-release-notes.md"
[[ -s "$RELEASE_NOTES" ]] || { echo 'Nonempty release notes required.' >&2; exit 1; }
: "${CHIEOS_PHOTO_ICON:?Path to the approved chieOS Photo .icns icon required}"
[[ -s "$CHIEOS_PHOTO_ICON" ]] || { echo 'Approved icon is missing.' >&2; exit 1; }

# ---- build -------------------------------------------------------------------------------------
if [[ "$SKIP_BUILD" = 0 ]]; then
  args=()
  for t in "${TARGETS[@]}"; do args+=(--target "$t"); done
  (cd "$ROOT" && cargo build --release --locked -p photocraft -p photocraft-cli --features heif "${args[@]}")
fi

[[ ! -e "$DMG" && ! -e "$CLI_ZIP" ]] || { echo "Release artifact already exists; choose a new DIST." >&2; exit 1; }
mkdir -p "$CARGO_TARGET_DIR"
WORK="$(mktemp -d "$CARGO_TARGET_DIR/chieos-photo-package.XXXXXX")"
APP="$WORK/chieOS Photo.app"
mkdir -p "$WORK/bin"
for bin in photocraft photocraft-cli chieos-photo; do
  inputs=()
  for t in "${TARGETS[@]}"; do inputs+=("$CARGO_TARGET_DIR/$t/release/$bin"); done
  lipo -create -output "$WORK/bin/$bin" "${inputs[@]}"
  lipo -info "$WORK/bin/$bin"
done

# ---- signing helpers ---------------------------------------------------------------------------
sign() {
  # Hardened runtime + secure timestamp for a real identity; ad-hoc can't be timestamped.
  local ts=(--timestamp)
  [[ "$IDENTITY" = "-" ]] && ts=(--timestamp=none)
  local kc=()
  [[ -n "${MACOS_KEYCHAIN:-}" ]] && kc=(--keychain "$MACOS_KEYCHAIN")
  codesign --force --sign "$IDENTITY" ${kc[@]+"${kc[@]}"} "${ts[@]}" "$@"
}

notarize() {
  node "$HERE/notarize.mjs" "$1"
}

# ---- chieOS Photo.app ----------------------------------------------------------------------------
echo "==> assembling $APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
# Executable and icon carry the display name (CFBundleExecutable / CFBundleIconFile).
cp "$WORK/bin/photocraft" "$APP/Contents/MacOS/chieOS Photo"
cp "$CHIEOS_PHOTO_ICON" "$APP/Contents/Resources/chieOS Photo.icns"
cp "$RELEASE_NOTES" "$APP/Contents/Resources/Release Notes.md"
# Notices for the bundled font fallback, included before the bundle is signed.
cp "$ROOT/NOTICE" "$ROOT/ATTRIBUTION.md" "$APP/Contents/Resources/"
# Licences of the embedded craft-fonts fonts (only when built with CRAFT_FONTS_DIR).
if [[ -n "${CRAFT_FONTS_DIR:-}" ]]; then
  mkdir -p "$APP/Contents/Resources/Licenses"
  copy_font_licences "$APP/Contents/Resources/Licenses"
fi
sed -e "s/@VERSION@/$VERSION/g" -e "s/@SHORT_VERSION@/$SHORT_VERSION/g" \
  -e "s/@BUILD_SHA@/${PHOTOCRAFT_BUILD_SHA:-unknown}/g" \
  "$HERE/Info.plist.in" >"$APP/Contents/Info.plist"
plutil -lint "$APP/Contents/Info.plist"
printf 'APPL????' >"$APP/Contents/PkgInfo"

# Sign inside-out: nested code first, then the bundle itself (no --deep on the final signature).
# Today the only nested code is the main executable; frameworks/helpers would be signed here too.
sign --options runtime --entitlements "$HERE/entitlements.plist" "$APP/Contents/MacOS/chieOS Photo"
sign --options runtime --entitlements "$HERE/entitlements.plist" "$APP"
codesign --verify --strict --deep --verbose=2 "$APP"

notarize "$APP"

# ---- DMG ---------------------------------------------------------------------------------------
echo "==> building $DMG"
STAGE="$WORK/dmg"
mkdir -p "$STAGE"
ditto "$APP" "$STAGE/chieOS Photo.app"
ln -s /Applications "$STAGE/Applications"
# Include the release notes beside the application.
cp "$RELEASE_NOTES" "$STAGE/Release Notes.md"
rm -f "$DMG"
# The staged copy must still pass deep strict verification before it goes into the image.
codesign --verify --strict --deep --verbose=2 "$STAGE/chieOS Photo.app"
# `create -srcfolder` copies files as they are. Do not use `makehybrid -hfs`: it stamps Finder
# information on every file, which breaks the app's strict signature check inside the DMG.
# `create` can fail transiently with "Resource busy", so it is retried.
for attempt in 1 2 3; do
  hdiutil create -volname "chieOS Photo" -fs HFS+ -format UDZO -imagekey zlib-level=9 \
    -srcfolder "$STAGE" -ov -o "$DMG" && break
  [[ "$attempt" = 3 ]] && { echo "error: hdiutil create failed" >&2; exit 1; }
  sleep 5
done
sign "$DMG"
codesign --verify --strict --verbose=2 "$DMG"
notarize "$DMG"

# ---- CLI ---------------------------------------------------------------------------------------
echo "==> building $CLI_ZIP"
CLI_DIR="$WORK/photocraft-cli-$VERSION-macos-$ARCH"
mkdir -p "$CLI_DIR"
cp "$WORK/bin/photocraft-cli" "$WORK/bin/chieos-photo" "$CLI_DIR/"
copy_docs "$CLI_DIR"
cp "$RELEASE_NOTES" "$CLI_DIR/Release Notes.md"
# Same Developer ID and hardened runtime as the app, with an explicit reverse-DNS identifier
# (codesign would otherwise use the bare file name).
for cli in photocraft-cli chieos-photo; do
  sign --options runtime --identifier com.chibitek.chieos.photo.cli "$CLI_DIR/$cli"
  codesign --verify --strict --verbose=2 "$CLI_DIR/$cli"
done
rm -f "$CLI_ZIP"
ditto -c -k --keepParent "$CLI_DIR" "$CLI_ZIP"
# notarytool accepts a zip of the bare binary. A bare Mach-O can't carry a stapled ticket, so
# Gatekeeper looks the notarization up online when a quarantined copy first runs.
notarize "$CLI_ZIP"

"$WORK/bin/photocraft-cli" --version
"$WORK/bin/chieos-photo" --version
echo "==> done (check the artifacts as shipped with packaging/macos/verify.sh --arch $ARCH)"
ls -lh "$DMG" "$CLI_ZIP"
