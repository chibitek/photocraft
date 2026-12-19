#!/usr/bin/env bash
# Check the macOS release artifacts exactly as users download them:
#
#   $DIST/chieos-photo-<version>-macos-<arch>.dmg       signed, notarized, ticket stapled
#   $DIST/chieos-photo-cli-<version>-macos-<arch>.zip   unpacked here; the binary inside must be
#                                                    Developer ID signed with the hardened runtime,
#                                                    timestamped and notarized
#
# Usage: packaging/macos/verify.sh [--arch universal|aarch64|x86_64]
#
# Author: Chibitek. Updated: 2026-12-04.
# All release checks are strict. Developer ID, notarization and stapling are mandatory.
# Requires MACOS_SIGN_IDENTITY; no notarization credentials are read by verification.
#
# A bare Mach-O can't carry a stapled notarization ticket (only .app, .dmg and .pkg can), so for the
# CLI Gatekeeper looks the ticket up online the first time a quarantined copy runs. `spctl --assess
# --type install` does that same online lookup here, which is how this script proves the CLI was
# notarized.
set -euo pipefail
# shellcheck source=../env.sh
. "$(dirname "${BASH_SOURCE[0]}")/../env.sh"

ARCH=universal
while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch) ARCH="$2"; shift 2 ;;
    -h | --help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
case "$ARCH" in
  universal) WANT_ARCHS="x86_64 arm64" ;;
  aarch64) WANT_ARCHS="arm64" ;;
  x86_64) WANT_ARCHS="x86_64" ;;
  *) echo "unknown --arch $ARCH" >&2; exit 2 ;;
esac

DMG="$DIST/chieos-photo-$VERSION-macos-$ARCH.dmg"
CLI_ZIP="$DIST/chieos-photo-cli-$VERSION-macos-$ARCH.zip"
IDENTITY="${MACOS_SIGN_IDENTITY:--}"
STRICT=1
[[ "$IDENTITY" != "-" ]] || { echo 'Developer ID signing identity required.' >&2; exit 1; }

FAILED=0
fail() {
  if [[ "$STRICT" = 1 ]]; then
    echo "error: $*" >&2
    FAILED=1
  else
    warn "$* (expected without signing secrets)"
  fi
}

# spctl's online ticket lookup can lag a few seconds behind notarytool's "Accepted".
assess() {
  local out attempt tries=1
  [[ "$STRICT" = 1 ]] && tries=5
  for attempt in $(seq "$tries"); do
    if out="$(spctl "$@" 2>&1)"; then
      printf '%s\n' "$out"
      return 0
    fi
    [[ "$attempt" = "$tries" ]] || sleep 10
  done
  printf '%s\n' "$out"
  return 1
}

# `stapler validate` asks Apple's CloudKit service too, which sometimes drops the connection
# (error 68) though the ticket is there.
validate_staple() {
  local target="$1" attempt
  for attempt in 1 2 3 4 5; do
    xcrun stapler validate "$target" && return 0
    [[ "$attempt" = 5 ]] || sleep $((attempt * 20))
  done
  return 1
}

for f in "$DMG" "$CLI_ZIP"; do
  if [[ ! -f "$f" ]]; then
    echo "error: missing $f" >&2
    exit 1
  fi
done

WORK="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/photocraft-verify.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# ---- CLI zip -----------------------------------------------------------------------------------
echo "==> $(basename "$CLI_ZIP")"
ditto -x -k "$CLI_ZIP" "$WORK/cli"
# Both names ship: chieos-photo, and photocraft-cli as the compatibility alias.
for name in photocraft-cli chieos-photo; do
  CLI="$WORK/cli/photocraft-cli-$VERSION-macos-$ARCH/$name"
  if [[ ! -x "$CLI" ]]; then
    echo "error: $(basename "$CLI_ZIP") has no executable photocraft-cli-$VERSION-macos-$ARCH/$name" >&2
    exit 1
  fi

  archs="$(lipo -archs "$CLI")"
  for a in $WANT_ARCHS; do
    case " $archs " in
      *" $a "*) ;;
      *) echo "error: $name lacks $a (has: $archs)" >&2; exit 1 ;;
    esac
  done

  # Integrity first: this must hold even for ad-hoc builds.
  codesign --verify --strict --verbose=2 "$CLI"
  details="$(codesign -d --verbose=2 "$CLI" 2>&1)"
  printf '%s\n' "$details" | grep -E '^(Identifier|Format|CodeDirectory|Authority|Timestamp|TeamIdentifier)[= ]' || true

  printf '%s\n' "$details" | grep -Eq '^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*runtime' \
    || fail "$name is not signed with the hardened runtime"
  printf '%s\n' "$details" | grep -q '^Authority=Developer ID Application:' \
    || fail "$name is not signed with a Developer ID Application identity"
  printf '%s\n' "$details" | grep -q '^Timestamp=' \
    || fail "$name signature has no secure timestamp"
  if [[ -n "${APPLE_TEAM_ID:-}" ]]; then
    printf '%s\n' "$details" | grep -qx "TeamIdentifier=$APPLE_TEAM_ID" \
      || fail "$name is signed by a different team"
  fi
  if gk="$(assess --assess --type install -vv "$CLI")"; then
    printf '%s\n' "$gk"
    printf '%s\n' "$gk" | grep -q 'source=Notarized Developer ID' \
      || fail "Gatekeeper accepts $name but not as notarized"
  else
    printf '%s\n' "$gk"
    fail "Gatekeeper rejects $name (not notarized?)"
  fi
  "$CLI" --version
done

# ---- DMG ---------------------------------------------------------------------------------------
echo "==> $(basename "$DMG")"
codesign --verify --strict --verbose=2 "$DMG"
# The app as shipped inside the image: deep strict signature (no Finder information or other
# metadata on bundle files), and Gatekeeper and the ticket when signing is required.
MOUNT="$WORK/mnt"
mkdir -p "$MOUNT"
if hdiutil attach -nobrowse -readonly -noautoopen -mountpoint "$MOUNT" "$DMG" >/dev/null; then
  INNER="$MOUNT/chieOS Photo.app"
  if [[ -d "$INNER" ]]; then
    codesign --verify --strict --deep --verbose=2 "$INNER" \
      || fail "the app inside the DMG fails deep strict signature verification"
    if [[ "$STRICT" = 1 ]]; then
      assess --assess --type execute -vv "$INNER" || fail "Gatekeeper rejects the app inside the DMG"
    fi
  else
    fail "the DMG has no chieOS Photo.app"
  fi
  hdiutil detach "$MOUNT" >/dev/null || hdiutil detach -force "$MOUNT" >/dev/null || true
else
  fail "could not mount the DMG to check the app inside it"
fi
if [[ "$STRICT" = 1 ]]; then
  validate_staple "$DMG" || fail "no notarization ticket stapled to the DMG"
  assess --assess --type open --context context:primary-signature -vv "$DMG" \
    || fail "Gatekeeper rejects the DMG"
fi

if [[ "$FAILED" != 0 ]]; then
  echo "error: macOS artifacts failed verification" >&2
  exit 1
fi

if [[ "$STRICT" = 1 ]]; then
  result="signed (Developer ID, hardened runtime), notarized; DMG stapled"
else
  result="signature intact; Developer ID and notarization not required (no signing secrets)"
fi
echo "==> verified: $result"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo "- macOS \`$(basename "$DMG")\`, \`$(basename "$CLI_ZIP")\`: $result"
  } >>"$GITHUB_STEP_SUMMARY"
fi
