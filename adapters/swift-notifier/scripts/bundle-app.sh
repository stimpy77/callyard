#!/usr/bin/env bash
set -euo pipefail

# Builds and assembles ad-hoc signed `CallyardNotifier.app` at a durable non-/tmp location
# (zero restricted entitlements per ADR-0011). Stages and verifies the replacement bundle
# BEFORE replacing an existing installation and refuses symlinks or unrelated `.app` bundles (`R4-H3`).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
DEST_APP="${1:-$HOME/.local/share/callyard/CallyardNotifier.app}"
EXPECTED_BUNDLE_ID="dev.callyard.notifier"

# Reject symlinks at destination AND lexical `..` segments (`R2-L6`, `R4-H3`).
if [[ -L "$DEST_APP" ]]; then
  echo "FAIL: refusing symlink destination path ($DEST_APP)" >&2
  exit 2
fi
case "$DEST_APP" in
  ..|../*|*/..|*/../*)
    echo "FAIL: refusing destination path containing '..' traversal ($DEST_APP)" >&2
    exit 2
    ;;
esac

RESOLVED_DEST="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$DEST_APP")"

for CAND in "$DEST_APP" "$RESOLVED_DEST"; do
  case "$CAND" in
    *.app) ;;
    *)
      echo "FAIL: destination path must resolve to a *.app bundle ($CAND)" >&2
      exit 2
      ;;
  esac
  case "$CAND" in
    /tmp|/tmp/*|/private/tmp|/private/tmp/*|/var/tmp|/var/tmp/*|/private/var/tmp|/private/var/tmp/*|/var/folders/*/T|/var/folders/*/T/*|/private/var/folders/*/T|/private/var/folders/*/T/*)
      echo "FAIL: refusing to install CallyardNotifier.app under a temporary directory ($CAND) per ADR-0011" >&2
      exit 2
      ;;
  esac
done

# If destination already exists, refuse to touch any unrelated application bundle (`R4-H3`).
if [[ -e "$RESOLVED_DEST" ]]; then
  if [[ ! -d "$RESOLVED_DEST" ]]; then
    echo "FAIL: destination exists and is not a directory ($RESOLVED_DEST)" >&2
    exit 2
  fi
  EXISTING_PLIST="$RESOLVED_DEST/Contents/Info.plist"
  if [[ ! -f "$EXISTING_PLIST" ]]; then
    echo "FAIL: refusing to replace existing path without Contents/Info.plist ($RESOLVED_DEST)" >&2
    exit 2
  fi
  EXISTING_ID="$(python3 -c 'import plistlib, sys
with open(sys.argv[1], "rb") as fh:
    print(plistlib.load(fh).get("CFBundleIdentifier", ""))' "$EXISTING_PLIST" 2>/dev/null || true)"
  if [[ "$EXISTING_ID" != "$EXPECTED_BUNDLE_ID" ]]; then
    echo "FAIL: refusing to replace unrelated app bundle (CFBundleIdentifier='$EXISTING_ID', expected '$EXPECTED_BUNDLE_ID')" >&2
    exit 2
  fi
fi

VERSION_FILE="$PKG_DIR/VERSION"
if [[ ! -f "$VERSION_FILE" ]]; then
  echo "FAIL: missing notifier VERSION file at $VERSION_FILE" >&2
  exit 1
fi
NOTIFIER_VERSION="$(tr -d '[:space:]' < "$VERSION_FILE")"
if [[ -z "$NOTIFIER_VERSION" ]]; then
  echo "FAIL: empty notifier VERSION file at $VERSION_FILE" >&2
  exit 1
fi

(cd "$PKG_DIR" && swift build -c release)
BIN_PATH="$PKG_DIR/.build/release/CallyardNotifier"
if [[ ! -x "$BIN_PATH" ]]; then
  echo "FAIL: built executable missing at $BIN_PATH" >&2
  exit 1
fi
RAW_RELEASE_SHA="$(shasum -a 256 "$BIN_PATH" | awk '{print $1}')"

PARENT_DIR="$(dirname "$RESOLVED_DEST")"
mkdir -p "$PARENT_DIR"
STAGING_APP="${RESOLVED_DEST}.staging.$$"
BACKUP_APP="${RESOLVED_DEST}.prev.$$"
MANIFEST_PATH="${RESOLVED_DEST}.manifest.json"
STAGING_MANIFEST="${MANIFEST_PATH}.staging.$$"
cleanup_staging() {
  rm -rf "$STAGING_APP" "$STAGING_MANIFEST"
}
trap cleanup_staging EXIT

rm -rf "$STAGING_APP" "$STAGING_MANIFEST"
mkdir -p "$STAGING_APP/Contents/MacOS" "$STAGING_APP/Contents/Resources"
cp "$BIN_PATH" "$STAGING_APP/Contents/MacOS/CallyardNotifier"
chmod 0755 "$STAGING_APP/Contents/MacOS/CallyardNotifier"
python3 - "$PKG_DIR/Resources/Info.plist.template" "$STAGING_APP/Contents/Info.plist" "$NOTIFIER_VERSION" <<'PY'
import sys
from pathlib import Path
src, dst, ver = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
text = src.read_text(encoding="utf-8").replace("__CALLYARD_NOTIFIER_VERSION__", ver)
dst.write_text(text, encoding="utf-8")
PY
codesign --force --sign - "$STAGING_APP"
codesign --verify --deep --strict "$STAGING_APP"

SIGNED_INSTALLED_SHA="$(shasum -a 256 "$STAGING_APP/Contents/MacOS/CallyardNotifier" | awk '{print $1}')"
ENTITLEMENTS_BYTES="$(codesign -d --entitlements :- "$STAGING_APP" 2>/dev/null | wc -c | tr -d '[:space:]')"

python3 - "$STAGING_MANIFEST" "$NOTIFIER_VERSION" "$EXPECTED_BUNDLE_ID" "$RAW_RELEASE_SHA" "$SIGNED_INSTALLED_SHA" "$ENTITLEMENTS_BYTES" <<'PY'
import json, sys
from datetime import datetime, timezone
from pathlib import Path
dst, ver, bid, raw_sha, signed_sha, ent_bytes = sys.argv[1:7]
doc = {
    "version": ver,
    "bundle_identifier": bid,
    "raw_release_bin_sha256": raw_sha,
    "signed_installed_bin_sha256": signed_sha,
    "entitlements_bytes": int(ent_bytes),
    "built_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
Path(dst).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY

# Atomic staged swap: only remove previous installation AFTER new signed bundle is in place (`R4-H3`).
if [[ -e "$RESOLVED_DEST" ]]; then
  mv "$RESOLVED_DEST" "$BACKUP_APP"
  if mv "$STAGING_APP" "$RESOLVED_DEST"; then
    rm -rf "$BACKUP_APP"
  else
    mv "$BACKUP_APP" "$RESOLVED_DEST" || true
    echo "FAIL: failed swapping staged bundle into $RESOLVED_DEST" >&2
    exit 1
  fi
else
  mv "$STAGING_APP" "$RESOLVED_DEST"
fi
mv "$STAGING_MANIFEST" "$MANIFEST_PATH"

codesign --verify --deep --strict "$RESOLVED_DEST"
echo "Assembled and ad-hoc signed: $RESOLVED_DEST (version=$NOTIFIER_VERSION raw=$RAW_RELEASE_SHA signed=$SIGNED_INSTALLED_SHA)"
