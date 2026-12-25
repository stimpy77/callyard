#!/usr/bin/env bash
set -euo pipefail

# Builds, verifies feature isolation (via Cargo compiler-artifact JSON), packages,
# and signs CallyardCompanion.app outside /tmp (`ADR-0012`).
#
# Signing policy:
# - If CALLYARD_CODESIGN_IDENTITY is set, signs strictly with that identity and
#   FAILS LOUDLY (never silently falling back to ad-hoc!).
# - Otherwise signs ad-hoc (`-`) with hardened runtime (`--options runtime` unless
#   CALLYARD_DISABLE_HARDENED_RUNTIME=1 is explicitly passed during spike diagnostics).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_SRC_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
VERSION_FILE="${APP_SRC_DIR}/VERSION"
[[ -s "${VERSION_FILE}" ]] || { echo "FAIL: missing ${VERSION_FILE}" >&2; exit 1; }
APP_VERSION="$(tr -d '[:space:]' < "${VERSION_FILE}")"
[[ -n "${APP_VERSION}" ]] || { echo "FAIL: empty ${VERSION_FILE}" >&2; exit 1; }

INSTALL_ROOT="${1:-${HOME}/.local/share/callyard}"
if [[ "${INSTALL_ROOT}" == /tmp* || "${INSTALL_ROOT}" == /private/tmp* || "${INSTALL_ROOT}" == /var/folders* || "${INSTALL_ROOT}" == /private/var/folders* ]]; then
  echo "FAIL: refusing to install CallyardCompanion.app under temporary path: ${INSTALL_ROOT}" >&2
  exit 1
fi
mkdir -p "${INSTALL_ROOT}"
INSTALL_ROOT_REAL="$(cd "${INSTALL_ROOT}" && pwd -P)"
if [[ "${INSTALL_ROOT_REAL}" == /tmp* || "${INSTALL_ROOT_REAL}" == /private/tmp* || "${INSTALL_ROOT_REAL}" == /var/folders* || "${INSTALL_ROOT_REAL}" == /private/var/folders* ]]; then
  echo "FAIL: resolved install root is under temporary path: ${INSTALL_ROOT_REAL}" >&2
  exit 1
fi

APP_BUNDLE="${INSTALL_ROOT_REAL}/CallyardCompanion.app"
MANIFEST_PATH="${INSTALL_ROOT_REAL}/CallyardCompanion.app.manifest.json"
BUILD_JSON="$(mktemp "${INSTALL_ROOT_REAL}/.callyard-companion-build.XXXXXX.jsonl")"
trap 'rm -f "${BUILD_JSON}"' EXIT

LOCKED_ARGS=()
if [[ -f "${APP_SRC_DIR}/Cargo.lock" ]]; then
  LOCKED_ARGS=(--locked)
fi

echo "==> Building callyard-companion (${APP_VERSION}) release binary..." >&2
(
  cd "${APP_SRC_DIR}"
  cargo build --release "${LOCKED_ARGS[@]}" --message-format=json > "${BUILD_JSON}"
)

# Strictly verify from Cargo's own compiler-artifact JSON records that NEITHER
# `callyard-companion` NOR `gpui-kit` compiled `driver`, `driver-in-release`, or `test-support`.
RAW_BIN="$(python3 - "${BUILD_JSON}" <<'PY'
import json, sys

forbidden = {"driver", "driver-in-release", "test-support"}
companion_bin = None
observed = {}

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        if msg.get("reason") != "compiler-artifact":
            continue
        target = msg.get("target") or {}
        name = target.get("name") or ""
        norm_name = name.replace("_", "-")
        feats = sorted(set(msg.get("features") or []))
        if norm_name in ("callyard-companion", "gpui-kit", "gpui-base", "gpui-component", "gpui"):
            bad = sorted(set(feats) & forbidden)
            if bad:
                sys.stderr.write(
                    f"FAIL: release build artifact '{norm_name}' enabled forbidden features: {bad}\n"
                )
                sys.exit(1)
            observed[norm_name] = feats
        if norm_name == "callyard-companion" and "bin" in (target.get("kind") or []):
            exe = msg.get("executable")
            if exe:
                companion_bin = exe

if not companion_bin:
    sys.stderr.write("FAIL: Cargo compiler-artifact JSON did not report callyard-companion executable\n")
    sys.exit(1)
print(companion_bin)
PY
)"

[[ -x "${RAW_BIN}" ]] || { echo "FAIL: built executable missing: ${RAW_BIN}" >&2; exit 1; }

STAGE_BUNDLE="${INSTALL_ROOT_REAL}/CallyardCompanion.app.staging.$$"
rm -rf "${STAGE_BUNDLE}"
mkdir -p "${STAGE_BUNDLE}/Contents/MacOS" "${STAGE_BUNDLE}/Contents/Resources"
cp "${RAW_BIN}" "${STAGE_BUNDLE}/Contents/MacOS/callyard-companion"
chmod 755 "${STAGE_BUNDLE}/Contents/MacOS/callyard-companion"
sed "s/__CALLYARD_COMPANION_VERSION__/${APP_VERSION}/g" \
  "${APP_SRC_DIR}/Resources/Info.plist.template" \
  > "${STAGE_BUNDLE}/Contents/Info.plist"
chmod 644 "${STAGE_BUNDLE}/Contents/Info.plist"

SIGN_IDENTITY="${CALLYARD_CODESIGN_IDENTITY:-}"
SIGN_POLICY="adhoc"
SIGN_ARGS=(--force --deep --sign -)
if [[ -n "${SIGN_IDENTITY}" ]]; then
  SIGN_POLICY="certificate"
  SIGN_ARGS=(--force --deep --sign "${SIGN_IDENTITY}")
fi
HARDENED_RUNTIME="true"
if [[ "${CALLYARD_DISABLE_HARDENED_RUNTIME:-0}" == "1" ]]; then
  HARDENED_RUNTIME="false"
else
  SIGN_ARGS+=(--options runtime)
fi

echo "==> Signing CallyardCompanion.app (policy=${SIGN_POLICY}, hardened_runtime=${HARDENED_RUNTIME})..." >&2
if ! codesign "${SIGN_ARGS[@]}" "${STAGE_BUNDLE}"; then
  rm -rf "${STAGE_BUNDLE}"
  echo "FAIL: codesign failed for policy=${SIGN_POLICY} (refusing silent fallback)" >&2
  exit 1
fi
codesign --verify --deep --strict "${STAGE_BUNDLE}"

# Verify zero restricted entitlements (fail loudly if codesign itself exits non-zero, `M12`).
ENTITLEMENTS_OUT="$(codesign -d --entitlements - "${STAGE_BUNDLE}" 2>/dev/null)" || {
  rm -rf "${STAGE_BUNDLE}"
  echo "FAIL: codesign -d --entitlements failed for ${STAGE_BUNDLE}" >&2
  exit 1
}
if [[ -n "${ENTITLEMENTS_OUT}" ]]; then
  rm -rf "${STAGE_BUNDLE}"
  echo "FAIL: CallyardCompanion.app must have zero entitlements, got: ${ENTITLEMENTS_OUT}" >&2
  exit 1
fi

BACKUP_BUNDLE="${INSTALL_ROOT_REAL}/CallyardCompanion.app.prev.$$"
rm -rf "${BACKUP_BUNDLE}"
if [[ -d "${APP_BUNDLE}" ]]; then
  mv "${APP_BUNDLE}" "${BACKUP_BUNDLE}"
fi
mv "${STAGE_BUNDLE}" "${APP_BUNDLE}"
rm -rf "${BACKUP_BUNDLE}"

codesign --verify --deep --strict "${APP_BUNDLE}"

RAW_SHA="$(shasum -a 256 "${RAW_BIN}" | awk '{print $1}')"
SIGNED_BIN="${APP_BUNDLE}/Contents/MacOS/callyard-companion"
SIGNED_SHA="$(shasum -a 256 "${SIGNED_BIN}" | awk '{print $1}')"
CS_INFO="$(codesign -dvvv "${APP_BUNDLE}" 2>&1 || true)"
CDHASH="$(printf '%s\n' "${CS_INFO}" | awk -F= '/^CDHash=/{print $2; exit}')"
SIGNING_ID="$(printf '%s\n' "${CS_INFO}" | awk -F= '/^Identifier=/{print $2; exit}')"

python3 - "${MANIFEST_PATH}" "${APP_BUNDLE}" "${APP_VERSION}" "${RAW_SHA}" "${SIGNED_SHA}" "${SIGN_POLICY}" "${HARDENED_RUNTIME}" "${CDHASH}" "${SIGNING_ID}" "${BUILD_JSON}" "${APP_SRC_DIR}" <<'PY'
import hashlib, json, os, sys, time
from pathlib import Path

(
    manifest_path,
    app_bundle,
    version,
    raw_sha,
    signed_sha,
    sign_policy,
    hardened_runtime,
    cdhash,
    signing_id,
    build_json_path,
    app_src_dir,
) = sys.argv[1:]

def compute_companion_sources_sha256(comp_dir: Path) -> str:
    h = hashlib.sha256()
    repo_root = comp_dir.parent.parent
    entries: list[tuple[str, Path]] = []
    for rel in ("Cargo.toml", "Cargo.lock", "VERSION", "scripts/bundle-app.sh", "scripts/build-driver.sh"):
        p = comp_dir / rel
        if p.is_file():
            entries.append((f"companion/{rel}", p))
    for sub in ("src", "Resources"):
        d = comp_dir / sub
        if d.is_dir():
            for p in sorted(d.rglob("*")):
                if p.is_file() and not p.name.startswith("."):
                    entries.append((f"companion/{p.relative_to(comp_dir).as_posix()}", p))
    # Include path-dep crate `crates/callyard-protocol` so protocol edits invalidate bundle (`R2-Medium4`).
    proto_dir = repo_root / "crates" / "callyard-protocol"
    if (proto_dir / "Cargo.toml").is_file():
        entries.append(("callyard-protocol/Cargo.toml", proto_dir / "Cargo.toml"))
    if (proto_dir / "src").is_dir():
        for p in sorted((proto_dir / "src").rglob("*")):
            if p.is_file() and not p.name.startswith("."):
                entries.append((f"callyard-protocol/{p.relative_to(proto_dir).as_posix()}", p))
    entries = sorted(set(entries), key=lambda kv: kv[0])
    for rel, p in entries:
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(p.read_bytes())
        h.update(b"\x00")
    return h.hexdigest()

sources_sha = compute_companion_sources_sha256(Path(app_src_dir))

artifact_features = {}
with open(build_json_path, "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        if msg.get("reason") == "compiler-artifact":
            name = (msg.get("target") or {}).get("name") or ""
            norm_name = name.replace("_", "-")
            if norm_name in ("callyard-companion", "gpui-kit", "gpui-base", "gpui-component", "gpui"):
                artifact_features[norm_name] = sorted(set(msg.get("features") or []))

manifest = {
    "bundle_path": app_bundle,
    "bundle_identifier": signing_id,
    "version": version,
    "companion_sources_sha256": sources_sha,
    "raw_release_bin_sha256": raw_sha,
    "signed_installed_bin_sha256": signed_sha,
    "signing_policy": sign_policy,
    "hardened_runtime": hardened_runtime == "true",
    "cdhash": cdhash,
    "entitlement_bytes": 0,
    "release_artifact_features": artifact_features,
    "built_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
}

tmp_path = f"{manifest_path}.tmp.{os.getpid()}"
with open(tmp_path, "w", encoding="utf-8") as fh:
    json.dump(manifest, fh, indent=2, sort_keys=True)
    fh.write("\n")
os.chmod(tmp_path, 0o644)
os.replace(tmp_path, manifest_path)
PY

echo "Assembled & signed: ${APP_BUNDLE} (version=${APP_VERSION} policy=${SIGN_POLICY} hardened=${HARDENED_RUNTIME} cdhash=${CDHASH} raw=${RAW_SHA} signed=${SIGNED_SHA})"
