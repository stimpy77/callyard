#!/usr/bin/env bash
set -euo pipefail

# Builds the non-production debug driver executable (`--features driver`) for automated
# AccessKit & Metal screenshot verification and writes its build-time provenance manifest
# (`callyard-companion.driver-manifest.json`) binding the compiled binary strictly to the
# exact source tree it was built from (`M9` / `M-5`).
#
# Never packaged into `CallyardCompanion.app` (which is built strictly by `bundle-app.sh`).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_SRC_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
VERSION_FILE="${APP_SRC_DIR}/VERSION"
[[ -s "${VERSION_FILE}" ]] || { echo "FAIL: missing ${VERSION_FILE}" >&2; exit 1; }
APP_VERSION="$(tr -d '[:space:]' < "${VERSION_FILE}")"
[[ -n "${APP_VERSION}" ]] || { echo "FAIL: empty ${VERSION_FILE}" >&2; exit 1; }

BUILD_JSON="$(mktemp "${TMPDIR:-/tmp}/callyard-companion-driver-build.XXXXXX.jsonl")"
trap 'rm -f "${BUILD_JSON}"' EXIT

LOCKED_ARGS=()
if [[ -f "${APP_SRC_DIR}/Cargo.lock" ]]; then
  LOCKED_ARGS=(--locked)
fi

echo "==> Building callyard-companion (${APP_VERSION}) debug driver binary (--features driver)..." >&2
(
  cd "${APP_SRC_DIR}"
  cargo build --features driver "${LOCKED_ARGS[@]}" --message-format=json > "${BUILD_JSON}"
)

RAW_DRIVER_BIN="$(python3 - "${BUILD_JSON}" <<'PY'
import json, sys

companion_bin = None
driver_enabled = False
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        if msg.get("reason") != "compiler-artifact":
            continue
        target = msg.get("target") or {}
        name = (target.get("name") or "").replace("_", "-")
        feats = set(msg.get("features") or [])
        if name == "callyard-companion" and "bin" in (target.get("kind") or []):
            exe = msg.get("executable")
            if exe:
                companion_bin = exe
                driver_enabled = "driver" in feats

if not companion_bin or not driver_enabled:
    sys.stderr.write("FAIL: Cargo compiler-artifact JSON did not confirm callyard-companion driver executable\n")
    sys.exit(1)
print(companion_bin)
PY
)"

[[ -x "${RAW_DRIVER_BIN}" ]] || { echo "FAIL: built driver executable missing: ${RAW_DRIVER_BIN}" >&2; exit 1; }

DRIVER_SHA="$(shasum -a 256 "${RAW_DRIVER_BIN}" | awk '{print $1}')"
MANIFEST_PATH="${RAW_DRIVER_BIN}.driver-manifest.json"

python3 - "${MANIFEST_PATH}" "${RAW_DRIVER_BIN}" "${APP_VERSION}" "${DRIVER_SHA}" "${BUILD_JSON}" "${APP_SRC_DIR}" <<'PY'
import hashlib, json, os, sys, time
from pathlib import Path

manifest_path, driver_bin, version, driver_sha, build_json_path, app_src_dir = sys.argv[1:]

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
            name = ((msg.get("target") or {}).get("name") or "").replace("_", "-")
            if name in ("callyard-companion", "gpui-kit"):
                artifact_features[name] = sorted(set(msg.get("features") or []))

manifest = {
    "built_by": "build-driver.sh",
    "version": version,
    "driver_bin_path": os.path.basename(driver_bin),
    "driver_bin_sha256": driver_sha,
    "companion_sources_sha256": sources_sha,
    "driver_artifact_features": artifact_features,
    "built_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
}

tmp_path = f"{manifest_path}.tmp.{os.getpid()}"
with open(tmp_path, "w", encoding="utf-8") as fh:
    json.dump(manifest, fh, indent=2, sort_keys=True)
    fh.write("\n")
os.chmod(tmp_path, 0o644)
os.replace(tmp_path, manifest_path)
PY

echo "Built debug driver: ${RAW_DRIVER_BIN} (version=${APP_VERSION} driver_sha=${DRIVER_SHA})"
