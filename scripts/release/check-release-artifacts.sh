#!/usr/bin/env bash
# Build and locally verify SqlWard release artifacts (Python wheel/sdist, @sqlward/sdk tarball, SBOM, SHA256SUMS).
# Never uploads to any registry.
set -Eeuo pipefail

OUT="${1:?usage: check-release-artifacts.sh ABSOLUTE_OUT_DIR}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mkdir -p "$OUT/python" "$OUT/npm"
OUT="$(cd "$OUT" && pwd)"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

export PIP_DISABLE_PIP_VERSION_CHECK=1
export npm_config_userconfig=/dev/null
export npm_config_globalconfig="$WORK/npm-global"
export npm_config_registry=https://registry.npmjs.org
export npm_config_cache="$WORK/npm-cache"

echo "== 1. Build Python sdist & wheel (sqlward) =="
cp -R "$ROOT/engine" "$WORK/engine"
rm -rf "$WORK/engine"/*.egg-info "$WORK/engine/build" "$WORK/engine/dist"
uv --no-config build --native-tls --no-cache --sdist --wheel --out-dir "$OUT/python" "$WORK/engine"

echo "== 2. Verify Python wheel metadata & clean import =="
python3 -m venv "$WORK/venv"
uv --no-config pip install --native-tls --no-cache --index-url https://pypi.org/simple \
  --python "$WORK/venv/bin/python" --no-deps -r "$WORK/engine/requirements.lock"
uv --no-config pip install --no-cache --no-index --no-deps --python "$WORK/venv/bin/python" "$OUT/python/"*.whl
"$WORK/venv/bin/python" -m pip check
"$WORK/venv/bin/python" - <<'PY'
import importlib.metadata as md, sqlward, lineagekit, lineage_agent
meta = md.metadata("sqlward")
assert meta["Name"] == "sqlward", meta["Name"]
assert meta["License-Expression"] == "Apache-2.0" or "Apache-2.0" in str(meta), meta
assert sqlward.parse_column_lineage is lineage_agent.parse_column_lineage
assert lineagekit.parse_column_lineage is lineage_agent.parse_column_lineage
print("WHEEL_METADATA_OK:", meta["Name"], meta["Version"], meta["License-Expression"])
PY
"$WORK/venv/bin/sqlward" contract >/dev/null

echo "== 3. Build, test & pack @sqlward/sdk tarball =="
mkdir -p "$WORK/sdk-root/sdk-ts"
cp -R "$ROOT/engine/sdk-ts/." "$WORK/sdk-root/sdk-ts/"
cp -R "$ROOT/engine/contracts" "$WORK/sdk-root/contracts"
(
  cd "$WORK/sdk-root/sdk-ts"
  npm ci --no-audit --no-fund
  npm run type-check
  npm run build
  npm test
  npm pack --pack-destination "$OUT/npm"
)

echo "== 4. Generate CycloneDX 1.5 SBOM & SHA256SUMS.txt =="
COMMIT="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo 'RELEASE')"
node "$ROOT/scripts/release/audit-public-release.mjs" \
  --root "$ROOT" \
  --commit "$COMMIT" \
  --out "$OUT/audit.json" \
  --sbom "$OUT/source-sbom.cdx.json"

(
  cd "$OUT"
  python3 - <<'PY'
import hashlib, pathlib
files = sorted(
    p for p in pathlib.Path(".").rglob("*")
    if p.is_file() and p.name in ("source-sbom.cdx.json",) or p.suffix in (".whl", ".gz", ".tgz")
)
lines = []
for p in files:
    h = hashlib.sha256(p.read_bytes()).hexdigest()
    lines.append(f"{h}  {p.as_posix()}")
pathlib.Path("SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
print("\n".join(lines))
PY
)
echo "RELEASE_ARTIFACTS_VERIFIED: $OUT"
