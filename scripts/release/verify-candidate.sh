#!/usr/bin/env bash
# Build and verify a LineageKit public candidate from source.
#
# Usage: scripts/release/verify-candidate.sh ABSOLUTE_EVIDENCE_DIR [SOURCE_ROOT]
#
# Requires: Python 3.11+ (3.12.8 verified), Node 20+ (24.18.0 verified), npm, uv.
# The script never publishes anything and never changes package metadata.
set -Eeuo pipefail

out="${1:?usage: verify-candidate.sh ABSOLUTE_EVIDENCE_DIR [SOURCE_ROOT]}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
root="$(cd "${2:-$(dirname "${BASH_SOURCE[0]}")/../..}" && pwd)"
log="$out/verify.log"
: > "$log"

step() {
  printf '== %s ==\n' "$1" | tee -a "$log"
}

run() {
  "$@" 2>&1 | tee -a "$log"
}

python_bin="${PYTHON:-python3}"
node_bin="${NODE:-node}"
npm_bin="${NPM:-npm}"
uv_bin="${UV:-uv}"
workspace="$(mktemp -d)"
trap 'rm -rf "$workspace"' EXIT

unset PYTHONDONTWRITEBYTECODE || true
export PYTHONPYCACHEPREFIX="$workspace/pycache"
export PIP_DISABLE_PIP_VERSION_CHECK=1
export npm_config_userconfig=/dev/null npm_config_globalconfig="$workspace/npm-global"
export npm_config_registry=https://registry.npmjs.org npm_config_cache="$workspace/npm-cache"

step "toolchain"
run "$python_bin" --version
run "$node_bin" --version
run "$npm_bin" --version
run "$uv_bin" --version

step "wheel build from source"
"$python_bin" -m venv "$workspace/venv"
python="$workspace/venv/bin/python"
build_engine="$root/engine"
if [[ -n "${VERIFY_REQUIRE_EXACT:-}" ]]; then
  # Keep the exported candidate tree pristine: build from a scratch copy.
  mkdir -p "$workspace/build-engine"
  cp -R "$root/engine"/. "$workspace/build-engine"/
  rm -rf "$workspace/build-engine"/*.egg-info "$workspace/build-engine/build" "$workspace/build-engine/dist"
  build_engine="$workspace/build-engine"
fi
run "$uv_bin" --no-config pip install --native-tls --no-cache --index-url https://pypi.org/simple \
  --python "$python" --no-deps -r "$build_engine/requirements-dev.lock"
run "$uv_bin" --no-config build --native-tls --no-cache --wheel --out-dir "$workspace/wheels" "$build_engine"
wheel="$(ls "$workspace/wheels/"*.whl)"
run "$uv_bin" --no-config pip install --no-cache --no-index --no-deps --python "$python" "$wheel"
run "$python" -m pip check
run "$python" - "$wheel" "$out" <<'PY'
from hashlib import sha256
import json
from pathlib import Path
import sys
wheel, out = Path(sys.argv[1]), Path(sys.argv[2])
(out / "wheel.json").write_text(json.dumps({
    "name": wheel.name,
    "sha256": sha256(wheel.read_bytes()).hexdigest(),
    "pip_check_exit": 0,
    "python": __import__("platform").python_version(),
}, indent=2) + "\n")
PY

step "python tests and golden graph"
(
  cd "$root/engine"
  "$python" -m pytest -o addopts='' -p no:cacheprovider -q -ra --junitxml="$out/python.xml"
  "$python" tests/test_golden_graph.py | tee "$out/golden-graph.json"
)

step "typescript sdk"
sdk_dir="$root/engine/sdk-ts"
if [[ -n "${VERIFY_REQUIRE_EXACT:-}" ]]; then
  # Keep the exported candidate tree pristine: build the SDK in a scratch copy
  # that preserves the ../contracts sibling used by the SDK contract test.
  mkdir -p "$workspace/sdk-root/sdk-ts"
  cp -R "$sdk_dir"/. "$workspace/sdk-root/sdk-ts"/
  cp -R "$root/engine/contracts" "$workspace/sdk-root/contracts"
  sdk_dir="$workspace/sdk-root/sdk-ts"
fi
(
  cd "$sdk_dir"
  "$npm_bin" ci --no-audit --no-fund
  "$npm_bin" run type-check
  "$npm_bin" run build
  "$npm_bin" test
)

step "benchmark (when present)"
if [[ -f "$root/benchmarks/tools/run_benchmark.py" ]]; then
  run "$python" "$root/benchmarks/tools/run_benchmark.py" --iterations 1 --with-sdk \
    --out "$out/benchmark-results.json"
else
  printf 'NOT_RUN benchmark assets are not part of this release candidate\n' | tee -a "$log"
fi

step "public release audit"
audit_args=(--root "$root" --out "$out/audit.json" --sbom "$out/source-sbom.cdx.json")
if [[ -n "${M4_EXCLUSIONS:-}" ]]; then
  audit_args+=(--exclusions "$M4_EXCLUSIONS")
fi
if [[ -n "${VERIFY_REQUIRE_EXACT:-}" ]]; then
  audit_args+=(--require-exact)
fi
if [[ -n "${VERIFY_COMMIT:-}" ]]; then
  audit_args+=(--commit "$VERIFY_COMMIT")
elif git -C "$root" rev-parse HEAD >/dev/null 2>&1; then
  audit_args+=(--commit "$(git -C "$root" rev-parse HEAD)")
fi
run "$node_bin" "$root/scripts/release/audit-public-release.mjs" "${audit_args[@]}"

if [[ -n "${VERIFY_REQUIRE_EXACT:-}" ]]; then
  step "secret scan (gitleaks)"
  if ! command -v gitleaks >/dev/null 2>&1; then
    printf 'VERIFY_FAIL gitleaks required under VERIFY_REQUIRE_EXACT\n' | tee -a "$log"
    exit 1
  fi
  run gitleaks dir "$root" --no-banner --redact=100 --report-format json \
    --report-path "$out/gitleaks-candidate.json"

  step "secret scan (trufflehog)"
  if ! command -v trufflehog >/dev/null 2>&1; then
    printf 'VERIFY_FAIL trufflehog required under VERIFY_REQUIRE_EXACT\n' | tee -a "$log"
    exit 1
  fi
  run trufflehog filesystem "$root" --no-update --no-verification --fail \
    --fail-on-scan-errors --json > "$out/trufflehog-candidate.jsonl"
fi

printf 'VERIFY_PASS root=%s\n' "$root" | tee -a "$log"
