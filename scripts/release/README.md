# Release tooling (M4)

These scripts prepare and audit the public SqlWard release surface. They are
dependency-free Node/Python/shell tools; they never publish, upload or change
repository visibility.

| File | Purpose |
|---|---|
| `public-release-manifest.json` | Declared public include surface and open owner decisions |
| `dependency-licenses.json` | Reviewed license inventory for every pinned Python/npm dependency |
| `audit-public-release.mjs` | Deterministic file, content, license, SBOM, CI and package audit |
| `build-public-candidate.mjs` | Export a deterministic `git archive` tarball at a committed SHA |
| `verify-candidate.sh` | Build wheel/SDK, run tests, golden graphs, benchmark and audit |
| `test-audit.mjs` | Negative controls for the audit rules |

## Typical release-preparation flow

```bash
# 1. Audit the declared public surface inside the private repository.
node scripts/release/audit-public-release.mjs --root . \
  --exclusions path/to/internal-exclusions.json \
  --out ./release-out/audit-repo.json --sbom ./release-out/source-sbom.cdx.json

# 2. Export an exact candidate from the tested commit (tree must be clean).
node scripts/release/build-public-candidate.mjs --out ./release-out

# 3. Extract and verify the candidate as a standalone tree.
mkdir -p ./release-out/tree
tar -xzf ./release-out/sqlward-public-<sha>.tar.gz -C ./release-out/tree
VERIFY_REQUIRE_EXACT=1 scripts/release/verify-candidate.sh ./release-out/evidence ./release-out/tree

# 4. Negative controls for the audit rules.
node --test scripts/release/test-audit.mjs
```

## Gate semantics

- `PASS` — the public surface satisfies the automated gate.
- `BLOCKED` — automation passed, but an owner or legal decision (license,
  package names, history reconstruction, publication authorization) is still
  open. `BLOCKED` is the expected pre-release state.
- `FAIL` — a private path, secret, license mismatch, unpinned CI action,
  publication command, missing document or candidate-extra file was found.
  Exit code is 1.

The public manifest contains only the include surface. Repository-mode audits
receive the private exclusion policy through `--exclusions`; exported candidates
are checked with `--require-exact`, so anything outside the include list fails.

`LICENSE` is listed under `requiredBeforePublication`; the audit reports
`BLOCKED` until the owner adds it. Never self-approve a license or publication
decision.
