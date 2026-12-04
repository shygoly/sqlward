# SqlWard

Offline, evidence-aware column-level SQL lineage and security engine for data
governance and impact analysis (retiring the provisional `LineageKit` working
name per [ADR-002](docs/architecture/adr-002-public-package-naming.md)).
Deterministic static analysis, explicit `INCONCLUSIVE` results instead of
invented edges, bounded execution, and versioned Python, CLI, HTTP, OpenAPI
and TypeScript SDK contracts.

> **SqlWard v0.2.0 — Apache-2.0 Open Source.**
> Deterministic offline column-level SQL lineage, schema grounding, policy
> guardrails, replayable evidence, and read-only MCP tooling. No SQL is ever
> executed.

## What it does

- Parses SQL for eight dialects (Postgres, MySQL, T-SQL, Oracle, Hive, Spark,
  Doris, StarRocks) without executing it.
- Produces column-level `DIRECT` / `INDIRECT` lineage edges with evidence
  envelopes, hashes and explicit diagnostics.
- Fails closed on ambiguous or missing catalog information (`INCONCLUSIVE`),
  resource ceilings, oversized input, IPC faults and concurrency saturation.
- Ships a Python library, CLI, FastAPI sidecar and dependency-free TypeScript
  SDK that agree on the same normalized graph and contract version.

## Quick start

```bash
cd engine
python -m venv .venv && . .venv/bin/activate
python -m pip install -e '.[dev]'

sqlward --help
sqlward parse --dialect postgres --sql 'SELECT id FROM users'
uvicorn sqlward.http_app:app --host 127.0.0.1 --port 8000
```

During `0.x` staging, `lineage-agent`, `lineagekit`, and `app.main:app` remain
available as compatibility aliases alongside `sqlward` (see
[ADR-001](docs/architecture/adr-001-package-naming-and-versioning.md) and
[ADR-002](docs/architecture/adr-002-public-package-naming.md)).

The HTTP contract is additive within `1.x`; `GET /v1/contract` reports the
contract and evidence versions, and `POST /v1/parse/column` is the stable parse
endpoint.

## Verify

The release-preparation tooling is intentionally dependency-free where possible:

```bash
# Build the wheel, run the Python suites and golden graphs, build/test the SDK,
# run the synthetic benchmark when present, then audit the public release surface.
scripts/release/verify-candidate.sh ./release-evidence

# Audit only (repository mode; BLOCKED is expected until owner decisions close)
node scripts/release/audit-public-release.mjs --root . --out ./release-out/audit.json
```

## Repository layout

- `engine/` — standalone Python engine, CLI, HTTP sidecar, OpenAPI contract and
  TypeScript SDK.
- `docs/architecture/` — public architecture baseline and naming ADRs.
- `scripts/release/` — deterministic public-candidate export, release audit and
  third-party license inventory.

M4 publishes the engine and release tooling first. The synthetic benchmark,
internal governance primitives, stage evidence and change-management records stay
in the private repository until their independent reviews and owner decisions
are recorded.

## Security

See [SECURITY.md](SECURITY.md). Do not include SQL, credentials, customer data or
host paths in diagnostics, fixtures or issue reports.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
