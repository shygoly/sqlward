# ADR-001: Package Naming, Compatibility Aliases, and Contract Versioning (M2)

- **Status**: Proposed (M2 — awaiting independent review and owner approval)
- **Date**: 2026-11-29
- **Primitive**: `dec.adr.package_naming_and_versioning`
- **Governing Constraints**: Constitution C7 (versioned contracts), C8 (offline core), C10 (no public release or upload without M4 owner authorization)

## Context

The standalone engine imported in M1 preserves the upstream provisional distribution name (`lineage-agent`), Python package (`lineage_agent`), FastAPI compatibility sidecar (`app.main:app`), CLI binary (`lineage-agent`), and TypeScript SDK package (`@provisional/lineage-agent-sdk` exporting `LineageAgentClient`). Meanwhile, the standalone product identity is **SqlWard** (migrating from the earlier internal working name `LineageKit`; see [ADR-002](adr-002-public-package-naming.md)).

Renaming packages abruptly in `0.x` would break existing DataGovernance sidecar consumers (`uvicorn app.main:app`, `from lineage_agent import ...`, `LineageAgentClient`), while leaving naming undecided blocks M3 benchmarking and M4 open-source release planning.

## Decision

### 1. Private `0.x` Staging Compatibility Bridge (Active in M2)

All existing upstream entrypoints remain **100% backward-compatible** throughout `0.x`:

| Surface | Existing Upstream Name (Preserved) | Forward-Compatible SqlWard Target / Staging Alias | Private Gate Preserved |
|---|---|---|---|
| Python distribution | `lineage-agent` (`0.2.0`) | Formal public name **`sqlward`** selected in ADR-002 (replacing collided `lineagekit`); upload gated on M4 owner sign-off | `Private :: Do Not Upload` |
| Python import | `lineage_agent` | `lineagekit` (zero-logic re-export namespace) | Private wheel only |
| Sidecar ASGI entrypoint | `app.main:app` | `lineage_agent.http_app:app` / `lineagekit.http_app:app` | Loopback / offline |
| CLI binary | `lineage-agent` | `lineagekit` (identical CLI implementation) | Offline only |
| TypeScript SDK package | `@provisional/lineage-agent-sdk` (`0.2.0`) | Formal public scope **`@sqlward/sdk`** selected in ADR-002; upload gated on M4 owner sign-off | `"private": true` |
| TypeScript SDK symbols | `LineageAgentClient`, `LineageAgentHttpError`, `LineageAgentClientOptions` | `LineageKitClient`, `LineageKitHttpError`, `LineageKitClientOptions` | Zero runtime deps |

### 2. Version & Contract Migration Policy

1. **HTTP API & OpenAPI Contract (`CONTRACT_VERSION = "1.0.0"`)**:
   - Paths under `/v1/` follow strict additive-only compatibility within `1.x`.
   - `GET /health` and `POST /v1/parse/column` (200/413/422/429/500) preserve exact request/response schemas and sanitized error envelopes.
   - Additive read-only discovery endpoints (`GET /v1/dialects`, `GET /v1/contract`) do not alter existing `/v1/parse/column` behavior.
   - Any breaking field removal, semantic change, or incompatible error change requires `CONTRACT_VERSION = "2.0.0"` and `/v2/` routes.
2. **Evidence Envelope (`EVIDENCE_VERSION = "1.2"`)**:
   - The TypeScript SDK validates `1.1` and `1.2` envelopes strictly and represents legacy envelopes without provenance as `evidence: null` unless `requireEvidence: true`.
   - `buildSourceIdentity` hashes the runtime Python sources (`lineage_agent/*.py`, `app/*.py`) deterministically in both source and wheel installs.
3. **Canonical Cross-Surface Parity**:
   - Equivalent `ParseColumnRequest` inputs executed via Python API, offline CLI (`lineage-agent` / `lineagekit`, flags or `--request-json`), HTTP `POST /v1/parse/column`, or TypeScript SDK MUST yield identical normalized graphs (`status`, `sqlHash`, sorted statements/edges, diagnostic codes/severity/statementIndex) and identical `evidence.contextSha256` (under identical `ExecutionLimits`).
   - Unsupported inputs (unknown dialect, invalid `dialectContext`, invalid `catalogSchema`, malformed JSON, oversized body/SQL) MUST fail explicitly with documented structured error codes and sanitized messages under `public` profile.
4. **Deprecation & `1.0.0` Cutover (Gated on M4)**:
   - `lineage-agent`, `lineage_agent`, `app.main:app`, and `LineageAgentClient` remain supported for at least one minor release cycle after the first M4 owner-approved public release.
   - No PyPI/npm package upload, license grant, or public repository visibility change occurs in M2.

## Consequences

- Upstream DataGovernance callers and all 152 M1 tests continue to work without modification.
- New consumers can adopt `lineagekit` CLI, `import lineagekit`, `LineageKitClient`, `--request-json`, `/v1/dialects`, `/v1/contract`, and deterministic `normalizeParseResponse` immediately.
- Final public PyPI/npm package registration names remain cleanly isolated inside the M4 owner release gate.
