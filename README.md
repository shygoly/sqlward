# SqlWard

Offline, deterministic, evidence-aware column-level SQL lineage and security
guardrail engine — **100% Pure Rust + WebAssembly (`v0.3.2`, zero Python
runtime)**.

> **Apache-2.0 Open Source · Zero SQL Execution · Zero Python Dependency**
> Single static native CLI/HTTP/MCP binary (`sqlward`) and a 2.6 MiB gzipped
> WebAssembly module (`@szdatatalk/sqlward` / `sqlward`) powered by `polyglot-sql` (`0.14.4`).

## Why SqlWard

- **8 SQL dialects, parsed offline in Rust & WASM**: PostgreSQL, MySQL, Oracle,
  T-SQL, Hive, Spark, Doris, StarRocks. No database connection, no SQL
  execution.
- **Deterministic column-level lineage**: emits `Direct` / `Indirect` edges
  with canonical SHA-256 graph digests, replayable evidence envelopes, and
  explicit `INCONCLUSIVE` diagnostics rather than invented edges.
- **Fail-closed SQL security guardrails (`M6`)**: static AST policy evaluation
  (`read-only` / `analysis` / `custom` profiles), locking/side-effect/dynamic
  SQL rejection, and constant-time HMAC-SHA256 decision receipts.
- **Built-in domain adapters (native CLI & WASM)**:
  - `binding-report/v1` — schema-grounded column binding against a catalog snapshot
  - `dbt-project-analysis/v1` — strictly separated declared DAG, SQL-inferred column lineage, and observed execution status
  - `omop-lineage-profile/v1` & `mapping-impact-analysis/v1` — OMOP CDM 5.4 semantic lineage and protected clinical column change gating
  - `robot-artifact-lineage/v1` — SHA-256 sealed artifact lineage snapshots with tamper/staleness rejection and bounded impact queries
  - `control-plane-interop/v1` — allowlist-sanitized telemetry and offline HMAC-SHA256 entitlement verification
- **Read-only MCP server (`sqlward mcp-stdio`)** and **HTTP API (`sqlward serve`)**
  with bounded worker isolation.

## Quick start

### 1. Native CLI, HTTP sidecar & MCP server (Rust)

```bash
cd native
cargo build --release -p sqlward-cli --locked

# Inspect version & runtime flags (pythonRequired=false)
./target/release/sqlward version

# Analyze column-level lineage
./target/release/sqlward analyze --dialect postgres --sql-file query.sql

# Schema binding, dbt project analysis / diff / impact, OMOP mapping impact, robot artifact impact
./target/release/sqlward bind --request-file request.json
./target/release/sqlward dbt --request-file dbt-request.json
./target/release/sqlward dbt-diff --request-file dbt-diff.json
./target/release/sqlward dbt-impact --request-file dbt-impact.json
./target/release/sqlward mapping-impact --request-file omop-impact.json
./target/release/sqlward robot-impact --request-file robot-impact.json

# Start local HTTP server (POST /v1/parse/column, /v1/dbt/{analyze,diff,impact}; 32 MiB dbt body limit)
./target/release/sqlward serve --bind 127.0.0.1:8787 --max-dbt-body-bytes 33554432

# Start read-only JSON-RPC MCP stdio server (never executes SQL)
./target/release/sqlward mcp-stdio
```

### 2. Full-SQL WebAssembly runtime (`@szdatatalk/sqlward` / `sqlward`, Node.js / Browser / Workers)

```bash
npm install @szdatatalk/sqlward
# or unscoped convenience wrapper:
npm install sqlward
```

From source:

```bash
# Build the wasm32 module (~2.6 MiB gzipped, zero JS glue generators)
cd native
rustup target add wasm32-unknown-unknown
cargo build -p sqlward-wasm --target wasm32-unknown-unknown --release --locked

# Run full-SQL + policy + adapters contract tests
cd ../packages/wasm
SQLWARD_WASM_PATH=../../native/target/wasm32-unknown-unknown/release/sqlward_wasm.wasm npm test
```

```js
import { instantiateWasm, analyzeDbtBatched } from "@szdatatalk/sqlward";

const sw = await instantiateWasm("./sqlward_wasm.wasm");

const lineage = sw.parseColumn({
  dialect: "postgres",
  sql: "INSERT INTO dws.orders (id, net) SELECT id, amount - discount FROM ods.orders",
});

// Full dbt-project-analysis/v1 with lossless manifest slimming + automatic Worker batching
const dbtSnapshot = await analyzeDbtBatched(
  { manifest: manifestJsonStringOrObject, catalog: catalogJsonOrObject },
  { wasmPath: "./sqlward_wasm.wasm", batchSize: 50, useWorker: true },
);

const decision = sw.evaluatePolicy({
  dialect: "postgres",
  sql: "DELETE FROM ods.orders",
  snapshot: {
    policyId: "pol-1",
    policyVersion: "1.0.0",
    profile: "read-only",
    relations: { "ods.orders": { kind: "table", sensitivityLabels: [] } },
  },
  principal: { principalId: "u1", tenantId: "t1", roles: ["analyst"] },
});
// decision.decision === "DENY"
```

### 3. Official GitHub Action (PR Lineage Diff & SQL Security Gate)

Add offline dbt blast-radius diffing and M6 SQL security guardrails to any repository — zero database credentials, zero Python setup:

```yaml
name: SqlWard PR Gate
on: [pull_request]

permissions:
  contents: read
  pull-requests: write # enables sticky PR summary comments

jobs:
  sqlward:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: shygoly/sqlward@v1 # or pin to a specific release tag such as @v0.3.3
        with:
          manifest: target/manifest.json
          catalog: target/catalog.json
          # Optional: compare against base branch manifest for downstream blast radius
          base-manifest: base-target/manifest.json
          # Optional: scan .sql files with M6 security guardrails
          sql-paths: sql/
          dialect: postgres
          policy-profile: read-only
```

Key inputs: `manifest`, `catalog`, `run-results`, `base-manifest`, `base-catalog`, `sql-paths`, `dialect`, `policy-profile`, `policy-snapshot`, `fail-on-incomplete`, `fail-on-policy-deny`, `comment-pr`. See [action.yml](action.yml) for all inputs and outputs (`status`, `snapshot-id`, `evidence-id`, `impacted-node-count`, `sql-denied-count`).

### 4. TypeScript HTTP SDK (`@szdatatalk/sqlward-sdk`) & Glue (`@szdatatalk/sqlward-glue`)

```bash
cd packages/sdk && npm ci && npm run build && npm test
cd ../glue && npm ci && LINEAGEKIT_NATIVE_BIN=../../native/target/debug/sqlward npm test
```

## Repository layout

- `native/` — 9-crate pure-Rust workspace (`sqlward-ir`, `sqlward-binding`,
  `sqlward-lineage`, `sqlward-adapter-polyglot`, `sqlward-policy`,
  `sqlward-adapters`, `sqlward-worker`, `sqlward-cli`, `sqlward-wasm`).
- `packages/wasm/` — `@szdatatalk/sqlward` zero-dependency Node/Worker wrapper over
  `sqlward_wasm.wasm` C-ABI exports.
- `packages/sqlward/` — `sqlward` unscoped convenience wrapper re-exporting `@szdatatalk/sqlward`.
- `packages/sdk/` — `@szdatatalk/sqlward-sdk` zero-runtime-dependency TypeScript HTTP client.
- `packages/glue/` — `@szdatatalk/sqlward-glue` canonical JSON, strict schema validation,
  and bounded child-process adapter.
- `contracts/` — versioned JSON Schemas and OpenAPI specification.
- `docs/architecture/` — architecture baseline and naming ADRs.
- `action.yml` & `scripts/github-action/` — official Composite GitHub Action
  (dbt lineage diff, blast-radius PR comments, and M6 SQL security gate).
- `scripts/generate-sbom.mjs` — zero-dependency CycloneDX 1.5 SBOM generator.

## Security

See [SECURITY.md](SECURITY.md). SqlWard never executes user SQL. Do not include
raw customer SQL, credentials, or host paths in diagnostics, fixtures, or issue
reports.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
