# Change: Add Deterministic Semantic Ontology Compiler (`sqlward-semantic`)

## Why

AI Agents generating raw SQL directly from natural language suffer from predictable structural failures: unqualified expressions in multi-table joins, silent `1:N` / `N:M` fan-out double counting, dialect syntax drift, and PII/sensitivity bypasses hidden inside derived expressions or views.

Separating probabilistic intent understanding from deterministic SQL compilation eliminates these failure modes:

- **LLM Layer**: Translates natural language into a bounded, schema-validated `SemanticQuery` JSON IR (zero raw SQL generation).
- **SqlWard Layer (Rust/WASM)**: Deterministically compiles `(OntologySnapshot, PhysicalSchema, SemanticQuery)` into AST-constructed, dialect-valid SQL and evaluates column lineage and policy guardrails in the same offline process.

## What Changes

- **ADDED `semantic-compiler` capability (Apache-2.0 OSS Core)**:
  - Publish open, versioned JSON Schemas for `OntologySnapshot` v1, `SemanticQuery` IR, and `CompileSemanticResult`.
  - Add a pure, offline Rust/WASM single-warehouse star-join compiler (`prepareSemanticSnapshot` + `compileSemanticQuery`) supporting:
    - Multi-hop, composite-key join path resolution for safe `1:1` and `N:1` relationships.
    - Explicit cardinality fan-out guards (`FANOUT_RISK_UNRESOLVED`) preventing silent double counting.
    - AST-level expression hygiene: automatic table-alias qualification for bare columns in `expressionSql`, parenthesized `valueNormalization` `CASE` expressions, `DERIVED` ratio metric expansion, and `customViewSql` CTE expansion.
    - Core open-source dialect emitters (`postgres`, `duckdb`, `mysql`).
    - Integrated post-compile `bind`, transitive physical column lineage, and `evaluatePolicyPrepared` enforcement.
    - Machine-readable diagnostics so upstream agents can self-correct `SemanticQuery` JSON in a single turn.
  - Expose clean `JoinPlanner` and `DialectEmitter` Rust traits so downstream commercial or enterprise platforms can plug in custom multi-fact Chasm-Trap planners, multi-warehouse federation, or additional enterprise dialects without forking the OSS core.

## Impact

- **Affected specs**:
  - `openspec/specs/semantic-compiler/spec.md` (new)
- **Affected code**:
  - New Rust crate under `native/` (e.g., `sqlward-semantic`) + WASM bindings exported via `@szdatatalk/sqlward`.
  - New JSON Schema contracts under `contracts/`.
- **Non-Goals**:
  - `SqlWard` remains strictly offline, stateless, and database-free (no direct DB connections or metadata storage).
  - Governance workflows (approval state machines, metadata discovery, multi-tenant RBAC/SSO, audit logging) belong in upstream control planes, not in `SqlWard`.
  - Arbitrary ad-hoc SQL outside the ontology remains supported via the existing `bind` + `evaluatePolicyPrepared` guardrail APIs.
