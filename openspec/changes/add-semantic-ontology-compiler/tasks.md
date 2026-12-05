# Tasks: Add Deterministic Semantic Ontology Compiler (`sqlward-semantic`)

## 1. Contracts & Schemas

- [x] 1.1 Add versioned JSON Schemas under `contracts/` for `OntologySnapshot` v1, `SemanticQuery` IR, and `CompileSemanticResult`.
- [x] 1.2 Add corresponding TypeScript type definitions in `packages/sqlward`.

## 2. Rust Core Compiler (`sqlward-semantic`)

- [x] 2.1 Create the `sqlward-semantic` Rust crate with `JoinPlanner` and `DialectEmitter` extension traits.
- [x] 2.2 Implement `prepare_semantic_snapshot`: parse and bind every `expressionSql` and `customViewSql` against `PhysicalSchema`, extract physical column lineage, and index the join graph.
- [x] 2.3 Implement OSS `StarJoinPlanner`: multi-hop, composite-key path solver for safe `1:1` and `N:1` joins; reject `1:N` / `N:M` fan-out or cross-fact joins with structured `FANOUT_RISK_UNRESOLVED` / `MULTI_FACT_UNSUPPORTED` diagnostics.
- [x] 2.4 Implement AST-level expression hygiene: automatic table-alias qualification for bare columns in `expressionSql`, parenthesized `valueNormalization` `CASE` generation, `DERIVED` ratio metric expansion, and `customViewSql` CTE expansion.
- [x] 2.5 Implement OSS `DialectEmitter` for `postgres`, `duckdb`, and `mysql` (safe division casting, time-grain truncation, identifier quoting).
- [x] 2.6 Wire same-process post-compile verification (`bind` + transitive column lineage + `evaluatePolicyPrepared`) and structured LLM-actionable diagnostic codes.

## 3. WASM Bindings, Tests & Documentation

- [x] 3.1 Export `prepareSemanticSnapshot` and `compileSemanticQuery` in the WASM binding and `@szdatatalk/sqlward` JS wrapper.
- [x] 3.2 Add golden unit and integration tests covering star-join compilation, non-projected attribute filters, multi-table expression alias disambiguation, fan-out blocking, and transitive PII denial.
- [x] 3.3 Document the two-tier `SemanticQuery` + `compileSemanticQuery` workflow in `README.md`, `llms.txt`, and `examples/`.
