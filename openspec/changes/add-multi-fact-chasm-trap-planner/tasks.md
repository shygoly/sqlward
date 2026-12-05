# Tasks: Add Multi-Fact Chasm-Trap CTE Planner (`MultiFactCtePlanner`)

## 1. Contracts & Type Definitions

- [x] 1.1 Add optional `plannerMode` (`"STAR_JOIN"` | `"MULTI_FACT_CTE"`) to `contracts/semantic-query.v1.schema.json` and document `"MULTI_FACT_CTE"` strategy in `contracts/compile-semantic-result.v1.schema.json`.
- [x] 1.2 Add `SemanticPlannerMode` and `plannerMode` field to `SemanticQuery` in `packages/wasm/index.d.ts`.

## 2. Rust Core Multi-Fact CTE Planner (`sqlward-semantic`)

- [x] 2.1 Extend `DialectEmitter` trait with `render_null_safe_eq` (`IS NOT DISTINCT FROM` for `postgres`/`duckdb`, `<=>` for `mysql`) and `emit_multi_fact_query` (Conformed Spine CTE + `LEFT JOIN` / scalar `CROSS JOIN`).
- [x] 2.2 Implement `MultiFactCtePlanner` in `native/crates/sqlward-semantic/src/multi_fact.rs`: fact clustering, cross-fact `DERIVED` metric expansion, conformed-dimension reachability guard (`NON_CONFORMED_DIMENSION`), and conformed vs. fact-local filter pushdown (`AMBIGUOUS_MULTI_FACT_FILTER`).
- [x] 2.3 Wire `plannerMode: "MULTI_FACT_CTE"` into `compile_semantic_query` and preserve `StarJoinPlanner` as the default (`MULTI_FACT_UNSUPPORTED` unchanged when omitted).
- [x] 2.4 Verify same-process post-compile `bind`, transitive physical column lineage across nested CTEs, and `PHI`/`PII` policy enforcement in multi-fact plans.

## 3. WASM Build, Tests & MIMIC-IV Real Execution Verification

- [x] 3.1 Rebuild `sqlward_wasm.wasm` (release) and add Rust unit tests + JS/WASM integration tests covering 2-fact, 3-fact, scalar, NULL-key, MySQL `<=>`, non-conformed dimension blocking, and transitive PII denial.
- [x] 3.2 Validate multi-fact compilation and exact SQL execution accuracy against MIMIC-IV Demo 2.2 in DuckDB (`admissions + icustays`, `diagnoses_icd + labevents`, `NULL marital_status` spine merge, and `PHI` branch denial).
- [x] 3.3 Run full CI checks (`cargo fmt`, `cargo clippy -D warnings`, `cargo test --workspace`, `@szdatatalk/sqlward` WASM tests, zero-Python check).
