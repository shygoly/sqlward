# Change: Add Multi-Fact Chasm-Trap CTE Planner (`MultiFactCtePlanner`)

## Why

Single-fact star-join compilation (`StarJoinPlanner`) safely blocks cross-fact queries (`MULTI_FACT_UNSUPPORTED`) and `1:N` fan-out joins (`FANOUT_RISK_UNRESOLVED`). However, real-world clinical and business analytics routinely require combining metrics from two or more fact tables sharing conformed dimensions—for example, computing **ICU Admission Rate** (`icu.icustays` / `hosp.admissions` by insurance group) or **Labs per Diagnosis** (`hosp.labevents` / `hosp.diagnoses_icd` by gender).

Naively joining multiple `1:N` fact tables causes severe double counting and Cartesian row explosion (empirically measured at +150% mortality inflation on `admissions × icustays` and 412× row explosion on `diagnoses_icd × labevents` in MIMIC-IV Demo 2.2).

## What Changes

- **ADDED `MultiFactCtePlanner` capability in `sqlward-semantic`**:
  - Add an opt-in `plannerMode` (`"STAR_JOIN"` default | `"MULTI_FACT_CTE"`) to `SemanticQuery` IR so existing OSS single-fact guardrails remain 100% backwards-compatible by default.
  - Implement Split-Aggregate-Stitch multi-fact CTE planning:
    - Partition requested metrics (including cross-fact `DERIVED` ratio metrics) into independent fact clusters.
    - Enforce conformed-dimension reachability across all fact clusters (`NON_CONFORMED_DIMENSION` with conformed intersection suggestions).
    - Classify and push down conformed filters to all fact CTEs and fact-local filters exclusively to their owning fact CTE (`AMBIGUOUS_MULTI_FACT_FILTER` when ambiguous).
    - Emit one pre-aggregated CTE (`sw_fact_i`) per fact cluster plus a deduplicated Conformed Spine CTE (`sw_spine`) joined via `LEFT JOIN` with NULL-safe equality (`IS NOT DISTINCT FROM` on `postgres`/`duckdb`, `<=>` on `mysql`), avoiding `FULL OUTER JOIN` portability gaps and `NULL` group-key splitting.
    - Apply `COALESCE(..., 0)` for `COUNT` / `COUNT_DISTINCT` metrics while preserving `NULL` semantics for `AVG` / `MIN` / `MAX` / `SUM`, and compute cross-fact `DERIVED` ratios in the outer `SELECT`.
    - Run full post-compile `bind`, transitive column lineage across all CTE layers, and `evaluatePolicyPrepared` (`PHI`/`PII` denial in any fact branch).
- **EXTENDED `DialectEmitter` trait**:
  - Add `render_null_safe_eq` and `emit_multi_fact_query` methods with default OSS implementations for `postgres`, `duckdb`, and `mysql`.

## Impact

- **Affected specs**:
  - `openspec/specs/semantic-compiler/spec.md` (modified via delta)
- **Affected code**:
  - `contracts/semantic-query.v1.schema.json`, `contracts/compile-semantic-result.v1.schema.json`
  - `native/crates/sqlward-semantic/` (`emitter.rs`, `multi_fact.rs`, `compiler.rs`, `types.rs`, `lib.rs`)
  - `packages/wasm/index.d.ts`, `packages/wasm/test/semantic-compiler.test.js`
- **Backwards Compatibility**:
  - Default `plannerMode` remains `"STAR_JOIN"`; omitting `plannerMode` preserves `MULTI_FACT_UNSUPPORTED` behavior unchanged.
