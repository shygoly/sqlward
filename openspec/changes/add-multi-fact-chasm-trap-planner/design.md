# Design: Multi-Fact Chasm-Trap CTE Planner (`MultiFactCtePlanner`)

## Context

`sqlward-semantic` compiles `(OntologySnapshot, PhysicalSchema, PolicySnapshot, SemanticQuery)` into deterministic SQL. Under the default `StarJoinPlanner`, any query referencing metrics from two or more distinct fact tables returns `MULTI_FACT_UNSUPPORTED` to prevent silent `1:N` / `N:M` fan-out double counting.

To support cross-fact analytics without fan-out or Cartesian explosion across `postgres`, `duckdb`, and `mysql`, `MultiFactCtePlanner` implements a deterministic **Split-Aggregate-Stitch** compilation pipeline using a **Conformed Spine CTE**.

## Architecture & Compilation Pipeline

```text
SemanticQuery (plannerMode: "MULTI_FACT_CTE")
   │
   ├── 1. Fact Clustering
   │      Expand DERIVED metrics -> group BASE metrics by primary logicalTableId -> F_0..F_{k-1}
   │      (If k <= 1, delegate directly to StarJoinPlanner)
   │
   ├── 2. Conformed Dimension Check
   │      For every requested dimension d:
   │        Verify EVERY F_i has a safe 1:1 / N:1 path to d
   │        If any F_i cannot reach d -> ERROR: NON_CONFORMED_DIMENSION + intersection suggestions
   │
   ├── 3. Filter Classification & Pushdown
   │      - Conformed filter (safe path from ALL F_i) -> push to all sw_fact_i WHERE clauses
   │      - Fact-local filter (safe path from exactly 1 F_i) -> push to owning sw_fact_i WHERE
   │      - Reachable by 0 or ambiguous subset (1 < m < k) -> ERROR: AMBIGUOUS_MULTI_FACT_FILTER
   │
   ├── 4. Per-Fact Pre-Aggregation CTEs (sw_fact_0 .. sw_fact_{k-1})
   │      Hoist customViewSql CTEs to top-level WITH (deduplicated)
   │      For each F_i: plan via StarJoinPlanner, GROUP BY conformed dimensions (d0, d1, ...)
   │
   ├── 5. Conformed Spine CTE & Outer Stitch
   │      - With dimensions:
   │          sw_spine AS (SELECT d0, ... FROM sw_fact_0 UNION SELECT d0, ... FROM sw_fact_1 ...)
   │          SELECT s.d0 AS <dim>, COALESCE(f0.m, 0) / f0.m, <cross-fact DERIVED>
   │          FROM sw_spine AS s
   │          LEFT JOIN sw_fact_0 AS f0 ON s.d0 <null_safe_eq> f0.d0 AND ...
   │          LEFT JOIN sw_fact_1 AS f1 ON ...
   │          ORDER BY ... LIMIT ...
   │      - Scalar (0 dimensions):
   │          SELECT ... FROM sw_fact_0 AS f0 CROSS JOIN sw_fact_1 AS f1 ...
   │
   └── 6. Same-Process Self-Bind + Transitive Column Lineage + Policy Gate
          Verify zero ambiguity, collect physicalColumns across all CTEs, enforce PolicySnapshot
```

## Key Technical Decisions

### Decision 1: Conformed Spine CTE + `LEFT JOIN` instead of Chained `FULL OUTER JOIN`
- MySQL does not support `FULL OUTER JOIN`.
- Chained `FULL OUTER JOIN` across $k \ge 3$ fact tables requires nested `COALESCE(f0.d, f1.d, f2.d)` chains in `ON` clauses.
- A `sw_spine` CTE (`UNION` of projected dimension tuples across all `sw_fact_i`) followed by `LEFT JOIN sw_fact_i` is linear ($O(k)$), works identically on `postgres`, `duckdb`, and `mysql`, and deduplicates `NULL` group keys cleanly.

### Decision 2: Dialect-Specific NULL-Safe Equality
- `postgres` & `duckdb`: `s.d0 IS NOT DISTINCT FROM f0.d0`
- `mysql`: `s.d0 <=> f0.d0`
- Exposed as `DialectEmitter::render_null_safe_eq(&self, lhs, rhs)` so custom enterprise dialects can override it cleanly.

### Decision 3: Missing-Row `COALESCE` Semantics
- `COUNT` and `COUNT_DISTINCT` metrics default to `COALESCE(fi.m, 0)` in the outer query because an absent group in a fact table represents zero events.
- `SUM`, `AVG`, `MIN`, and `MAX` remain `NULL` when a fact table has no rows for a spine group, avoiding false zero-imputation on clinical measurements (e.g., lab values or LOS averages).

### Decision 4: Opt-In Backwards Compatibility
- `SemanticQuery.plannerMode` defaults to `"STAR_JOIN"`.
- Existing callers and tests that omit `plannerMode` continue to receive `MULTI_FACT_UNSUPPORTED` for multi-fact queries.
