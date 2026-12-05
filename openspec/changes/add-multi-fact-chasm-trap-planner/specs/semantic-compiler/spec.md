# Capability Delta: Semantic Ontology Compiler (`semantic-compiler`)

## ADDED Requirements

### Requirement: Opt-In Multi-Fact Chasm-Trap CTE Planning
When `SemanticQuery.plannerMode` is set to `"MULTI_FACT_CTE"`, `SqlWard` SHALL compile queries spanning two or more distinct fact tables via a Split-Aggregate-Stitch Conformed Spine CTE plan without fan-out double counting or Cartesian explosion, while keeping `"STAR_JOIN"` as the default mode.

#### Scenario: Cross-fact derived ratio metric across two fact tables
- **WHEN** `SemanticQuery` sets `plannerMode: "MULTI_FACT_CTE"` and requests metrics from two distinct fact tables (`lt_admissions` and `lt_icustays`) plus a cross-fact `DERIVED` ratio metric grouped by a conformed dimension (`insurance_group`)
- **THEN** `compileSemanticQuery` SHALL emit separate pre-aggregated CTEs (`sw_fact_0`, `sw_fact_1`), a deduplicated `sw_spine` CTE (`UNION`), and outer `LEFT JOIN`s using dialect-specific NULL-safe equality
- **AND** `planSummary.strategy` SHALL be `"MULTI_FACT_CTE"` and `planSummary.ctes` SHALL list the generated CTE names.

#### Scenario: Non-conformed dimension rejected with repair suggestions
- **WHEN** `SemanticQuery` sets `plannerMode: "MULTI_FACT_CTE"` and groups by a dimension reachable from only one of the requested fact tables (e.g. `first_careunit` on `lt_icustays` when also querying `lt_admissions`)
- **THEN** `compileSemanticQuery` SHALL return `status: "ERROR"`, diagnostic code `NON_CONFORMED_DIMENSION`, and `suggestions` listing the conformed dimensions safely reachable by all requested fact tables.

#### Scenario: MySQL multi-fact compilation avoids `FULL OUTER JOIN` and uses `<=>`
- **WHEN** a multi-fact query is compiled for dialect `mysql`
- **THEN** the emitted SQL SHALL use `sw_spine` + `LEFT JOIN` with `<=>` NULL-safe key equality and SHALL NOT emit `FULL OUTER JOIN`.

#### Scenario: Transitive PII/PHI column in one fact branch denies the entire multi-fact query
- **WHEN** a `PolicySnapshot` denies label `PHI` and one of the fact branches in a multi-fact query references a `PHI`-labeled physical column (directly, via `expressionSql`, or via `customViewSql`)
- **THEN** `compileSemanticQuery` SHALL return `status: "DENIED"`, `sql: null`, and report the offending physical column in `policyDecision.violations`.
