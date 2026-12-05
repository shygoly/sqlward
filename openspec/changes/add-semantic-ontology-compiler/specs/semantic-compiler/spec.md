# Capability: Semantic Ontology Compiler (`semantic-compiler`)

## ADDED Requirements

### Requirement: Stateless Semantic Snapshot Preparation
`SqlWard` SHALL provide a pure, offline `prepareSemanticSnapshot(ontologySnapshot, physicalSchema, policySnapshot)` entry point that validates and pre-compiles an immutable `OntologySnapshot` v1 into a reusable in-memory handle without connecting to any external database.

#### Scenario: Valid snapshot prepares successfully
- **WHEN** `prepareSemanticSnapshot` receives a valid `OntologySnapshot`, matching `PhysicalSchema`, and `PolicySnapshot`
- **THEN** it SHALL parse and bind every `expressionSql` and `customViewSql` fragment against `PhysicalSchema`
- **AND** it SHALL return a reusable snapshot handle along with pre-computed column lineage for every semantic object.

#### Scenario: Invalid column in `expressionSql` fails fast at preparation time
- **WHEN** a `SemanticMapping` contains an `expressionSql` referencing a column that does not exist in its bound `PhysicalSchema` table
- **THEN** `prepareSemanticSnapshot` SHALL reject the mapping with diagnostic code `UNKNOWN_COLUMN_IN_EXPRESSION` identifying the object code, table name, and offending column.

### Requirement: Deterministic Single-Warehouse Star-Join Compilation with AST Alias Qualification
`SqlWard` SHALL compile a `SemanticQuery` IR against a prepared snapshot into deterministic, dialect-valid SQL using AST construction rather than raw string concatenation, qualifying every bare column reference inside `expressionSql` and `valueNormalization` with its compiler-assigned table alias.

#### Scenario: Complex `expressionSql` in a multi-table star join
- **WHEN** a `METRIC` mapping defines `expressionSql` as `gross_amount - discount_amount` on fact table `t0` and a `DIMENSION` joins lookup table `t1` (`N:1`) that also has a column named `gross_amount`
- **THEN** `compileSemanticQuery` SHALL rewrite the expression AST to `t0.gross_amount - t0.discount_amount`
- **AND** the emitted SQL SHALL pass `bind` with zero column-ambiguity diagnostics.

#### Scenario: Filter on a non-projected Attribute
- **WHEN** `SemanticQuery.filters` references a valid `ATTRIBUTE` (e.g., `channel = 'ONLINE'`) that is NOT listed in `SemanticQuery.dimensions` or `SemanticQuery.metrics`
- **THEN** `compileSemanticQuery` SHALL resolve the attribute's join path and emit the corresponding `WHERE` predicate without silently dropping the filter.

#### Scenario: Value normalization wraps complex raw expressions safely
- **WHEN** a mapping has both a non-trivial `expressionSql` (e.g., `LOWER(TRIM(region_code))`) and `valueNormalization` rules
- **THEN** the compiler SHALL emit `CASE ((LOWER(TRIM(t1.region_code)))) WHEN ... END` (parenthesized) preserving operator precedence.

### Requirement: Cardinality Fan-Out Guard and Extension Hooks
`SqlWard` OSS Core SHALL solve multi-hop, composite-key join paths for safe `1:1` and `N:1` star joins and SHALL refuse fan-out joins by default, while exposing `JoinPlanner` and `DialectEmitter` traits for downstream extensions.

#### Scenario: Unresolved `1:N` or `N:M` fan-out edge
- **WHEN** reaching a requested `DIMENSION` from a `FACT` table requires traversing a `1:N` or `N:M` `SemanticLink` under the default OSS `StarJoinPlanner`
- **THEN** `compileSemanticQuery` SHALL refuse to emit a fan-out join and SHALL return diagnostic code `FANOUT_RISK_UNRESOLVED` detailing the offending edge.

### Requirement: Core Multi-Dialect SQL Rendering
`SqlWard` OSS Core SHALL render compiled logical plans into target-dialect SQL for `postgres`, `duckdb`, and `mysql`, applying dialect-specific casting, safe division, time-grain truncation, and identifier quoting.

#### Scenario: Derived ratio metric across OSS dialects
- **WHEN** a `DERIVED` metric divides `numeratorObjectCode` by `denominatorObjectCode`
- **THEN** for `postgres` the compiler SHALL emit `CAST(... AS DOUBLE PRECISION) / NULLIF(CAST(... AS DOUBLE PRECISION), 0)`
- **AND** for `duckdb` and `mysql` it SHALL emit dialect-valid floating-point casting and `NULLIF(..., 0)`.

### Requirement: Integrated Sensitivity Lineage and Policy Enforcement
`SqlWard` SHALL compute complete physical column lineage across `expressionSql`, `customViewSql`, and CTE plans and SHALL evaluate the compiled SQL against `PolicySnapshot` and `Principal` before returning an executable query.

#### Scenario: PII column hidden inside `expressionSql` or `customViewSql`
- **WHEN** a `PolicySnapshot` denies label `PII` for the requesting `Principal` and a requested metric or attribute references a `PII`-labeled column solely inside `expressionSql` or `LogicalTable.customViewSql`
- **THEN** `compileSemanticQuery` SHALL detect the transitive PII dependency, set `status` to `"DENIED"`, set `sql` to `null`, and return the offending physical column and policy rule in `policyDecision.violations`.

### Requirement: Structured LLM-Actionable Diagnostics
When a `SemanticQuery` violates ontology constraints, `SqlWard` SHALL return machine-readable diagnostic codes and valid candidate suggestions so an upstream LLM can repair the `SemanticQuery` JSON without writing SQL.

#### Scenario: Disallowed dimension requested for a metric
- **WHEN** `SemanticQuery` pairs a metric with a dimension excluded by `spec.allowedDimensions`
- **THEN** `compileSemanticQuery` SHALL return `status: "ERROR"`, diagnostic code `DISALLOWED_DIMENSION`, and the list of permitted `allowedDimensions` for that metric.
