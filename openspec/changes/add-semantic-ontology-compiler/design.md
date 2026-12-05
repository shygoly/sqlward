# Design: Deterministic Semantic Ontology Compiler (`OntologySnapshot` + `SemanticQuery` -> SQL)

## Context

`SqlWard` already provides an offline Rust/WASM SQL parser, schema binder, column lineage extractor, and two-stage policy engine (`preparePolicySnapshot` + `evaluatePolicyPrepared`). Extending `SqlWard` with a deterministic semantic compiler lets AI Agents stop writing raw SQL for standard analytics and instead emit a compact, strongly typed `SemanticQuery` JSON object.

## Architecture & Data Flow

```text
Natural Language
   │
   ▼  (LLM with Structured Outputs — zero raw SQL generation)
SemanticQuery IR (JSON)
   │
   ▼  (Stateless Rust/WASM in SqlWard)
prepareSemanticSnapshot(OntologySnapshot, PhysicalSchema, PolicySnapshot) -> Handle
compileSemanticQuery(Handle, SemanticQuery, Principal)
   ├── 1. Validate SemanticQuery against Ontology (allowedDimensions, types, filters)
   ├── 2. Graph Path Solver + Cardinality Guard (JoinPlanner trait)
   │      └── Default OSS StarJoinPlanner: safe 1:1 / N:1 joins; blocks fan-out
   ├── 3. AST Expression Hygiene (expressionSql / valueNormalization / customViewSql)
   ├── 4. Logical Plan -> Dialect SQL AST -> DialectEmitter trait
   │      └── Default OSS Emitters: postgres, duckdb, mysql
   └── 5. Same-Process Self-Bind + Column Lineage + Policy Gate (evaluatePolicyPrepared)
   │
   ▼
CompileSemanticResult { sql, dialect, lineage, policyDecision, diagnostics }
```

## Goals / Non-Goals

### Goals
- Keep `SqlWard` 100% pure, offline, and stateless by adopting the prepared-snapshot pattern (`prepareSemanticSnapshot` + `compileSemanticQuery`).
- Eliminate string-concatenation SQL bugs via AST-level alias qualification, parenthesized value normalization, and dialect-aware safe division.
- Prevent `1:N` / `N:M` fan-out double counting by construction.
- Propagate column-level sensitivity/PII labels through `expressionSql`, `customViewSql`, and CTEs before returning executable SQL.
- Provide clean `JoinPlanner` and `DialectEmitter` extension traits for downstream enterprise extensions (multi-fact CTE orchestration, multi-warehouse federation, enterprise dialects).

### Non-Goals
- Connecting to live databases or persisting ontology definitions inside `SqlWard`.
- Covering 100% of arbitrary ad-hoc SQL (handled via Tier-2 guarded SQL fallback).

## Core Contracts

### 1. `OntologySnapshot` v1

Immutable JSON snapshot exported by an upstream semantic layer or metadata control plane:

```json
{
  "schemaVersion": "1.0.0",
  "snapshotId": "retail-analytics-v12",
  "dialect": "postgres",
  "logicalTables": [
    {
      "logicalTableId": "lt_orders",
      "tableRole": "FACT",
      "physicalRelation": "ods.orders",
      "customViewSql": null
    },
    {
      "logicalTableId": "lt_customers",
      "tableRole": "LOOKUP",
      "physicalRelation": "dim.customers",
      "customViewSql": null
    }
  ],
  "objects": [
    {
      "objectCode": "net_revenue",
      "objectType": "METRIC",
      "maxSensitivity": "L2",
      "spec": {
        "metricKind": "BASE",
        "aggregation": "SUM",
        "numeratorObjectCode": null,
        "denominatorObjectCode": null,
        "defaultFilters": [],
        "allowedDimensions": ["region", "order_date", "channel"]
      }
    },
    {
      "objectCode": "region",
      "objectType": "ATTRIBUTE",
      "maxSensitivity": "L1",
      "spec": {}
    }
  ],
  "mappings": [
    {
      "objectCode": "net_revenue",
      "mappingRole": "MEASURE",
      "logicalTableId": "lt_orders",
      "physicalColumn": null,
      "expressionSql": "gross_amount - discount_amount",
      "valueNormalization": null,
      "priority": 100
    },
    {
      "objectCode": "region",
      "mappingRole": "DESC",
      "logicalTableId": "lt_customers",
      "physicalColumn": "region_code",
      "expressionSql": null,
      "valueNormalization": { "NA": "North America", "EU": "Europe" },
      "priority": 100
    }
  ],
  "links": [
    {
      "fromLogicalTableId": "lt_orders",
      "toLogicalTableId": "lt_customers",
      "linkType": "HAS_ATTRIBUTE",
      "cardinality": "N:1",
      "joinSpecs": [
        { "leftColumn": "customer_id", "rightColumn": "customer_id", "joinType": "LEFT" }
      ]
    }
  ],
  "extensions": {}
}
```

### 2. `SemanticQuery` IR (LLM Structured Output)

```json
{
  "queryId": "q-001",
  "metrics": ["net_revenue"],
  "dimensions": [
    { "objectCode": "region" },
    { "objectCode": "order_date", "timeGrain": "MONTH" }
  ],
  "filters": [
    { "objectCode": "channel", "op": "IN", "values": ["ONLINE", "PARTNER"] },
    { "objectCode": "order_date", "op": "GTE", "values": ["2025-01-01"] }
  ],
  "orderBy": [
    { "objectCode": "order_date", "direction": "ASC" }
  ],
  "limit": 100
}
```

`filters` MAY reference any valid `ATTRIBUTE` or `DIMENSION` reachable in the join graph, even if that object is not projected in `dimensions` or `metrics`.

### 3. `CompileSemanticResult`

```json
{
  "status": "OK",
  "dialect": "postgres",
  "sql": "SELECT ...",
  "planSummary": {
    "strategy": "STAR_JOIN",
    "ctes": [],
    "tablesUsed": ["ods.orders", "dim.customers"]
  },
  "lineage": {
    "physicalColumns": [
      "ods.orders.gross_amount",
      "ods.orders.discount_amount",
      "ods.orders.channel",
      "ods.orders.order_date",
      "dim.customers.region_code"
    ],
    "maxSensitivity": "L2"
  },
  "policyDecision": {
    "allowed": true,
    "violations": []
  },
  "diagnostics": []
}
```

## Key Technical Decisions

### Decision 1: Extension Traits (`JoinPlanner` & `DialectEmitter`)
- The OSS crate defines `JoinPlanner` and `DialectEmitter` traits with default implementations (`StarJoinPlanner`, `PostgresEmitter`, `DuckDbEmitter`, `MySqlEmitter`).
- Downstream enterprise plugins can register multi-fact Chasm-Trap CTE planners, federated planners, or additional SQL dialects without modifying OSS core logic.

### Decision 2: AST-Level Expression Hygiene
- Every `expressionSql` is parsed via SqlWard's SQL parser as `SELECT (<expressionSql>) FROM <source_table>` during `prepareSemanticSnapshot` (fail fast at snapshot preparation time).
- Bare column identifiers are bound against `PhysicalSchema`, recorded for lineage and policy evaluation, and rewritten with table aliases (`t0.col`, `t1.col`) during compilation.
- `valueNormalization` always wraps the target expression in parentheses (`CASE (<qualified_expr>) WHEN ... END`) to preserve operator precedence.
- `LogicalTable.customViewSql` is expanded as a named CTE (`WITH lt_<id> AS (<customViewSql>) ...`) so column lineage and PII checks penetrate custom views.

### Decision 3: Two-Tier Agent Routing
- **Tier 1 (Default)**: `NL -> LLM (SemanticQuery JSON) -> compileSemanticQuery -> DB`.
- **Tier 2 (Ad-Hoc Fallback)**: When a question requires constructs outside the ontology (e.g., recursive CTEs or unmodeled tables), the agent explicitly falls back to read-only SQL guarded by `bind` + `evaluatePolicyPrepared`.

## Risks / Trade-offs

- **Custom dialect UDFs inside `expressionSql`**: Mitigated by supporting an optional `allowedFunctions` whitelist in `OntologySnapshot` so custom UDFs pass binding while still extracting argument columns for alias qualification and lineage.
- **Snapshot serialization overhead**: Mitigated by reusing the prepared-handle pattern (`prepareSemanticSnapshot`), amortizing graph indexing and expression parsing across thousands of queries.
