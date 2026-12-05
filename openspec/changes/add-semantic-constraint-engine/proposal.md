# Change: Semantic Constraint Engine

## Why

Query-specific constraints do not cover domain invariants, referential integrity or data quality conditions needed for ETL.

## What Changes

Define declarative typed constraints (required, range, enum, uniqueness, reference, cardinality, compatible units, cross-field predicates) with IDs, severity, evaluation phase and evidence requirements. Separate static proof from runtime checks; compile supported checks to SQL/IR without database calls. Enforce fail-closed on unsupported blocking checks; actual evaluation and stewardship remain upstream.

## Dependencies

Priority: P1. Prerequisites: `decouple-ontology-and-schema-mapping`, `add-typed-schema-catalog`, `add-relational-plan-ir`

## Impact

- New capability delta: `specs/add-semantic-constraint-engine/spec.md` (unique capability; integrate with existing semantic-compiler specifications at implementation/archive time).
- Existing public v1 Rust, CLI, npm and WASM behavior remains compatible unless a separately documented safety fix requires a versioned change.
- This proposal does not authorize implementation, external deployment, package publication or database access.
