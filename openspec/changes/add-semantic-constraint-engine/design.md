# Design: Semantic Constraint Engine

## Context

Query-specific constraints do not cover domain invariants, referential integrity or data quality conditions needed for ETL.

## Decision

Define declarative typed constraints (required, range, enum, uniqueness, reference, cardinality, compatible units, cross-field predicates) with IDs, severity, evaluation phase and evidence requirements. Separate static proof from runtime checks; compile supported checks to SQL/IR without database calls. Enforce fail-closed on unsupported blocking checks; actual evaluation and stewardship remain upstream.

## Dependencies and boundaries

`decouple-ontology-and-schema-mapping`, `add-typed-schema-catalog`, `add-relational-plan-ir`

Use Rust for deterministic compilation and WASM for portable offline use. Keep AI-generated candidates, approval, persistent storage, live connectors and orchestration in upstream systems such as DataGovernance. Reuse SQLWard's existing parser, binding, lineage and policy interfaces rather than duplicate them. Maintain explicit compatibility and resource limits.

## Verification and rollout

- Static versus runtime validation: A uniqueness constraint cannot be proven from catalog metadata; expected: A runtime validation artifact is required before publication; compile output does not claim that data passed.
- Traceable quality checks: A measurement unit is incompatible with its semantic concept; expected: A blocking diagnostic or executable validation check is produced with traceable evidence requirements.

Require reviewed contracts, negative cases, native/WASM parity where applicable and reproducible evidence before marking implementation complete. No release or runtime migration is implied by accepting this change.
