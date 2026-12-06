# Design: Typed Relational Plan IR

## Context

LogicalQueryPlan currently holds SQL strings; sqlward-ir is an analysis IR, not a complete executable logical plan.

## Decision

Introduce a separate versioned relational DAG with stable node/column IDs, typed expressions (literal, column, function, cast, predicate, case, aggregate), Scan, Project, Filter, Join, Aggregate, Union, Sort and Limit. Represent cardinality, grain, nullability, provenance, unsupported constructs and expression dialect boundaries. Lower supported SQLWard query plans incrementally; preserve legacy sqlward-ir as inspection format. Define emitter interface, not a new SQL parser.

## Dependencies and boundaries

`extract-shared-semantic-core`, `add-typed-schema-catalog`

Use Rust for deterministic compilation and WASM for portable offline use. Keep AI-generated candidates, approval, persistent storage, live connectors and orchestration in upstream systems such as DataGovernance. Reuse SQLWard's existing parser, binding, lineage and policy interfaces rather than duplicate them. Maintain explicit compatibility and resource limits.

## Verification and rollout

- Typed relational semantics: A plan references an absent column or joins with incompatible key types; expected: Validation rejects the plan with node and column diagnostics.
- Deterministic lowering: A projection with filter, join and aggregate is lowered on supported dialects; expected: Golden SQL and result-set fixtures agree with expected semantics; lineage links back to IR IDs.

Require reviewed contracts, negative cases, native/WASM parity where applicable and reproducible evidence before marking implementation complete. No release or runtime migration is implied by accepting this change.
