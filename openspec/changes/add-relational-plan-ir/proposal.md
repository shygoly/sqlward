# Change: Typed Relational Plan IR

## Why

LogicalQueryPlan currently holds SQL strings; sqlward-ir is an analysis IR, not a complete executable logical plan.

## What Changes

Introduce a separate versioned relational DAG with stable node/column IDs, typed expressions (literal, column, function, cast, predicate, case, aggregate), Scan, Project, Filter, Join, Aggregate, Union, Sort and Limit. Represent cardinality, grain, nullability, provenance, unsupported constructs and expression dialect boundaries. Lower supported SQLWard query plans incrementally; preserve legacy sqlward-ir as inspection format. Define emitter interface, not a new SQL parser.

## Dependencies

Priority: P0. Prerequisites: `extract-shared-semantic-core`, `add-typed-schema-catalog`

## Impact

- New capability delta: `specs/add-relational-plan-ir/spec.md` (unique capability; integrate with existing semantic-compiler specifications at implementation/archive time).
- Existing public v1 Rust, CLI, npm and WASM behavior remains compatible unless a separately documented safety fix requires a versioned change.
- This proposal does not authorize implementation, external deployment, package publication or database access.
