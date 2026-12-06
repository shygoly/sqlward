# Design: Typed Schema Catalog

## Context

PhysicalSchema is currently a map of relation names to column name lists; target write validation needs types, keys, constraints and completeness.

## Decision

Introduce versioned catalog with source/system ID, dialect and case policy, qualified names, column types and parameters, nullability, defaults/generated columns, primary/unique/foreign keys and completeness at table and field levels. Retain legacy names-only catalog as explicitly incomplete. Distinguish unknown metadata from false. Use conservative type compatibility and explicit casts; no live discovery in core.

## Dependencies and boundaries

`extract-shared-semantic-core`

Use Rust for deterministic compilation and WASM for portable offline use. Keep AI-generated candidates, approval, persistent storage, live connectors and orchestration in upstream systems such as DataGovernance. Reuse SQLWard's existing parser, binding, lineage and policy interfaces rather than duplicate them. Maintain explicit compatibility and resource limits.

## Verification and rollout

- Typed target validation: A mapping writes a nullable string to a non-null integer without a validated cast; expected: Compilation returns actionable incompatibility diagnostics and no executable write.
- Legacy and dialect identity: A quoted mixed-case PostgreSQL field and a legacy incomplete catalog are supplied; expected: Exact qualified identity is preserved and completeness is reported without inventing types or keys.

Require reviewed contracts, negative cases, native/WASM parity where applicable and reproducible evidence before marking implementation complete. No release or runtime migration is implied by accepting this change.
