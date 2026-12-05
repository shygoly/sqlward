# Design: ETL Workflow IR

## Context

SQL IR can express INSERT/CTAS but lacks a full data-production DAG, write semantics and validation gates.

## Decision

Add ETL compiler crate (working name etlward, in this workspace) with versioned workflow DAG referencing relational subplans. Operators: read, transform, lookup, validate, stage, publish/write, quarantine, checkpoint. Explicit dependencies, dataset/connection logical references, target grain, write mode (append/replace/upsert where supported), idempotency, transaction expectations, retry and rollback requirements; no credentials or orchestration execution in WASM. First milestone single-database SQL batch; unsupported cross-source/CDC/streaming is explicit.

## Dependencies and boundaries

`add-relational-plan-ir`, `add-bidirectional-mapping-contract`, `add-semantic-constraint-engine`, `harden-semantic-compiler-validation`

Use Rust for deterministic compilation and WASM for portable offline use. Keep AI-generated candidates, approval, persistent storage, live connectors and orchestration in upstream systems such as DataGovernance. Reuse SQLWard's existing parser, binding, lineage and policy interfaces rather than duplicate them. Maintain explicit compatibility and resource limits.

## Verification and rollout

- Validated data-production DAG: A target write lacks a required pre-publication validation or references a cyclic dependency; expected: Compilation blocks with node-specific diagnostics and no executable workflow.
- Replay and execution boundary: The same approved batch contract is compiled twice; expected: Canonical plan digest is identical; unsupported transactional behavior is rejected rather than silently downgraded.

Require reviewed contracts, negative cases, native/WASM parity where applicable and reproducible evidence before marking implementation complete. No release or runtime migration is implied by accepting this change.
