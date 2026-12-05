# Change: ETL Workflow IR

## Why

SQL IR can express INSERT/CTAS but lacks a full data-production DAG, write semantics and validation gates.

## What Changes

Add ETL compiler crate (working name etlward, in this workspace) with versioned workflow DAG referencing relational subplans. Operators: read, transform, lookup, validate, stage, publish/write, quarantine, checkpoint. Explicit dependencies, dataset/connection logical references, target grain, write mode (append/replace/upsert where supported), idempotency, transaction expectations, retry and rollback requirements; no credentials or orchestration execution in WASM. First milestone single-database SQL batch; unsupported cross-source/CDC/streaming is explicit.

## Dependencies

Priority: P1. Prerequisites: `add-relational-plan-ir`, `add-bidirectional-mapping-contract`, `add-semantic-constraint-engine`, `harden-semantic-compiler-validation`

## Impact

- New capability delta: `specs/add-etl-workflow-ir/spec.md` (unique capability; integrate with existing semantic-compiler specifications at implementation/archive time).
- Existing public v1 Rust, CLI, npm and WASM behavior remains compatible unless a separately documented safety fix requires a versioned change.
- This proposal does not authorize implementation, external deployment, package publication or database access.
