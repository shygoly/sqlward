# Change: ETL dbt Emitter

## Why

Existing dbt analysis integrations can consume artifacts; ETL compiler can generate dbt assets for supported relational workflows.

## What Changes

Generate deterministic dbt SQL models, source/ref dependencies, schema YAML, tests and manifest of IDs/digests from supported ETL IR; honor quoting, materialization, target dialect and incremental unique-key semantics only when supported. No automatic deployment, credentials or dbt execution in WASM. Reject workflow operators that cannot be faithfully expressed or require external orchestration. External runner owns dbt parse/compile/run/test.

## Dependencies

Priority: P2. Prerequisites: `add-etl-workflow-ir`, `add-mimic-omop-compiler-pilot`

## Impact

- New capability delta: `specs/add-etl-dbt-emitter/spec.md` (unique capability; integrate with existing semantic-compiler specifications at implementation/archive time).
- Existing public v1 Rust, CLI, npm and WASM behavior remains compatible unless a separately documented safety fix requires a versioned change.
- This proposal does not authorize implementation, external deployment, package publication or database access.
