# Design: ETL dbt Emitter

## Context

Existing dbt analysis integrations can consume artifacts; ETL compiler can generate dbt assets for supported relational workflows.

## Decision

Generate deterministic dbt SQL models, source/ref dependencies, schema YAML, tests and manifest of IDs/digests from supported ETL IR; honor quoting, materialization, target dialect and incremental unique-key semantics only when supported. No automatic deployment, credentials or dbt execution in WASM. Reject workflow operators that cannot be faithfully expressed or require external orchestration. External runner owns dbt parse/compile/run/test.

## Dependencies and boundaries

`add-etl-workflow-ir`, `add-mimic-omop-compiler-pilot`

Use Rust for deterministic compilation and WASM for portable offline use. Keep AI-generated candidates, approval, persistent storage, live connectors and orchestration in upstream systems such as DataGovernance. Reuse SQLWard's existing parser, binding, lineage and policy interfaces rather than duplicate them. Maintain explicit compatibility and resource limits.

## Verification and rollout

- Deterministic dbt project generation: A supported ETL workflow is exported twice; expected: Artifacts and manifest digests match, and dbt parse/compile resolve dependencies in a pinned fixture environment.
- Faithful lowering and round-trip lineage: A supported pilot is built and tested and analyzed by SQLWard dbt tooling; expected: Data results and column lineage match golden fixtures; unsupported checkpoint or quarantine behavior is reported as an external obligation or blocked.

Require reviewed contracts, negative cases, native/WASM parity where applicable and reproducible evidence before marking implementation complete. No release or runtime migration is implied by accepting this change.
