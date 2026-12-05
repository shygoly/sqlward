# Design: MIMIC to OMOP Compiler Pilot

## Context

Demonstrate whether reusable ontology and mappings can produce correct healthcare ETL rather than only synthetic retail analytics.

## Decision

Use permitted public MIMIC demo/sample or synthetic equivalent if access/license is unavailable; record source/license/version and never commit restricted patient records or terminology artifacts. Pin OMOP CDM version and approved vocabulary snapshot (licensed assets external). Scope PERSON, VISIT_OCCURRENCE and MEASUREMENT initially; explicitly record omitted fields/domains. Use approved local code/unit/identity maps, deterministic synthetic IDs and source values; run fixture SQL in DuckDB/PostgreSQL as supported. No claim of clinical equivalence or full OMOP compliance.

## Dependencies and boundaries

`add-etl-workflow-ir`

Use Rust for deterministic compilation and WASM for portable offline use. Keep AI-generated candidates, approval, persistent storage, live connectors and orchestration in upstream systems such as DataGovernance. Reuse SQLWard's existing parser, binding, lineage and policy interfaces rather than duplicate them. Maintain explicit compatibility and resource limits.

## Verification and rollout

- End-to-end mapping proof: A known patient, admission and lab event fixture is transformed; expected: Expected person/visit/measurement references, values, source codes and units match golden results; required columns and orphan checks pass.
- Unsafe medical mappings: An intentionally unmapped test record is supplied; expected: The record is rejected or quarantined with traceable reason; acceptance report includes coverage and unresolved counts.

Require reviewed contracts, negative cases, native/WASM parity where applicable and reproducible evidence before marking implementation complete. No release or runtime migration is implied by accepting this change.
