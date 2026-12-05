# Change: MIMIC to OMOP Compiler Pilot

## Why

Demonstrate whether reusable ontology and mappings can produce correct healthcare ETL rather than only synthetic retail analytics.

## What Changes

Use permitted public MIMIC demo/sample or synthetic equivalent if access/license is unavailable; record source/license/version and never commit restricted patient records or terminology artifacts. Pin OMOP CDM version and approved vocabulary snapshot (licensed assets external). Scope PERSON, VISIT_OCCURRENCE and MEASUREMENT initially; explicitly record omitted fields/domains. Use approved local code/unit/identity maps, deterministic synthetic IDs and source values; run fixture SQL in DuckDB/PostgreSQL as supported. No claim of clinical equivalence or full OMOP compliance.

## Dependencies

Priority: P1. Prerequisites: `add-etl-workflow-ir`

## Impact

- New capability delta: `specs/add-mimic-omop-compiler-pilot/spec.md` (unique capability; integrate with existing semantic-compiler specifications at implementation/archive time).
- Existing public v1 Rust, CLI, npm and WASM behavior remains compatible unless a separately documented safety fix requires a versioned change.
- This proposal does not authorize implementation, external deployment, package publication or database access.
