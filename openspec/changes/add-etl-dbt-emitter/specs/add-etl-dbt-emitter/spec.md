# Capability: ETL dbt Emitter

## ADDED Requirements

### Requirement: Deterministic dbt project generation
Emitter SHALL generate stable paths, model names, SQL, ref/source edges and supported quality tests without secrets.

#### Scenario: Deterministic dbt project generation acceptance
- **WHEN** A supported ETL workflow is exported twice
- **THEN** Artifacts and manifest digests match, and dbt parse/compile resolve dependencies in a pinned fixture environment.

### Requirement: Faithful lowering and round-trip lineage
Emitter SHALL reject unsupported operators or write semantics instead of silently dropping them; emitted models SHALL retain traceable IR lineage IDs.

#### Scenario: Faithful lowering and round-trip lineage acceptance
- **WHEN** A supported pilot is built and tested and analyzed by SQLWard dbt tooling
- **THEN** Data results and column lineage match golden fixtures; unsupported checkpoint or quarantine behavior is reported as an external obligation or blocked.
