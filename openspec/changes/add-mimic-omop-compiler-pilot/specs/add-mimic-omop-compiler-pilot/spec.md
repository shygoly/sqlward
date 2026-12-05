# Capability: MIMIC to OMOP Compiler Pilot

## ADDED Requirements

### Requirement: End-to-end mapping proof
Pilot SHALL compile ontology, source/target catalog and approved mappings to ETL DAG, SQL, lineage and checks, then execute against permitted fixtures in CI or a documented local runner.

#### Scenario: End-to-end mapping proof acceptance
- **WHEN** A known patient, admission and lab event fixture is transformed
- **THEN** Expected person/visit/measurement references, values, source codes and units match golden results; required columns and orphan checks pass.

### Requirement: Unsafe medical mappings
Unknown codes, incompatible units, missing patient identities and unapproved mapping versions SHALL follow explicit reject/quarantine policy and SHALL NOT be silently normalized.

#### Scenario: Unsafe medical mappings acceptance
- **WHEN** An intentionally unmapped test record is supplied
- **THEN** The record is rejected or quarantined with traceable reason; acceptance report includes coverage and unresolved counts.
