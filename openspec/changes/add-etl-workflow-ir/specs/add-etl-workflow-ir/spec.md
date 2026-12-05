# Capability: ETL Workflow IR

## ADDED Requirements

### Requirement: Validated data-production DAG
ETL compiler SHALL validate dependency order, operator contracts, typed target coverage, required checks and authorization before marking a plan executable.

#### Scenario: Validated data-production DAG acceptance
- **WHEN** A target write lacks a required pre-publication validation or references a cyclic dependency
- **THEN** Compilation blocks with node-specific diagnostics and no executable workflow.

### Requirement: Replay and execution boundary
Workflow plans SHALL record immutable version digests, idempotency and write semantics and expose execution obligations to DataGovernance without running a database operation.

#### Scenario: Replay and execution boundary acceptance
- **WHEN** The same approved batch contract is compiled twice
- **THEN** Canonical plan digest is identical; unsupported transactional behavior is rejected rather than silently downgraded.
