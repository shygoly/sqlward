## ADDED Requirements
### Requirement: Dialect expansion
The system SHALL evaluate DuckDB, Snowflake and BigQuery without overstating support.

#### Scenario: Acceptance evidence
- **WHEN** the proposed capability is evaluated against pinned fixtures and contracts
- **THEN** Native/WASM parity and negative fixtures; no silent fallback; unsupported syntax fails closed; optional release scope.

#### Scenario: Unverified behavior
- **WHEN** required evidence is missing or a gate fails
- **THEN** the capability SHALL NOT be promoted or advertised as verified.
