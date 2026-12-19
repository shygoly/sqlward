## ADDED Requirements
### Requirement: Column authorization
The system SHALL connect column lineage to deterministic authorization for v0.4.0.

#### Scenario: Acceptance evidence
- **WHEN** the proposed capability is evaluated against pinned fixtures and contracts
- **THEN** Synthetic allow/deny/unknown fixtures including aliases, CTEs, nested queries and missing catalog; native/WASM parity; no false allow on frozen high-risk fixtures; independent review; no claim of row-level enforcement.

#### Scenario: Unverified behavior
- **WHEN** required evidence is missing or a gate fails
- **THEN** the capability SHALL NOT be promoted or advertised as verified.
