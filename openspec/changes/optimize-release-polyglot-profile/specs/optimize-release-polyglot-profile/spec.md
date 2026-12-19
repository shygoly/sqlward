## ADDED Requirements
### Requirement: Release performance
The system SHALL measure parser correctness and release performance before changing optimization profiles.

#### Scenario: Acceptance evidence
- **WHEN** the proposed capability is evaluated against pinned fixtures and contracts
- **THEN** Record clean build time, peak RSS, raw/gzip WASM bytes, warm/cold P50/P95/P99 and correctness disagreements; reject unexplained regressions; retain rollback profile.

#### Scenario: Unverified behavior
- **WHEN** required evidence is missing or a gate fails
- **THEN** the capability SHALL NOT be promoted or advertised as verified.
