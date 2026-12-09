## ADDED Requirements
### Requirement: Real WASM onboarding
The playground SHALL use actual WASM analysis and policy APIs and shall not transmit user SQL externally.

#### Scenario: Offline demo
- **WHEN** assets are loaded and network access is disabled
- **THEN** all five synthetic demos remain functional.

### Requirement: Release approval
Publishing SHALL require owner approval and verified package, SBOM and registry identity evidence.

#### Scenario: Missing approval
- **WHEN** approval or evidence is missing
- **THEN** publishing is blocked.
