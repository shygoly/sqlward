# Capability: Read and Write Mapping Contracts

## ADDED Requirements

### Requirement: Explicit write coverage
Write mappings SHALL independently specify target projection, required columns, identity generation strategy and handling of absent or ambiguous values.

#### Scenario: Explicit write coverage acceptance
- **WHEN** A derived read expression is present but no write mapping exists for a required target field
- **THEN** Compiler returns unresolved mapping and never infers an inverse.

### Requirement: Versioned lookup and normalization
Vocabulary, unit and identity transformations SHALL declare versioned lookup inputs, semantic type, unmatched behavior and lossy conversion policy.

#### Scenario: Versioned lookup and normalization acceptance
- **WHEN** A local lab code lacks an approved mapping or a unit is incompatible
- **THEN** The configured reject/quarantine outcome is produced; no fabricated standardized concept or unit is written.
