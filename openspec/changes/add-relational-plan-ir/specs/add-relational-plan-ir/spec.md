# Capability: Typed Relational Plan IR

## ADDED Requirements

### Requirement: Typed relational semantics
Relational plans SHALL validate acyclicity, input references, output schema, expression types and join grain before lowering.

#### Scenario: Typed relational semantics acceptance
- **WHEN** A plan references an absent column or joins with incompatible key types
- **THEN** Validation rejects the plan with node and column diagnostics.

### Requirement: Deterministic lowering
Supported relational plans SHALL lower deterministically to SQL and retain field dependencies; unsupported operators SHALL be explicit and non-executable.

#### Scenario: Deterministic lowering acceptance
- **WHEN** A projection with filter, join and aggregate is lowered on supported dialects
- **THEN** Golden SQL and result-set fixtures agree with expected semantics; lineage links back to IR IDs.
