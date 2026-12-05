# Capability: Semantic Constraint Engine

## ADDED Requirements

### Requirement: Static versus runtime validation
Constraint compilation SHALL distinguish proven, violated, runtime-required and unsupported; unknown SHALL NOT be success.

#### Scenario: Static versus runtime validation acceptance
- **WHEN** A uniqueness constraint cannot be proven from catalog metadata
- **THEN** A runtime validation artifact is required before publication; compile output does not claim that data passed.

### Requirement: Traceable quality checks
Each generated check SHALL reference constraint ID, ontology and mapping versions, inputs and expected result contract.

#### Scenario: Traceable quality checks acceptance
- **WHEN** A measurement unit is incompatible with its semantic concept
- **THEN** A blocking diagnostic or executable validation check is produced with traceable evidence requirements.
