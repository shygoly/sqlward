# Capability: Fail-Closed Semantic Compilation

## ADDED Requirements

### Requirement: Binding and lineage fail closed
Strict compilation SHALL return no executable artifact on binder error, missing/unresolved/ambiguous columns, unsupported dependencies or incomplete lineage.

#### Scenario: Binding and lineage fail closed acceptance
- **WHEN** Binding fails or lineage extraction reports incomplete evidence after SQL emission
- **THEN** Result is ERROR or DENIED with structured reason and sql/artifact absent.

### Requirement: Explicit policy and snapshot integrity
Executable write plans SHALL require explicit read and write authorization evidence bound to catalog, policy and principal identities; query-only compatibility mode SHALL distinguish not evaluated from allow.

#### Scenario: Explicit policy and snapshot integrity acceptance
- **WHEN** No applicable write policy exists or the policy digest changes
- **THEN** No executable write is returned; evidence records the missing or stale authorization.
