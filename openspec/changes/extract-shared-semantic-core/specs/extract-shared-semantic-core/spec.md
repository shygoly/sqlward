# Capability: Shared Semantic Core

## ADDED Requirements

### Requirement: Stable compatibility facade
Existing Rust exports and JS/WASM v1 entry points SHALL remain available; core extraction SHALL not change accepted v1 payloads, result shape, diagnostic codes or SQL semantics except independently specified fixes.

#### Scenario: Stable compatibility facade acceptance
- **WHEN** A v1 star join or multi-fact fixture is compiled before and after extraction
- **THEN** Golden results match after normalizing only explicitly documented nondeterministic fields.

### Requirement: Dependency boundary
The core SHALL expose independent semantic contracts, stable identifiers and diagnostics without depending on query planning, execution, or policy orchestration; dependency graph SHALL be acyclic.

#### Scenario: Dependency boundary acceptance
- **WHEN** The workspace is built for native and wasm32
- **THEN** Both consumers build against one core; architecture checks reject reverse dependencies.
