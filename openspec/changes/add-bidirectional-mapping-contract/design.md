# Design: Read and Write Mapping Contracts

## Context

Current SemanticMapping maps a semantic object to a physical column/expression, prioritizing a read mapping. Arbitrary expressions cannot be inverted to produce target rows.

## Decision

Define explicit ReadMapping and WriteMapping (not automatic inverses), TransformContract pinning source/target/ontology versions, target grain and identity, typed transformations, vocabulary and identity lookups, unit conversions, null/default/reject behavior, ambiguity resolution, mapping provenance and approval evidence supplied upstream. Define target coverage and information-loss declarations; no automatic acceptance of LLM guesses.

## Dependencies and boundaries

`decouple-ontology-and-schema-mapping`, `add-typed-schema-catalog`, `add-relational-plan-ir`, `harden-semantic-compiler-validation`

Use Rust for deterministic compilation and WASM for portable offline use. Keep AI-generated candidates, approval, persistent storage, live connectors and orchestration in upstream systems such as DataGovernance. Reuse SQLWard's existing parser, binding, lineage and policy interfaces rather than duplicate them. Maintain explicit compatibility and resource limits.

## Verification and rollout

- Explicit write coverage: A derived read expression is present but no write mapping exists for a required target field; expected: Compiler returns unresolved mapping and never infers an inverse.
- Versioned lookup and normalization: A local lab code lacks an approved mapping or a unit is incompatible; expected: The configured reject/quarantine outcome is produced; no fabricated standardized concept or unit is written.

Require reviewed contracts, negative cases, native/WASM parity where applicable and reproducible evidence before marking implementation complete. No release or runtime migration is implied by accepting this change.
