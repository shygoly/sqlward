# Change: Read and Write Mapping Contracts

## Why

Current SemanticMapping maps a semantic object to a physical column/expression, prioritizing a read mapping. Arbitrary expressions cannot be inverted to produce target rows.

## What Changes

Define explicit ReadMapping and WriteMapping (not automatic inverses), TransformContract pinning source/target/ontology versions, target grain and identity, typed transformations, vocabulary and identity lookups, unit conversions, null/default/reject behavior, ambiguity resolution, mapping provenance and approval evidence supplied upstream. Define target coverage and information-loss declarations; no automatic acceptance of LLM guesses.

## Dependencies

Priority: P1. Prerequisites: `decouple-ontology-and-schema-mapping`, `add-typed-schema-catalog`, `add-relational-plan-ir`, `harden-semantic-compiler-validation`

## Impact

- New capability delta: `specs/add-bidirectional-mapping-contract/spec.md` (unique capability; integrate with existing semantic-compiler specifications at implementation/archive time).
- Existing public v1 Rust, CLI, npm and WASM behavior remains compatible unless a separately documented safety fix requires a versioned change.
- This proposal does not authorize implementation, external deployment, package publication or database access.
