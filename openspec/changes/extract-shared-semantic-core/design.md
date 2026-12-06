# Design: Shared Semantic Core

## Context

The existing sqlward-semantic crate combines ontology contracts, snapshot preparation, query planning, SQL rendering and policy enforcement. Extract reusable contracts and pure semantic services without moving analytics-specific behavior into the core.

## Decision

Create a workspace crate `sqlward-semantic-core` with dependency direction SQLWard/ETL compiler -> core; keep query planning and policy orchestration in sqlward-semantic. Initially move only proven reusable contracts, diagnostics and validation helpers; reuse existing binder/polyglot through narrow adapters. Keep core database-free and compatible with wasm32. Do not create a new repository or publish a second npm package until interface review.

## Dependencies and boundaries

None (may proceed independently).

Use Rust for deterministic compilation and WASM for portable offline use. Keep AI-generated candidates, approval, persistent storage, live connectors and orchestration in upstream systems such as DataGovernance. Reuse SQLWard's existing parser, binding, lineage and policy interfaces rather than duplicate them. Maintain explicit compatibility and resource limits.

## Verification and rollout

- Stable compatibility facade: A v1 star join or multi-fact fixture is compiled before and after extraction; expected: Golden results match after normalizing only explicitly documented nondeterministic fields.
- Dependency boundary: The workspace is built for native and wasm32; expected: Both consumers build against one core; architecture checks reject reverse dependencies.

Require reviewed contracts, negative cases, native/WASM parity where applicable and reproducible evidence before marking implementation complete. No release or runtime migration is implied by accepting this change.
