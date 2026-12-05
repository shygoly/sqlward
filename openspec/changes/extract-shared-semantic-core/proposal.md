# Change: Shared Semantic Core

## Why

The existing sqlward-semantic crate combines ontology contracts, snapshot preparation, query planning, SQL rendering and policy enforcement. Extract reusable contracts and pure semantic services without moving analytics-specific behavior into the core.

## What Changes

Create a workspace crate `sqlward-semantic-core` with dependency direction SQLWard/ETL compiler -> core; keep query planning and policy orchestration in sqlward-semantic. Initially move only proven reusable contracts, diagnostics and validation helpers; reuse existing binder/polyglot through narrow adapters. Keep core database-free and compatible with wasm32. Do not create a new repository or publish a second npm package until interface review.

## Dependencies

Priority: P0. Prerequisites: None (may proceed independently).

## Impact

- New capability delta: `specs/extract-shared-semantic-core/spec.md` (unique capability; integrate with existing semantic-compiler specifications at implementation/archive time).
- Existing public v1 Rust, CLI, npm and WASM behavior remains compatible unless a separately documented safety fix requires a versioned change.
- This proposal does not authorize implementation, external deployment, package publication or database access.
