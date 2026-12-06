# Change: Fail-Closed Semantic Compilation

## Why

compiler.rs post-compile binding uses if let Ok and explicitly rejects ambiguity; missing binding or other incomplete states warrant independent negative tests. ETL writes must not inherit fail-open behavior.

## What Changes

Audit preparation, binding, lineage, policy and unsupported SQL paths. Define success conditions for existing query mode and stricter executable-write mode; reject unknown or incomplete evidence in strict mode. Verify join key existence, consistent composite join type, mapping ambiguity, recursive metric cycles, case semantics, resource limits and policy snapshot identity. Preserve explicit policy-free read-only legacy behavior with visible status; never claim unverified writes are authorized.

## Dependencies

Priority: P0. Prerequisites: None (may proceed independently).

## Impact

- New capability delta: `specs/harden-semantic-compiler-validation/spec.md` (unique capability; integrate with existing semantic-compiler specifications at implementation/archive time).
- Existing public v1 Rust, CLI, npm and WASM behavior remains compatible unless a separately documented safety fix requires a versioned change.
- This proposal does not authorize implementation, external deployment, package publication or database access.
