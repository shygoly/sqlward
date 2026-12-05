# Design: Fail-Closed Semantic Compilation

## Context

compiler.rs post-compile binding uses if let Ok and explicitly rejects ambiguity; missing binding or other incomplete states warrant independent negative tests. ETL writes must not inherit fail-open behavior.

## Decision

Audit preparation, binding, lineage, policy and unsupported SQL paths. Define success conditions for existing query mode and stricter executable-write mode; reject unknown or incomplete evidence in strict mode. Verify join key existence, consistent composite join type, mapping ambiguity, recursive metric cycles, case semantics, resource limits and policy snapshot identity. Preserve explicit policy-free read-only legacy behavior with visible status; never claim unverified writes are authorized.

## Dependencies and boundaries

None (may proceed independently).

Use Rust for deterministic compilation and WASM for portable offline use. Keep AI-generated candidates, approval, persistent storage, live connectors and orchestration in upstream systems such as DataGovernance. Reuse SQLWard's existing parser, binding, lineage and policy interfaces rather than duplicate them. Maintain explicit compatibility and resource limits.

## Verification and rollout

- Binding and lineage fail closed: Binding fails or lineage extraction reports incomplete evidence after SQL emission; expected: Result is ERROR or DENIED with structured reason and sql/artifact absent.
- Explicit policy and snapshot integrity: No applicable write policy exists or the policy digest changes; expected: No executable write is returned; evidence records the missing or stale authorization.

Require reviewed contracts, negative cases, native/WASM parity where applicable and reproducible evidence before marking implementation complete. No release or runtime migration is implied by accepting this change.
