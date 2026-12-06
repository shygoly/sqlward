# Tasks: Fail-Closed Semantic Compilation

## 1. Design and implementation

- [x] 1.1 Reproduce suspected bypasses with minimized tests before changing behavior; document legacy compatibility.
- [x] 1.2 Implement strict status checks, join/reference validation, bounded resource handling and policy evidence.
- [x] 1.3 Add independent negative tests for binder errors, unresolved joins, PII views, unsupported nodes and missing policy; run Rust/WASM regression.

## 2. Verification and documentation

- [x] 2.1 Add fixtures and automate every scenario in the capability delta; preserve existing public API golden tests.
- [x] 2.2 Run affected Rust workspace and WASM/npm tests; record commands, versions, results and unresolved limitations.
- [ ] 2.3 Obtain independent review of compatibility, fail-closed behavior and evidence; update documentation and only then mark tasks complete.
