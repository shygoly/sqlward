# Tasks: Typed Relational Plan IR

## 1. Design and implementation

- [ ] 1.1 Define IR versioning, expressions, operators, validation, canonical serialization and identity.
- [ ] 1.2 Implement shared SQL lowering adapter; compare existing query path without forcing immediate migration.
- [ ] 1.3 Test native/WASM parity, typed expressions, NULL semantics, join grain, unknown nodes and golden query results.

## 2. Verification and documentation

- [ ] 2.1 Add fixtures and automate every scenario in the capability delta; preserve existing public API golden tests.
- [ ] 2.2 Run affected Rust workspace and WASM/npm tests; record commands, versions, results and unresolved limitations.
- [ ] 2.3 Obtain independent review of compatibility, fail-closed behavior and evidence; update documentation and only then mark tasks complete.
