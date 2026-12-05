# Tasks: Read and Write Mapping Contracts

## 1. Design and implementation

- [ ] 1.1 Design contracts, candidate/approved distinctions and explicit loss/ambiguity diagnostics.
- [ ] 1.2 Implement typed mapping validation and lowering to relational IR.
- [ ] 1.3 Test many-to-one and one-to-many grain changes, missing target columns, lookup misses, lossy conversion and approved mapping provenance.

## 2. Verification and documentation

- [ ] 2.1 Add fixtures and automate every scenario in the capability delta; preserve existing public API golden tests.
- [ ] 2.2 Run affected Rust workspace and WASM/npm tests; record commands, versions, results and unresolved limitations.
- [ ] 2.3 Obtain independent review of compatibility, fail-closed behavior and evidence; update documentation and only then mark tasks complete.
