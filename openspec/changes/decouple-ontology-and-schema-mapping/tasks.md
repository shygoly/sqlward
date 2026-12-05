# Tasks: Separate Ontology and Mapping

## 1. Design and implementation

- [ ] 1.1 Specify versioned JSON Schemas and Rust/TS types; define stable ID and canonical digest rules.
- [ ] 1.2 Implement v1 adapter and reference validators; distinguish semantic from physical relation edges.
- [ ] 1.3 Test multiple mappings, stale versions, duplicate IDs, cycles where disallowed, and v1 round-trip parity.

## 2. Verification and documentation

- [ ] 2.1 Add fixtures and automate every scenario in the capability delta; preserve existing public API golden tests.
- [ ] 2.2 Run affected Rust workspace and WASM/npm tests; record commands, versions, results and unresolved limitations.
- [ ] 2.3 Obtain independent review of compatibility, fail-closed behavior and evidence; update documentation and only then mark tasks complete.
