# Tasks: ETL Workflow IR

## 1. Design and implementation

- [ ] 1.1 Define ETL IR schema and compiler ownership, graph validation and status/evidence model.
- [ ] 1.2 Lower first batch transform contracts into staged SQL workflows and SQLWard verification hooks.
- [ ] 1.3 Test dependency cycles, target coverage, quarantine, replay, policy gates and unsupported execution features.

## 2. Verification and documentation

- [ ] 2.1 Add fixtures and automate every scenario in the capability delta; preserve existing public API golden tests.
- [ ] 2.2 Run affected Rust workspace and WASM/npm tests; record commands, versions, results and unresolved limitations.
- [ ] 2.3 Obtain independent review of compatibility, fail-closed behavior and evidence; update documentation and only then mark tasks complete.
