# Tasks: ETL dbt Emitter

## 1. Design and implementation

- [ ] 1.1 Specify supported dbt subset, deterministic naming, config, dependency and artifact manifest.
- [ ] 1.2 Implement SQL/YAML emitter and source/ref graph mapping; forbid secret materialization.
- [ ] 1.3 Run pinned dbt parse/compile/build/test against pilot and compare SQLWard artifact lineage; document unsupported modes.

## 2. Verification and documentation

- [ ] 2.1 Add fixtures and automate every scenario in the capability delta; preserve existing public API golden tests.
- [ ] 2.2 Run affected Rust workspace and WASM/npm tests; record commands, versions, results and unresolved limitations.
- [ ] 2.3 Obtain independent review of compatibility, fail-closed behavior and evidence; update documentation and only then mark tasks complete.
