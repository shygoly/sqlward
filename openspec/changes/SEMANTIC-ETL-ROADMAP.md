# Shared semantic compiler roadmap

SQLWard owns the five general-purpose compiler changes below. DataGovernance owns the enterprise semantic registry, write mapping, constraint compilation, ETL workflow, MIMIC/OMOP pilot and dbt generation. This supersedes the initial ten-change allocation in PR #9; transferred specifications are available in [DataGovernance PR #15](https://github.com/shygoly/datagovernance/pull/15). Do not implement a duplicate ETL compiler, registry or runtime here.

| Priority | Change | Dependencies |
| --- | --- | --- |
| P0 | [extract-shared-semantic-core](./extract-shared-semantic-core/proposal.md) | None |
| P0 | [decouple-ontology-and-schema-mapping](./decouple-ontology-and-schema-mapping/proposal.md) | extract-shared-semantic-core |
| P0 | [add-typed-schema-catalog](./add-typed-schema-catalog/proposal.md) | extract-shared-semantic-core |
| P0 | [add-relational-plan-ir](./add-relational-plan-ir/proposal.md) | extract-shared-semantic-core, add-typed-schema-catalog |
| P0 | [harden-semantic-compiler-validation](./harden-semantic-compiler-validation/proposal.md) | None; run in parallel |

## Transferred ownership

- `add-bidirectional-mapping-contract`: DataGovernance
- `add-semantic-constraint-engine`: DataGovernance
- `add-etl-workflow-ir`: DataGovernance
- `add-mimic-omop-compiler-pilot`: DataGovernance
- `add-etl-dbt-emitter`: DataGovernance

## Boundaries

SQLWard remains an offline Rust/WASM compiler with versioned contracts, explicit diagnostics, SQL binding/lineage/policy hooks and compatible v1 public interfaces. Generic mapping primitives and typed expressions may be shared, but persistent asset management, approved write contracts, domain mappings, execution orchestration and enterprise authorization belong in DataGovernance. No new public package/repository, database, or service is required. Downstream implementation must pin accepted compiler contracts and versions. Preserve existing golden behavior and add native/WASM parity and fail-closed negative tests. These changes are proposals, not implemented features; no tests or publication are claimed.
