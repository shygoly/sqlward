# Semantic compiler family roadmap

Baseline: SQLWard main `78d46af60857ecdf178722993cd43eaee17e269c`. This is a proposal set, not completed implementation. Existing changes and public v1 contracts remain in place.

| Priority | Change | Depends on |
| --- | --- | --- |
| P0 | [extract-shared-semantic-core](./extract-shared-semantic-core/proposal.md) | — |
| P0 | [decouple-ontology-and-schema-mapping](./decouple-ontology-and-schema-mapping/proposal.md) | extract-shared-semantic-core |
| P0 | [add-typed-schema-catalog](./add-typed-schema-catalog/proposal.md) | extract-shared-semantic-core |
| P0 | [add-relational-plan-ir](./add-relational-plan-ir/proposal.md) | extract-shared-semantic-core, add-typed-schema-catalog |
| P0 | [harden-semantic-compiler-validation](./harden-semantic-compiler-validation/proposal.md) | — |
| P1 | [add-bidirectional-mapping-contract](./add-bidirectional-mapping-contract/proposal.md) | decouple-ontology-and-schema-mapping, add-typed-schema-catalog, add-relational-plan-ir, harden-semantic-compiler-validation |
| P1 | [add-semantic-constraint-engine](./add-semantic-constraint-engine/proposal.md) | decouple-ontology-and-schema-mapping, add-typed-schema-catalog, add-relational-plan-ir |
| P1 | [add-etl-workflow-ir](./add-etl-workflow-ir/proposal.md) | add-relational-plan-ir, add-bidirectional-mapping-contract, add-semantic-constraint-engine, harden-semantic-compiler-validation |
| P1 | [add-mimic-omop-compiler-pilot](./add-mimic-omop-compiler-pilot/proposal.md) | add-etl-workflow-ir |
| P2 | [add-etl-dbt-emitter](./add-etl-dbt-emitter/proposal.md) | add-etl-workflow-ir, add-mimic-omop-compiler-pilot |

## Sequencing and ownership

Start hardening in parallel with extracting the reusable core. Land catalog and ontology separation before typed relational plans and mapping/constraint work. ETL DAG requires the strict validation gate. The pilot proves the batch SQL path before dbt expansion. Keep the ETL compiler experimental within SQLWard until shared APIs and evidence are stable; DataGovernance owns execution, secrets, tenancy, approvals and runtime evidence. EvolutionKit may consume versioned change and evaluation evidence, not participate in the trusted compiler path. Do not migrate existing users or release packages merely by merging these proposals.

## Global acceptance

- No regressions in v1 public contracts, dialect query goldens, multi-fact and PII checks.
- No unknown or unapproved mapping, incomplete lineage or missing strict write authorization is represented as executable.
- Deterministic digests, versioned contracts, actionable diagnostics and native/WASM parity for supported capabilities.
- Pilot uses permitted data and reviewed mappings; document coverage and run independently reproducible tests.
