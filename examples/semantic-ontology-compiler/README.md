# Deterministic Semantic Ontology Compiler Example (`sqlward-semantic`)

Demonstrates SqlWard's two-tier AI Agent workflow:

- **Tier 1 (Default — Zero Raw SQL Generation)**: An LLM translates natural language into a bounded `SemanticQuery` JSON object, and `SqlWard` deterministically compiles `(OntologySnapshot, PhysicalSchema, PolicySnapshot, SemanticQuery)` offline in Rust/WASM via `prepareSemanticSnapshot` + `compileSemanticQuery`.
- **Tier 2 (Ad-Hoc Fallback)**: When a question requires constructs outside the ontology (such as recursive CTEs or unmodeled tables), the agent falls back to read-only SQL guarded by `bind` + `evaluatePolicyPrepared`.

## Run Locally

```bash
SQLWARD_WASM_PATH="$PWD/native/target/wasm32-unknown-unknown/release/sqlward_wasm.wasm" \
  node examples/semantic-ontology-compiler/compile-demo.mjs
```

## Contracts

- [`contracts/ontology-snapshot.v1.schema.json`](../../contracts/ontology-snapshot.v1.schema.json)
- [`contracts/semantic-query.v1.schema.json`](../../contracts/semantic-query.v1.schema.json)
- [`contracts/compile-semantic-result.v1.schema.json`](../../contracts/compile-semantic-result.v1.schema.json)
