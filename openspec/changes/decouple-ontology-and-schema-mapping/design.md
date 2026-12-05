# Design: Separate Ontology and Mapping

## Context

OntologySnapshot v1 combines objects, logical tables, physical relation bindings, dialect, mappings and joins. ETL needs one ontology reusable across multiple independently versioned source and target catalogs.

## Decision

Define OntologyDefinition (entity, event, attribute, semantic type, relation, identity, units, constraints; analytics extensions remain optional), SchemaSnapshot and SemanticMappingSet with stable IDs, version/digest references and explicit binding direction. Compile a legacy v1 snapshot through a lossless compatibility adapter; use explicit diagnostics for concepts unsupported by v1. No requirement for RDF/OWL or general-purpose reasoning in this phase.

## Dependencies and boundaries

`extract-shared-semantic-core`

Use Rust for deterministic compilation and WASM for portable offline use. Keep AI-generated candidates, approval, persistent storage, live connectors and orchestration in upstream systems such as DataGovernance. Reuse SQLWard's existing parser, binding, lineage and policy interfaces rather than duplicate them. Maintain explicit compatibility and resource limits.

## Verification and rollout

- Independent semantic assets: Two distinct schemas map to the same Patient entity; expected: Each mapping validates independently against the same ontology digest and may change without changing that digest.
- Legacy round trip: An existing OntologySnapshot v1 is prepared through the adapter; expected: The existing query contract remains usable; unsupported new constructs cannot be silently lowered to v1.

Require reviewed contracts, negative cases, native/WASM parity where applicable and reproducible evidence before marking implementation complete. No release or runtime migration is implied by accepting this change.
