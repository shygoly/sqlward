# Change: Separate Ontology and Mapping

## Why

OntologySnapshot v1 combines objects, logical tables, physical relation bindings, dialect, mappings and joins. ETL needs one ontology reusable across multiple independently versioned source and target catalogs.

## What Changes

Define OntologyDefinition (entity, event, attribute, semantic type, relation, identity, units, constraints; analytics extensions remain optional), SchemaSnapshot and SemanticMappingSet with stable IDs, version/digest references and explicit binding direction. Compile a legacy v1 snapshot through a lossless compatibility adapter; use explicit diagnostics for concepts unsupported by v1. No requirement for RDF/OWL or general-purpose reasoning in this phase.

## Dependencies

Priority: P0. Prerequisites: `extract-shared-semantic-core`

## Impact

- New capability delta: `specs/decouple-ontology-and-schema-mapping/spec.md` (unique capability; integrate with existing semantic-compiler specifications at implementation/archive time).
- Existing public v1 Rust, CLI, npm and WASM behavior remains compatible unless a separately documented safety fix requires a versioned change.
- This proposal does not authorize implementation, external deployment, package publication or database access.
