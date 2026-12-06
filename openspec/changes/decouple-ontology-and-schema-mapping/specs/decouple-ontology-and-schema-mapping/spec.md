# Capability: Separate Ontology and Mapping

## ADDED Requirements

### Requirement: Independent semantic assets
OntologyDefinition SHALL NOT require physical table names or dialect. Mapping sets SHALL bind ontology and catalog versions by stable identifiers and reject dangling references.

#### Scenario: Independent semantic assets acceptance
- **WHEN** Two distinct schemas map to the same Patient entity
- **THEN** Each mapping validates independently against the same ontology digest and may change without changing that digest.

### Requirement: Legacy round trip
A v1 adapter SHALL preserve all supported objects, metric specifications, links, priority, normalization, extensions and dialect behavior.

#### Scenario: Legacy round trip acceptance
- **WHEN** An existing OntologySnapshot v1 is prepared through the adapter
- **THEN** The existing query contract remains usable; unsupported new constructs cannot be silently lowered to v1.
