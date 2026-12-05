# Capability: Typed Schema Catalog

## ADDED Requirements

### Requirement: Typed target validation
The catalog SHALL expose target nullability, type precision, generated/default values and key constraints; unknown metadata SHALL NOT be treated as proof of compatibility.

#### Scenario: Typed target validation acceptance
- **WHEN** A mapping writes a nullable string to a non-null integer without a validated cast
- **THEN** Compilation returns actionable incompatibility diagnostics and no executable write.

### Requirement: Legacy and dialect identity
Legacy name-only catalogs SHALL remain valid for existing query APIs; identifier normalization SHALL honor dialect and quoting rules.

#### Scenario: Legacy and dialect identity acceptance
- **WHEN** A quoted mixed-case PostgreSQL field and a legacy incomplete catalog are supplied
- **THEN** Exact qualified identity is preserved and completeness is reported without inventing types or keys.
