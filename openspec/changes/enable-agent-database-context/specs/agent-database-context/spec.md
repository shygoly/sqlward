## ADDED Requirements
### Requirement: Grounded agent context
The engine SHALL return bounded context and impact evidence grounded in supplied catalog and SQL artifacts.

#### Scenario: Unknown dependency
- **WHEN** a dependency cannot be resolved
- **THEN** the engine reports unknown rather than inventing a relationship.

#### Scenario: Catalog change
- **WHEN** the catalog digest changes
- **THEN** stale context is invalidated.
