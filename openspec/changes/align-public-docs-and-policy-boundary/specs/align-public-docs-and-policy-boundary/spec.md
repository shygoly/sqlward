## ADDED Requirements
### Requirement: Public documentation
The system SHALL make current lineage and policy capabilities independently understandable.

#### Scenario: Acceptance evidence
- **WHEN** the proposed capability is evaluated against pinned fixtures and contracts
- **THEN** Every advertised command runs against pinned release; no unsupported ACL claims or private references; independent documentation review.

#### Scenario: Unverified behavior
- **WHEN** required evidence is missing or a gate fails
- **THEN** the capability SHALL NOT be promoted or advertised as verified.
