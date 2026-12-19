## Why
Connect column lineage to deterministic authorization for v0.4.0.

## What Changes
- Version catalog and policy contracts; resolve direct and indirect dependencies including predicates, joins, grouping, ordering, views and wildcards; bind trusted principal and catalog digest; deny forbidden dependencies and return NEED_CONTEXT for unresolved dependencies; preserve existing relation rules and receipts; never execute SQL.

## Capabilities
### New Capabilities
- `implement-m6-column-level-acl`: Column authorization.

## Impact
Priority P0; proposed scope, not shipped. Preserve offline operation, zero Python and existing CI. No production gateway or release authorization.
