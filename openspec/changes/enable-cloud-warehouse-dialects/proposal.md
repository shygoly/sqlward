## Why
Evaluate DuckDB, Snowflake and BigQuery without overstating support.

## What Changes
- Audit pinned parser support per dialect; add explicit capability matrix and dialect-specific binding, lineage and policy fixtures; reject unsupported constructs; promote each dialect independently only after review.

## Capabilities
### New Capabilities
- `enable-cloud-warehouse-dialects`: Dialect expansion.

## Impact
Priority P1; proposed scope, not shipped. Preserve offline operation, zero Python and existing CI. No production gateway or release authorization.
