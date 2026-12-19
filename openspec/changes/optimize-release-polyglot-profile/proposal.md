## Why
Measure parser correctness and release performance before changing optimization profiles.

## What Changes
- Inspect native Cargo profiles; compare existing and optimized profiles with locked dependencies; compare PostgreSQL syntax acceptance against pinned libpg_query on licensed synthetic fixtures, separating syntax acceptance from policy authorization.

## Capabilities
### New Capabilities
- `optimize-release-polyglot-profile`: Release performance.

## Impact
Priority P0; proposed scope, not shipped. Preserve offline operation, zero Python and existing CI. No production gateway or release authorization.
