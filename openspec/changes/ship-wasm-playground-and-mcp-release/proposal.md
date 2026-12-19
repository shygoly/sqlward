## Why
Provide real browser WASM demos and reproducible MCP distribution.

## What Changes
- Build static playground with five synthetic examples using actual WASM APIs; test offline after assets load and no external data transmission; verify npm wasm/sdk/glue packaging, SBOM and platform binaries; validate official registry metadata and OIDC publishing in dry run; owner approves actual release.

## Capabilities
### New Capabilities
- `ship-wasm-playground-and-mcp-release`: Developer onboarding.

## Impact
Priority P0; proposed scope, not shipped. Preserve offline operation, zero Python and existing CI. No production gateway or release authorization.
