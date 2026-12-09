## Context
Public Rust/WASM engine; verify current contracts before implementation.

## Goals / Non-Goals
Provide real browser WASM demos and reproducible MCP distribution. No SQL execution or private data ingestion.

## Decisions
Build static playground with five synthetic examples using actual WASM APIs; test offline after assets load and no external data transmission; verify npm wasm/sdk/glue packaging, SBOM and platform binaries; validate official registry metadata and OIDC publishing in dry run; owner approves actual release.

## Risks / Trade-offs
Browser tests against real WASM; package install smoke tests; CI and secret scans pass; registry identity verified; no release or credential changes without owner approval. Preserve compatibility or explicitly version breaking contracts. Roll back to the last reviewed release if gates fail.
