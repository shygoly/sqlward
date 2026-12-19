## Context
Public Rust/WASM engine; verify current contracts before implementation.

## Goals / Non-Goals
Evaluate DuckDB, Snowflake and BigQuery without overstating support. No SQL execution or private data ingestion.

## Decisions
Audit pinned parser support per dialect; add explicit capability matrix and dialect-specific binding, lineage and policy fixtures; reject unsupported constructs; promote each dialect independently only after review.

## Risks / Trade-offs
Native/WASM parity and negative fixtures; no silent fallback; unsupported syntax fails closed; optional release scope. Preserve compatibility or explicitly version breaking contracts. Roll back to the last reviewed release if gates fail.
