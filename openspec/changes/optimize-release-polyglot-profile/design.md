## Context
Public Rust/WASM engine; verify current contracts before implementation.

## Goals / Non-Goals
Measure parser correctness and release performance before changing optimization profiles. No SQL execution or private data ingestion.

## Decisions
Inspect native Cargo profiles; compare existing and optimized profiles with locked dependencies; compare PostgreSQL syntax acceptance against pinned libpg_query on licensed synthetic fixtures, separating syntax acceptance from policy authorization.

## Risks / Trade-offs
Record clean build time, peak RSS, raw/gzip WASM bytes, warm/cold P50/P95/P99 and correctness disagreements; reject unexplained regressions; retain rollback profile. Preserve compatibility or explicitly version breaking contracts. Roll back to the last reviewed release if gates fail.
