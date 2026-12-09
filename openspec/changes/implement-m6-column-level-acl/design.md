## Context
Public Rust/WASM engine; verify current contracts before implementation.

## Goals / Non-Goals
Connect column lineage to deterministic authorization for v0.4.0. No SQL execution or private data ingestion.

## Decisions
Version catalog and policy contracts; resolve direct and indirect dependencies including predicates, joins, grouping, ordering, views and wildcards; bind trusted principal and catalog digest; deny forbidden dependencies and return NEED_CONTEXT for unresolved dependencies; preserve existing relation rules and receipts; never execute SQL.

## Risks / Trade-offs
Synthetic allow/deny/unknown fixtures including aliases, CTEs, nested queries and missing catalog; native/WASM parity; no false allow on frozen high-risk fixtures; independent review; no claim of row-level enforcement. Preserve compatibility or explicitly version breaking contracts. Roll back to the last reviewed release if gates fail.
