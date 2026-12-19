## Context
Public Rust/WASM engine; verify current contracts before implementation.

## Goals / Non-Goals
Make current lineage and policy capabilities independently understandable. No SQL execution or private data ingestion.

## Decisions
Audit public interfaces; distinguish column lineage from relation-level policy; move vertical adapter detail into docs/adapters; add contributing, issue/PR templates, llms.txt and tested MCP examples; distinguish planned from shipped features.

## Risks / Trade-offs
Every advertised command runs against pinned release; no unsupported ACL claims or private references; independent documentation review. Preserve compatibility or explicitly version breaking contracts. Roll back to the last reviewed release if gates fail.
