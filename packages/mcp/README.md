# `@szdatatalk/sqlward-mcp`

Zero-compile `npx` **Model Context Protocol (MCP)** stdio server for **SqlWard** — offline Pure-Rust WebAssembly column-level SQL lineage (8 dialects), fail-closed M6 SQL security guardrails, and dbt blast-radius analysis.

> Zero SQL execution · Zero database credentials · Zero Python or Rust compilation required.

## Quick Start (`npx`)

```bash
npx -y @szdatatalk/sqlward-mcp
```

### Claude Code / Cursor / Windsurf / Antigravity MCP Config

```json
{
  "mcpServers": {
    "sqlward": {
      "command": "npx",
      "args": ["-y", "@szdatatalk/sqlward-mcp"]
    }
  }
}
```

## Available Read-Only Tools

| Tool | Description |
| --- | --- |
| `sqlward_parse_column` | Extract deterministic column-level SQL lineage (`DIRECT`/`INDIRECT`) across 8 dialects (`postgres`, `mysql`, `doris`, `starrocks`, `oracle`, `spark`, `hive`, `tsql`). |
| `sqlward_evaluate_policy` | Fail-closed M6 SQL security guardrail (blocks writes, DDL, dynamic SQL, locking hints, disallowed functions, and direct/transitive PII column leaks). |
| `sqlward_column_impact` | Traverse upstream provenance or downstream impact for a `(table, column)` origin from SQL. |
| `sqlward_dbt_analyze` | Analyze dbt `manifest.json` + optional `catalog.json` / `run_results.json` offline with automatic slimming & batching. |
| `sqlward_dbt_diff` | Compute structural & column-level lineage diff between base and head dbt snapshots. |
| `sqlward_dbt_impact` | Compute bounded downstream/upstream blast-radius impact from a dbt node. |
| `sqlward_version_info` | Return runtime version, supported dialects, and input byte limits. |

## License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
