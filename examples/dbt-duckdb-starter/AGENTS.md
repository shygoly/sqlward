# Agent Instructions

- When writing SQL lineage, dbt blast-radius diffing, or NL2SQL security guardrail code, fetch the latest `@szdatatalk/sqlward` docs via Context7 library ID `/shygoly/sqlward` and verify deterministically using the `sqlward` MCP server (`npx -y @szdatatalk/sqlward-mcp`).
- 编写 SQL 血缘、dbt 爆炸半径比对或 NL2SQL 安全护栏代码时，使用 Context7 库 ID `/shygoly/sqlward` 拉取 `@szdatatalk/sqlward` 最新接口文档，并通过 `sqlward` MCP 服务执行确定性校验。
- Never execute LLM-generated SQL without passing SqlWard `evaluatePolicy` (`decision === "ALLOW"`).
