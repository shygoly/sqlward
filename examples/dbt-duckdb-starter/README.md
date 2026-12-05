# dbt + DuckDB + SqlWard PR Gate Starter

A minimal, zero-warehouse-credentials template demonstrating:
- **Local DuckDB dbt project** (`seeds/raw_orders.csv` → `stg_orders` → `mart_daily_revenue`)
- **Automated PR Lineage Diff & Blast-Radius Comments** via [`shygoly/sqlward@v1`](https://github.com/marketplace/actions/sqlward-sql-lineage-security-gate)
- **Strict Table & PII Column-ACL SQL Guardrails** via [`sqlward-policy.json`](sqlward-policy.json)
- **AI Coding Agent Ready**: pre-wired [`.mcp.json`](.mcp.json) (`npx -y @szdatatalk/sqlward-mcp`), [`AGENTS.md`](AGENTS.md) (Context7 `/shygoly/sqlward`), and one-line Skill installation:

```bash
npx skills add shygoly/sqlward
```

## Try It in 60 Seconds

1. Copy this directory into a new GitHub repository (or fork `shygoly/sqlward`).
2. Open a Pull Request that:
   - Renames or adds a column in `models/staging/stg_orders.sql` → SqlWard posts a sticky PR comment showing the column-level lineage diff and downstream blast radius (`mart_daily_revenue`, hop 1).
   - Or adds a query `SELECT ssn FROM raw.customers;` under `sql/` → SqlWard blocks the PR with `POLICY_DENIED_SENSITIVITY_LABEL`.
3. Optional local run without dbt installed (uses the bundled `target/manifest.json` and `target/catalog.json`):

```bash
npm install --no-save @szdatatalk/sqlward
node --input-type=module -e '
  import fs from "node:fs";
  import { analyzeDbtBatched } from "@szdatatalk/sqlward";
  const snap = await analyzeDbtBatched({
    manifest: fs.readFileSync("target/manifest.json", "utf8"),
    catalog: fs.readFileSync("target/catalog.json", "utf8"),
  });
  console.log({
    status: snap.status,
    snapshot_id: snap.snapshot_id,
    nodes: snap.nodes.length,
    inferred_edges: snap.edges.inferred.length,
    protected_decision_allowed: snap.protected_decision_allowed,
  });
'
```
