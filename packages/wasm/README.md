# `@szdatatalk/sqlward`

Zero-Python, offline WebAssembly runtime for **SqlWard** (`v0.3.x`).

Deterministic static SQL analysis with zero runtime dependencies and zero SQL execution:

- **8 SQL dialects**: Postgres, MySQL, T-SQL, Oracle, Hive, Spark, Doris, StarRocks.
- **Column-level lineage & impact**: `parseColumn`, `graphDigestFromEdges`, `impactDownstream`, `impactUpstream`.
- **Security policy & replayable evidence**: `preparePolicySnapshot`, `evaluatePolicyPrepared`, `evaluatePolicy`, `verifyReceipt`, `verifyWorkflowEvidence`.
- **Pure-Rust domain adapters**: `bind`, `analyzeDbt`, `analyzeDbtBatched`, `diffDbt`, `impactDbt`, `profileOmop`, `analyzeMappingImpact`, `queryRobotImpact`, `verifyInterop`.
- **Bounded worker execution**: `runWasmWorker` runs analysis in a terminable `node:worker_threads` worker with `AbortSignal`, timeout, and a 1 MiB payload cap.

## Install

```bash
npm install @szdatatalk/sqlward
```

Requires Node.js >= 20.

## Quick start

```js
import { instantiateWasm, runWasmWorker } from "@szdatatalk/sqlward";

const wasm = await instantiateWasm();

const lineage = wasm.parseColumn({
  dialect: "postgres",
  sql: "INSERT INTO dws.order_summary (user_id, total_amt) SELECT o.user_id, SUM(o.amount) FROM ods.orders o GROUP BY o.user_id",
  catalogSchema: { "ods.orders": ["user_id", "amount"] },
});

console.log(lineage.status, lineage.graphDigest, lineage.statements);

// 1) Startup (trusted platform): compile governance schema + PII labels once
const trustedSnapshot = {
  policyId: "pol-ai-readonly",
  policyVersion: "1.0.0",
  profile: "read-only",
  deniedLabels: ["PII"],
  enforceColumnAcl: true,
  relations: {
    "ods.orders": { kind: "table", sensitivityLabels: [], columns: ["order_id", "cust_id", "amount"] },
    "ods.customers": {
      kind: "table",
      sensitivityLabels: [],
      columns: ["cust_id", "city", "phone"],
      columnLabels: { phone: ["PII"] },
    },
  },
};
const { handle } = wasm.preparePolicySnapshot({ tenantId: "t1", snapshot: trustedSnapshot });

// 2) Per request: catch a cross-CTE aliased PII leak inside WHERE (not even in the outer SELECT)
const gate = wasm.evaluatePolicyPrepared({
  handle,
  dialect: "postgres",
  principal: { principalId: "u1", tenantId: "t1", roles: ["analyst"] },
  sql: `
    WITH base AS (
      SELECT cust_id, city, phone AS contact_key FROM ods.customers
    )
    SELECT o.order_id, b.city
    FROM ods.orders o
    JOIN base b ON o.cust_id = b.cust_id
    WHERE b.contact_key LIKE '138%'
  `,
});
console.log(gate.decision, gate.reasonCodes); // "DENY" ["POLICY_DENIED_SENSITIVITY_LABEL"]

// Or run one-shot policy evaluation inside a bounded worker thread with cancellation support
const controller = new AbortController();
const workerResult = await runWasmWorker(
  "evaluatePolicy",
  {
    dialect: "postgres",
    sql: "WITH purged AS (DELETE FROM ods.orders RETURNING order_id) SELECT count(*) FROM purged",
    snapshot: trustedSnapshot,
    principal: { principalId: "u1", tenantId: "t1", roles: ["analyst"] },
  },
  { timeoutMs: 5000, signal: controller.signal },
);
console.log(workerResult.decision, workerResult.reasonCodes); // "DENY" ["POLICY_DENIED_WRITE_STATEMENT"]
```

## License

Apache-2.0
