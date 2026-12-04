# `@szdatatalk/sqlward`

Zero-Python, offline WebAssembly runtime for **SqlWard** (`v0.3.2`).

Deterministic static SQL analysis with zero runtime dependencies and zero SQL execution:

- **8 SQL dialects**: Postgres, MySQL, T-SQL, Oracle, Hive, Spark, Doris, StarRocks.
- **Column-level lineage & impact**: `parseColumn`, `graphDigestFromEdges`, `impactDownstream`, `impactUpstream`.
- **Security policy & replayable evidence**: `evaluatePolicy`, `preparePolicySnapshot`, `evaluatePolicyPrepared`, `evictPolicySnapshot`, `verifyReceipt`, `verifyWorkflowEvidence`.
- **Pure-Rust domain adapters**: `bind`, `analyzeDbt`, `diffDbt`, `impactDbt`, `profileOmop`, `analyzeMappingImpact`, `queryRobotImpact`, `verifyInterop`, `retrieveContext`.
- **Bounded worker execution**: `runWasmWorker` runs analysis in a terminable `node:worker_threads` worker with `AbortSignal`, timeout, and a 1 MiB payload cap.

## Install

```bash
npm install @szdatatalk/sqlward
```

Requires Node.js >= 20 (or modern browsers / Web Workers via `@szdatatalk/sqlward/browser`).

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

// Or run inside a bounded worker thread with cancellation support
const controller = new AbortController();
const workerResult = await runWasmWorker(
  "evaluatePolicy",
  {
    dialect: "postgres",
    sql: "DELETE FROM ods.orders",
    snapshot: {
      policyId: "pol-1",
      policyVersion: "1.0.0",
      profile: "read-only",
      relations: { "ods.orders": { kind: "table", sensitivityLabels: [] } },
    },
    principal: { principalId: "u1", tenantId: "t1", roles: ["analyst"] },
  },
  { timeoutMs: 5000, signal: controller.signal },
);
console.log(workerResult.decision); // "DENY"
```

## Browser / Vite / Web Worker usage (zero Node built-ins)

```js
import { instantiateWasm } from "@szdatatalk/sqlward/browser";
import wasmUrl from "@szdatatalk/sqlward/wasm/sqlward_wasm.wasm?url";

const wasm = await instantiateWasm(wasmUrl);
console.log(wasm.versionInfo());
```

## License

Apache-2.0
