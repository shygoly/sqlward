import { parentPort, workerData } from "node:worker_threads";
import { instantiateWasm } from "./index.js";

async function main() {
  const { operation, payload, wasmPath } = workerData;
  if (operation === "__spin_for_cancel_test__") {
    // Deliberate busy loop to prove host worker termination works cleanly
    while (true) {
      Math.imul(1234567, 890123);
    }
  }
  const wasm = await instantiateWasm(wasmPath);
  let result;
  if (operation === "graphDigest") {
    result = wasm.graphDigestFromEdges(payload.edges);
  } else if (operation === "impactDownstream") {
    result = wasm.impactDownstream(payload.edges, payload.originTable, payload.originColumn);
  } else if (operation === "impactUpstream") {
    result = wasm.impactUpstream(payload.edges, payload.originTable, payload.originColumn);
  } else if (operation === "parseColumn") {
    result = wasm.parseColumn(payload);
  } else if (operation === "evaluatePolicy") {
    result = wasm.evaluatePolicy(payload);
  } else if (operation === "verifyReceipt") {
    result = wasm.verifyReceipt(payload);
  } else if (operation === "verifyWorkflowEvidence") {
    result = wasm.verifyWorkflowEvidence(payload);
  } else if (operation === "bind") {
    result = wasm.bind(payload);
  } else if (operation === "analyzeDbt") {
    result = wasm.analyzeDbt(payload);
  } else if (operation === "diffDbt") {
    result = wasm.diffDbt(payload);
  } else if (operation === "impactDbt") {
    result = wasm.impactDbt(payload);
  } else if (operation === "profileOmop") {
    result = wasm.profileOmop(payload);
  } else if (operation === "analyzeMappingImpact") {
    result = wasm.analyzeMappingImpact(payload);
  } else if (operation === "queryRobotImpact") {
    result = wasm.queryRobotImpact(payload);
  } else if (operation === "verifyInterop") {
    result = wasm.verifyInterop(payload);
  } else if (operation === "retrieveContext") {
    result = wasm.retrieveContext(payload);
  } else {
    throw new Error(`unsupported WASM worker operation: ${operation}`);
  }
  parentPort.postMessage({ ok: true, result });
}

main().catch((err) => {
  parentPort.postMessage({ ok: false, error: String(err?.message || err) });
});
