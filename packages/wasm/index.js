/**
 * Offline Node & WASM runtime SDK (`@sqlward/wasm`, v0.3.0).
 *
 * Zero Python dependency, zero compiler required at runtime, zero network access.
 * Executes `sqlward_wasm.wasm` directly in-process or inside a terminable
 * `node:worker_threads` Worker with 1 MiB byte bounds for 8-dialect SQL parsing,
 * column lineage, graph digest/impact, M6 policy/receipt/workflow verification,
 * and pure-Rust domain adapters (bind, dbt, OMOP, robot, interop). Never executes SQL.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";

export const PROMOTED = true;
export const CONTRACT_VERSION = "0.3.0";
export const MAX_WASM_INPUT_BYTES = 1_048_576;

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export function defaultWasmPath() {
  if (process.env.SQLWARD_WASM_PATH) {
    return process.env.SQLWARD_WASM_PATH;
  }
  if (process.env.LINEAGEKIT_WASM_PATH) {
    return process.env.LINEAGEKIT_WASM_PATH;
  }
  const candidates = [
    path.resolve(__dirname, "../../evidence/phase2/artifacts/wasm/sqlward_wasm.wasm"),
    path.resolve(__dirname, "../../native/target/wasm32-unknown-unknown/release/sqlward_wasm.wasm"),
    path.resolve(__dirname, "../../native/target/wasm32-unknown-unknown/debug/sqlward_wasm.wasm"),
    path.resolve(__dirname, "../../evidence/phase2/artifacts/wasm/lineagekit_wasm.wasm"),
    path.resolve(__dirname, "../../native/target/wasm32-unknown-unknown/release/lineagekit_wasm.wasm"),
    path.resolve(__dirname, "../../native/target/wasm32-unknown-unknown/debug/lineagekit_wasm.wasm"),
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  return candidates[0];
}

export function edgeKey(edge) {
  return [
    edge.sourceTable,
    edge.sourceColumn,
    edge.targetTable,
    edge.targetColumn,
    edge.dependencyType,
    edge.relation,
    edge.maskingApplied === true ? "true" : "false",
  ].join("|");
}

export function compareEdges(actual, expectedDirect, expectedIndirect) {
  const expected = new Set([
    ...expectedDirect.map((e) =>
      edgeKey({ ...e, dependencyType: "Direct", maskingApplied: !!e.maskingApplied }),
    ),
    ...expectedIndirect.map((e) =>
      edgeKey({ ...e, dependencyType: "Indirect", maskingApplied: !!e.maskingApplied }),
    ),
  ]);
  const actualKeys = new Set(actual.map(edgeKey));
  const missing = [...expected].filter((k) => !actualKeys.has(k)).sort();
  const unexpected = [...actualKeys].filter((k) => !expected.has(k)).sort();
  return {
    matchCount: [...expected].filter((k) => actualKeys.has(k)).length,
    missingInActual: missing,
    unexpectedInActual: unexpected,
    isMatch: missing.length === 0 && unexpected.length === 0,
  };
}

function makeStubImports() {
  const noop = () => 0;
  const nsProxy = new Proxy(
    {},
    {
      get: () => noop,
    },
  );
  return new Proxy(
    {},
    {
      get: () => nsProxy,
    },
  );
}

/**
 * Instantiate `lineagekit_wasm.wasm` from bytes or file path with zero external glue.
 */
export async function instantiateWasm(wasmSource = defaultWasmPath()) {
  const bytes =
    wasmSource instanceof Uint8Array || wasmSource instanceof ArrayBuffer
      ? wasmSource
      : fs.readFileSync(wasmSource);
  const { instance } = await WebAssembly.instantiate(bytes, makeStubImports());
  const ex = instance.exports;
  const wasmAlloc = ex.sw_wasm_alloc || ex.lk_wasm_alloc;
  const wasmDealloc = ex.sw_wasm_dealloc || ex.lk_wasm_dealloc;
  const wasmLastPtr = ex.sw_wasm_last_ptr || ex.lk_wasm_last_ptr;
  const wasmLastLen = ex.sw_wasm_last_len || ex.lk_wasm_last_len;
  const wasmMaxInputBytes = ex.sw_wasm_max_input_bytes || ex.lk_wasm_max_input_bytes;
  const wasmGraphDigest = ex.sw_wasm_graph_digest || ex.lk_wasm_graph_digest;
  const wasmImpactDownstream = ex.sw_wasm_impact_downstream || ex.lk_wasm_impact_downstream;
  const wasmImpactUpstream = ex.sw_wasm_impact_upstream || ex.lk_wasm_impact_upstream;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", { fatal: true });

  function writeUtf8(str) {
    const encoded = encoder.encode(str);
    if (encoded.byteLength > MAX_WASM_INPUT_BYTES) {
      throw new RangeError("WASM_INPUT_TOO_LARGE: payload exceeds 1 MiB limit");
    }
    if (encoded.byteLength === 0) {
      return { ptr: 0, len: 0 };
    }
    const ptr = wasmAlloc(encoded.byteLength);
    if (!ptr) {
      throw new RangeError("WASM_ALLOC_FAILED: allocation refused by linear-memory cap");
    }
    new Uint8Array(ex.memory.buffer, ptr, encoded.byteLength).set(encoded);
    return { ptr, len: encoded.byteLength };
  }

  function freeBuf({ ptr, len }) {
    if (ptr && len > 0) {
      wasmDealloc(ptr, len);
    }
  }

  function readLastResult() {
    const ptr = wasmLastPtr();
    const len = wasmLastLen();
    return decoder.decode(new Uint8Array(ex.memory.buffer, ptr, len));
  }

  function normalizeEdgesPayload(edges) {
    if (typeof edges === "string") return edges;
    if (!Array.isArray(edges)) return JSON.stringify(edges);
    return JSON.stringify(
      edges.map((e) => ({
        ...e,
        dependencyType:
          typeof e?.dependencyType === "string" ? e.dependencyType.toUpperCase() : e?.dependencyType,
      })),
    );
  }

  function callSingleJson(fn, payload) {
    if (typeof fn !== "function") {
      throw new Error("WASM_EXPORT_MISSING: rebuild sqlward_wasm.wasm >= 0.3.0");
    }
    const json = typeof payload === "string" ? payload : JSON.stringify(payload);
    const buf = writeUtf8(json);
    try {
      const rc = fn(buf.ptr, buf.len);
      const text = readLastResult();
      if (rc !== 0) throw new Error(text);
      return JSON.parse(text);
    } finally {
      freeBuf(buf);
    }
  }

  return {
    promoted: true,
    maxInputBytes: Number(wasmMaxInputBytes()),
    versionInfo() {
      if (typeof ex.sw_wasm_version_info !== "function") {
        return { version: CONTRACT_VERSION, promoted: true, sqlParseInWasm: false };
      }
      const rc = ex.sw_wasm_version_info();
      const text = readLastResult();
      if (rc !== 0) throw new Error(text);
      return JSON.parse(text);
    },
    parseColumn(request) {
      return callSingleJson(ex.sw_wasm_parse_column, request);
    },
    evaluatePolicy(request) {
      return callSingleJson(ex.sw_wasm_policy_eval, request);
    },
    verifyReceipt(request) {
      return callSingleJson(ex.sw_wasm_receipt_verify, request);
    },
    verifyWorkflowEvidence(bundle) {
      return callSingleJson(ex.sw_wasm_workflow_verify, bundle);
    },
    bind(request) {
      return callSingleJson(ex.sw_wasm_bind, request);
    },
    analyzeDbt(request) {
      return callSingleJson(ex.sw_wasm_dbt_analyze, request);
    },
    profileOmop(request) {
      return callSingleJson(ex.sw_wasm_omop_profile, request);
    },
    analyzeMappingImpact(request) {
      return callSingleJson(ex.sw_wasm_mapping_impact, request);
    },
    queryRobotImpact(query) {
      return callSingleJson(ex.sw_wasm_robot_impact, query);
    },
    verifyInterop(request) {
      return callSingleJson(ex.sw_wasm_interop_verify, request);
    },
    graphDigestFromEdges(edges) {
      const json = normalizeEdgesPayload(edges);
      const buf = writeUtf8(json);
      try {
        const rc = wasmGraphDigest(buf.ptr, buf.len);
        const text = readLastResult();
        if (rc !== 0) throw new Error(text);
        return text;
      } finally {
        freeBuf(buf);
      }
    },
    impactDownstream(edges, originTable, originColumn) {
      const json = normalizeEdgesPayload(edges);
      const bEdges = writeUtf8(json);
      const bTbl = writeUtf8(originTable);
      const bCol = writeUtf8(originColumn);
      try {
        const rc = wasmImpactDownstream(
          bEdges.ptr,
          bEdges.len,
          bTbl.ptr,
          bTbl.len,
          bCol.ptr,
          bCol.len,
        );
        const text = readLastResult();
        if (rc !== 0) throw new Error(text);
        return JSON.parse(text);
      } finally {
        freeBuf(bEdges);
        freeBuf(bTbl);
        freeBuf(bCol);
      }
    },
    impactUpstream(edges, originTable, originColumn) {
      const json = normalizeEdgesPayload(edges);
      const bEdges = writeUtf8(json);
      const bTbl = writeUtf8(originTable);
      const bCol = writeUtf8(originColumn);
      try {
        const rc = wasmImpactUpstream(
          bEdges.ptr,
          bEdges.len,
          bTbl.ptr,
          bTbl.len,
          bCol.ptr,
          bCol.len,
        );
        const text = readLastResult();
        if (rc !== 0) throw new Error(text);
        return JSON.parse(text);
      } finally {
        freeBuf(bEdges);
        freeBuf(bTbl);
        freeBuf(bCol);
      }
    },
  };
}

/**
 * Execute WASM analysis inside a terminable worker thread (`AbortSignal` + `timeoutMs`).
 */
export function runWasmWorker(operation, payload, options = {}) {
  const { timeoutMs = 5000, signal, wasmPath = defaultWasmPath() } = options;
  const workerScript = path.join(__dirname, "wasm-worker.js");

  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error("WASM_CANCELLED"));
      return;
    }
    const rawJson =
      typeof payload === "string"
        ? payload
        : typeof payload?.edges === "string"
          ? payload.edges
          : JSON.stringify(payload ?? {});
    if (Buffer.byteLength(rawJson, "utf8") > MAX_WASM_INPUT_BYTES) {
      reject(new RangeError("WASM_INPUT_TOO_LARGE: payload exceeds 1 MiB limit"));
      return;
    }

    const worker = new Worker(workerScript, {
      workerData: { operation, payload, wasmPath },
    });
    let settled = false;
    let cancelReason = null;

    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal) signal.removeEventListener("abort", onAbort);
      if (err) reject(err);
      else resolve(val);
    };

    const onAbort = () => {
      cancelReason = "WASM_CANCELLED";
      worker.terminate().finally(() => finish(new Error("WASM_CANCELLED")));
    };
    if (signal) signal.addEventListener("abort", onAbort, { once: true });

    const timer = setTimeout(() => {
      cancelReason = "WASM_TIMEOUT";
      worker.terminate().finally(() => finish(new Error("WASM_TIMEOUT")));
    }, timeoutMs);

    worker.once("message", (msg) => {
      if (cancelReason) {
        finish(new Error(cancelReason));
        return;
      }
      if (msg?.ok) finish(null, msg.result);
      else finish(new Error(msg?.error || "WASM_WORKER_ERROR"));
    });
    worker.once("error", (err) => {
      if (cancelReason) finish(new Error(cancelReason));
      else finish(err);
    });
    worker.once("exit", (code) => {
      if (!settled) {
        if (cancelReason) finish(new Error(cancelReason));
        else if (code !== 0) finish(new Error(`WASM_WORKER_EXIT_${code}`));
      }
    });
  });
}
