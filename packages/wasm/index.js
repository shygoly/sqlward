/**
 * Offline Node & WASM runtime SDK (`@szdatatalk/sqlward`, v0.3.2).
 *
 * Zero Python dependency, zero compiler required at runtime, zero network access.
 * Executes `sqlward_wasm.wasm` directly in-process or inside a terminable
 * `node:worker_threads` Worker with 1 MiB byte bounds for single-SQL calls and
 * 8 MiB + lossless manifest slimming + automatic model batching for dbt projects.
 * Never executes SQL.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";

import {
  PROMOTED,
  CONTRACT_VERSION,
  MAX_WASM_INPUT_BYTES,
  MAX_WASM_DBT_INPUT_BYTES,
  slimDbtManifest,
  slimDbtCatalog,
  edgeKey,
  compareEdges,
  utf8ByteLength,
  makeStubImports,
  bindWasmInstance,
  runBatchedDbtCore,
} from "./core.js";

export {
  PROMOTED,
  CONTRACT_VERSION,
  MAX_WASM_INPUT_BYTES,
  MAX_WASM_DBT_INPUT_BYTES,
  slimDbtManifest,
  slimDbtCatalog,
  edgeKey,
  compareEdges,
};

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const sealWasmCache = new Map();

function getCachedSealWasm(wasmPath) {
  if (!sealWasmCache.has(wasmPath)) {
    const p = instantiateWasm(wasmPath).catch((err) => {
      sealWasmCache.delete(wasmPath);
      throw err;
    });
    sealWasmCache.set(wasmPath, p);
  }
  return sealWasmCache.get(wasmPath);
}

export function defaultWasmPath() {
  if (process.env.SQLWARD_WASM_PATH) {
    return process.env.SQLWARD_WASM_PATH;
  }
  if (process.env.LINEAGEKIT_WASM_PATH) {
    return process.env.LINEAGEKIT_WASM_PATH;
  }
  const candidates = [
    path.resolve(__dirname, "wasm/sqlward_wasm.wasm"),
    path.resolve(__dirname, "sqlward_wasm.wasm"),
    path.resolve(__dirname, "../../dist/sqlward_wasm.wasm"),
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

export async function instantiateWasm(wasmSource = defaultWasmPath()) {
  let bytes;
  if (wasmSource instanceof Uint8Array || wasmSource instanceof ArrayBuffer) {
    bytes = wasmSource;
  } else {
    bytes = fs.readFileSync(wasmSource);
  }
  const { instance } = await WebAssembly.instantiate(bytes, makeStubImports());
  return bindWasmInstance(instance);
}

export function runWasmWorker(operation, payload, options = {}) {
  const { timeoutMs = 5000, signal, wasmPath = defaultWasmPath() } = options;
  const workerScript = path.join(__dirname, "wasm-worker.js");
  const isDbtOp =
    operation === "analyzeDbt" || operation === "diffDbt" || operation === "impactDbt";
  const maxBytes = isDbtOp ? MAX_WASM_DBT_INPUT_BYTES : MAX_WASM_INPUT_BYTES;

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
    if (utf8ByteLength(rawJson) > maxBytes) {
      reject(new RangeError(`WASM_INPUT_TOO_LARGE: payload exceeds ${maxBytes} byte limit`));
      return;
    }

    const worker = new Worker(workerScript, {
      workerData: { operation, payload, wasmPath },
      execArgv: [],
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

export async function analyzeDbtBatched(request, options = {}) {
  const {
    wasmPath = defaultWasmPath(),
    batchSize = 50,
    maxBatchBytes = 4 * 1_048_576,
    useWorker = true,
    timeoutMs = 30_000,
    signal,
  } = options;

  const execOne = async (payload) => {
    if (useWorker) {
      return runWasmWorker("analyzeDbt", payload, { wasmPath, timeoutMs, signal });
    }
    const wasm = await instantiateWasm(wasmPath);
    return wasm.analyzeDbt(payload, { slim: false });
  };

  return runBatchedDbtCore(
    request,
    execOne,
    () => getCachedSealWasm(wasmPath),
    { batchSize, maxBatchBytes },
  );
}
