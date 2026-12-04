/**
 * Pure Browser / Web Worker / Edge WebAssembly SDK (`@szdatatalk/sqlward/browser`, v0.3.2).
 *
 * Contains zero Node.js built-in imports (`node:*`) so Vite, Webpack, Rollup,
 * Cloudflare Workers, Deno, and browsers bundle it cleanly out of the box.
 */

import {
  PROMOTED,
  CONTRACT_VERSION,
  MAX_WASM_INPUT_BYTES,
  MAX_WASM_DBT_INPUT_BYTES,
  slimDbtManifest,
  slimDbtCatalog,
  edgeKey,
  compareEdges,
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

export function defaultWasmUrl() {
  return new URL("./wasm/sqlward_wasm.wasm", import.meta.url);
}

/**
 * Instantiate `sqlward_wasm.wasm` in browsers, Web Workers, or edge runtimes.
 * Accepts `Uint8Array`, `ArrayBuffer`, `WebAssembly.Module`, `Response`,
 * `Promise<Response>`, `URL`, or URL string.
 */
export async function instantiateWasm(wasmSource = defaultWasmUrl()) {
  const imports = makeStubImports();

  if (wasmSource instanceof WebAssembly.Module) {
    const instance = await WebAssembly.instantiate(wasmSource, imports);
    return bindWasmInstance(instance);
  }
  if (wasmSource instanceof Uint8Array || wasmSource instanceof ArrayBuffer) {
    const { instance } = await WebAssembly.instantiate(wasmSource, imports);
    return bindWasmInstance(instance);
  }

  let responsePromise = null;
  if (typeof Response !== "undefined" && wasmSource instanceof Response) {
    responsePromise = Promise.resolve(wasmSource);
  } else if (wasmSource && typeof wasmSource.then === "function") {
    responsePromise = wasmSource;
  } else if (wasmSource instanceof URL || typeof wasmSource === "string") {
    if (typeof fetch !== "function") {
      throw new Error("WASM_FETCH_UNAVAILABLE: pass Uint8Array or ArrayBuffer to instantiateWasm");
    }
    responsePromise = fetch(wasmSource);
  } else {
    throw new TypeError(
      "INVALID_WASM_SOURCE: expected Uint8Array, ArrayBuffer, WebAssembly.Module, Response, or URL",
    );
  }

  const res = await responsePromise;
  if (res && typeof res.ok === "boolean" && !res.ok) {
    throw new Error(`WASM_FETCH_FAILED: HTTP ${res.status} loading WebAssembly module`);
  }
  if (
    typeof WebAssembly.instantiateStreaming === "function" &&
    res &&
    typeof res.clone === "function"
  ) {
    try {
      const { instance } = await WebAssembly.instantiateStreaming(res.clone(), imports);
      return bindWasmInstance(instance);
    } catch {
      // Fallback when server omits application/wasm Content-Type header
    }
  }
  const bytes = await res.arrayBuffer();
  const { instance } = await WebAssembly.instantiate(bytes, imports);
  return bindWasmInstance(instance);
}

export async function analyzeDbtBatched(request, options = {}) {
  const { wasmSource = defaultWasmUrl(), batchSize = 50, maxBatchBytes = 4 * 1_048_576, signal } =
    options;
  let cachedWasm = null;
  const getWasm = async () => {
    if (signal?.aborted) throw new Error("WASM_CANCELLED");
    if (!cachedWasm) {
      cachedWasm = await instantiateWasm(wasmSource);
    }
    return cachedWasm;
  };
  const execOne = async (payload) => {
    const wasm = await getWasm();
    return wasm.analyzeDbt(payload, { slim: false });
  };
  return runBatchedDbtCore(request, execOne, getWasm, { batchSize, maxBatchBytes });
}
