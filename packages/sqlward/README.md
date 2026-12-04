# `sqlward`

Offline, zero-Python WebAssembly runtime for **SqlWard** (`v0.3.2`).

This package is the unscoped convenience entry point that re-exports [`@szdatatalk/sqlward`](https://www.npmjs.com/package/@szdatatalk/sqlward) (including `sqlward/browser` for zero-Node browser, Vite, and Web Worker bundles).

## Install

```bash
npm install sqlward
```

Requires Node.js >= 20 (or modern WebAssembly-capable browsers via `sqlward/browser`).

## Quick start

```js
import { instantiateWasm, runWasmWorker } from "sqlward";

const wasm = await instantiateWasm();
const result = wasm.parseColumn({
  dialect: "postgres",
  sql: "INSERT INTO dws.out (id) SELECT id FROM ods.orders",
  catalogSchema: { "ods.orders": ["id"] },
});
console.log(result.status, result.graphDigest);
```

## Related packages

- [`@szdatatalk/sqlward`](https://www.npmjs.com/package/@szdatatalk/sqlward) — core zero-Python WASM runtime
- [`@szdatatalk/sqlward-glue`](https://www.npmjs.com/package/@szdatatalk/sqlward-glue) — Node.js glue over the native Rust `sqlward` CLI
- [`@szdatatalk/sqlward-sdk`](https://www.npmjs.com/package/@szdatatalk/sqlward-sdk) — typed TypeScript HTTP client for the SqlWard API

## License

Apache-2.0
