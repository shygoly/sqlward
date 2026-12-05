/**
 * `sqlward` — Unscoped convenience wrapper re-exporting `@szdatatalk/sqlward`
 * (offline zero-Python Pure-Rust WASM SQL lineage, M6 security guardrails, and dbt adapters).
 *
 * @example
 * ```ts
 * import { instantiateWasm } from "sqlward";
 * const sw = await instantiateWasm();
 * const res = sw.parseColumn({ dialect: "postgres", sql: "SELECT id FROM ods.orders" });
 * ```
 */
export * from "@szdatatalk/sqlward";
