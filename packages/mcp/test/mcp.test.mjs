import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createMcpHandler, TOOL_SCHEMAS } from "../src/server.mjs";
import * as sqlwardWasm from "../../wasm/index.js";

const PKG_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = path.resolve(PKG_DIR, "../..");
const GOLDEN_DIR = path.join(REPO_ROOT, "packages/glue/test/fixtures/dbt/golden");

function resolveWasmPath() {
  return process.env.SQLWARD_WASM_PATH || sqlwardWasm.defaultWasmPath();
}

test("MCP handler: initialize, tools/list, parse_column, evaluate_policy, column_impact, and dbt_analyze/diff/impact", async (t) => {
  const wasmPath = resolveWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not available at ${wasmPath}`);
    return;
  }

  const handler = await createMcpHandler({ sqlwardModule: sqlwardWasm, wasmPath });

  const init = await handler.handleMessage({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2024-11-05" },
  });
  assert.equal(init.result.serverInfo.name, "@szdatatalk/sqlward-mcp");

  const list = await handler.handleMessage({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  assert.equal(list.result.tools.length, TOOL_SCHEMAS.length);
  assert.ok(list.result.tools.every((tool) => tool.annotations?.readOnlyHint === true));

  const review = await handler.handleMessage({
    jsonrpc: "2.0", id: 30, method: "tools/call", params: {
      name: "sqlward_review_query", arguments: {
        catalog: { version: "fixture-v1", relations: { orders: { columns: ["id"] } } },
        sql: "SELECT id FROM orders",
      },
    },
  });
  assert.equal(review.result.isError, false);
  assert.equal(JSON.parse(review.result.content[0].text).status, "REVIEW");

  const parseResp = await handler.handleMessage({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: {
      name: "sqlward_parse_column",
      arguments: {
        dialect: "postgres",
        sql: "INSERT INTO dws.orders (id, net) SELECT id, amount - discount FROM ods.orders",
      },
    },
  });
  assert.equal(parseResp.result.isError, false);
  const parsed = JSON.parse(parseResp.result.content[0].text);
  assert.equal(parsed.status, "OK");
  assert.ok(parsed.statements[0].edges.length >= 2);

  const policyResp = await handler.handleMessage({
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: {
      name: "sqlward_evaluate_policy",
      arguments: {
        dialect: "postgres",
        sql: "DELETE FROM ods.orders",
        profile: "read-only",
      },
    },
  });
  assert.equal(policyResp.result.isError, false);
  const decision = JSON.parse(policyResp.result.content[0].text);
  assert.equal(decision.decision, "DENY");
  assert.ok(decision.reasonCodes.includes("POLICY_DENIED_WRITE_STATEMENT"));

  const impactResp = await handler.handleMessage({
    jsonrpc: "2.0",
    id: 5,
    method: "tools/call",
    params: {
      name: "sqlward_column_impact",
      arguments: {
        dialect: "postgres",
        sql: "INSERT INTO dws.orders (id, net) SELECT id, amount - discount FROM ods.orders",
        table: "ods.orders",
        column: "amount",
        direction: "downstream",
      },
    },
  });
  assert.equal(impactResp.result.isError, false);
  const colImpact = JSON.parse(impactResp.result.content[0].text);
  assert.equal(colImpact.direction, "downstream");
  assert.ok(typeof colImpact.graphDigest === "string" && colImpact.graphDigest.length > 0);

  const dbtResp = await handler.handleMessage({
    jsonrpc: "2.0",
    id: 6,
    method: "tools/call",
    params: {
      name: "sqlward_dbt_analyze",
      arguments: {
        manifestPath: path.join(GOLDEN_DIR, "manifest.json"),
        catalogPath: path.join(GOLDEN_DIR, "catalog.json"),
      },
    },
  });
  assert.equal(dbtResp.result.isError, false);
  const snap = JSON.parse(dbtResp.result.content[0].text);
  assert.match(snap.snapshot_id, /^sha256:[0-9a-f]{64}$/);
  assert.ok(snap.nodes.length > 0);
});

test("MCP stdio binary: spawns bin/sqlward-mcp.mjs and responds to JSON-RPC over stdio", async (t) => {
  const wasmPath = resolveWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not available at ${wasmPath}`);
    return;
  }

  const binPath = path.join(PKG_DIR, "bin/sqlward-mcp.mjs");
  const wasmModPath = path.join(REPO_ROOT, "packages/wasm/index.js");

  const responses = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [binPath], {
      env: {
        ...process.env,
        SQLWARD_MODULE_PATH: wasmModPath,
        SQLWARD_WASM_PATH: wasmPath,
      },
      stdio: ["pipe", "pipe", "pipe"],
    });

    const lines = [];
    let buf = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`stdio MCP timed out; stderr=${stderr}`));
    }, 10000);

    child.stderr.on("data", (d) => {
      stderr += d.toString("utf8");
    });
    child.stdout.on("data", (d) => {
      buf += d.toString("utf8");
      let idx;
      while ((idx = buf.indexOf("\n")) !== -1) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (line) lines.push(JSON.parse(line));
        if (lines.length === 2) {
          clearTimeout(timer);
          child.stdin.end();
        }
      }
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      if (code !== 0) reject(new Error(`exit=${code} stderr=${stderr}`));
      else resolve(lines);
    });

    child.stdin.write(
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } }) +
        "\n",
    );
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
    child.stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "sqlward_version_info", arguments: {} },
      }) + "\n",
    );
  });

  assert.equal(responses.length, 2);
  assert.equal(responses[0].id, 1);
  assert.equal(responses[1].id, 2);
  const ver = JSON.parse(responses[1].result.content[0].text);
  assert.equal(ver.sqlParseInWasm, true);
  assert.equal(ver.pythonRequired, false);
});
