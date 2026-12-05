import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runGate } from "../run-gate.mjs";
import * as sqlwardWasm from "../../../packages/wasm/index.js";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const GOLDEN_DIR = path.join(REPO_ROOT, "packages/glue/test/fixtures/dbt/golden");

function makeTmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "sqlward-action-test-"));
}

function resolveWasmPath() {
  return process.env.SQLWARD_WASM_PATH || sqlwardWasm.defaultWasmPath();
}

test("GitHub Action: dbt manifest + base/head diff + downstream blast radius + outputs", async (t) => {
  const wasmPath = resolveWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not available at ${wasmPath}`);
    return;
  }

  const tmp = makeTmpDir();
  try {
    const baseManifest = JSON.parse(fs.readFileSync(path.join(GOLDEN_DIR, "manifest.json"), "utf8"));
    const baseCatalog = JSON.parse(fs.readFileSync(path.join(GOLDEN_DIR, "catalog.json"), "utf8"));

    // Build a head manifest with an added downstream mart model so diff + impact are non-empty
    const headManifest = structuredClone(baseManifest);
    const existingModelIds = Object.keys(headManifest.nodes).filter((id) =>
      headManifest.nodes[id]?.resource_type === "model",
    );
    assert.ok(existingModelIds.length >= 1, "golden manifest must contain at least one model");
    const parentId = existingModelIds[0];
    const parentNode = headManifest.nodes[parentId];
    parentNode.compiled_code += " /* SQL text changed */";
    const addedId = "model.analytics.mart_revenue_summary";
    headManifest.nodes[addedId] = {
      ...structuredClone(parentNode),
      unique_id: addedId,
      name: "mart_revenue_summary",
      alias: "mart_revenue_summary",
      relation_name: `"analytics"."marts"."mart_revenue_summary"`,
      compiled_code: `SELECT * FROM ${parentNode.relation_name || "analytics.public.orders"}`,
      depends_on: { nodes: [parentId], macros: [] },
    };
    headManifest.parent_map = {
      ...(headManifest.parent_map || {}),
      [addedId]: [parentId],
    };
    headManifest.child_map = {
      ...(headManifest.child_map || {}),
      [parentId]: [...(headManifest.child_map?.[parentId] || []), addedId],
      [addedId]: [],
    };

    fs.writeFileSync(path.join(tmp, "base-manifest.json"), JSON.stringify(baseManifest), "utf8");
    fs.writeFileSync(path.join(tmp, "base-catalog.json"), JSON.stringify(baseCatalog), "utf8");
    fs.writeFileSync(path.join(tmp, "head-manifest.json"), JSON.stringify(headManifest), "utf8");
    fs.writeFileSync(path.join(tmp, "head-catalog.json"), JSON.stringify(baseCatalog), "utf8");

    const outputFile = path.join(tmp, "github_output.txt");
    const summaryFile = path.join(tmp, "github_summary.md");
    fs.writeFileSync(outputFile, "", "utf8");
    fs.writeFileSync(summaryFile, "", "utf8");

    const { report, markdown } = await runGate({
      cwd: tmp,
      sqlwardModule: sqlwardWasm,
      env: {
        SQLWARD_WASM_PATH: wasmPath,
        INPUT_MANIFEST: "head-manifest.json",
        INPUT_CATALOG: "head-catalog.json",
        INPUT_BASE_MANIFEST: "base-manifest.json",
        INPUT_BASE_CATALOG: "base-catalog.json",
        INPUT_COMMENT_PR: "false",
        INPUT_REPORT_PATH: "out/report.json",
        GITHUB_OUTPUT: outputFile,
        GITHUB_STEP_SUMMARY: summaryFile,
      },
    });

    assert.equal(report.status, "PASS");
    assert.match(report.dbt.snapshot_id, /^sha256:[0-9a-f]{64}$/);
    assert.match(report.dbt.evidence_id, /^sha256:[0-9a-f]{64}$/);
    assert.ok(report.diff.added_nodes.includes(addedId));
    assert.ok(report.diff.modified_nodes.some(node => node.unique_id === parentId));
    assert.ok(report.diff.impacted_nodes.some(node => node.node === addedId));
    assert.ok(markdown.includes("Compiled SQL changed"));
    assert.ok(markdown.includes("<!-- sqlward-pr-gate -->"));
    assert.ok(markdown.includes(addedId));

    const outText = fs.readFileSync(outputFile, "utf8");
    assert.match(outText, /^status=PASS$/m);
    assert.match(outText, new RegExp(`^snapshot-id=${report.dbt.snapshot_id}$`, "m"));
    assert.match(outText, /^report-path=out\/report\.json$/m);
    assert.ok(fs.existsSync(path.join(tmp, "out/report.json")));
    assert.ok(fs.readFileSync(summaryFile, "utf8").includes("SqlWard Offline Lineage & Security Gate"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("GitHub Action: M6 SQL security guardrail allows safe SELECT and blocks destructive SQL without leaking raw SQL", async (t) => {
  const wasmPath = resolveWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not available at ${wasmPath}`);
    return;
  }

  const tmp = makeTmpDir();
  try {
    const sqlDir = path.join(tmp, "sql");
    fs.mkdirSync(sqlDir, { recursive: true });
    fs.writeFileSync(path.join(sqlDir, "01_safe.sql"), "SELECT id, total_amount FROM ods.orders;\n", "utf8");

    const passRun = await runGate({
      cwd: tmp,
      sqlwardModule: sqlwardWasm,
      env: {
        SQLWARD_WASM_PATH: wasmPath,
        INPUT_SQL_PATHS: "sql",
        INPUT_DIALECT: "postgres",
        INPUT_POLICY_PROFILE: "read-only",
        INPUT_COMMENT_PR: "false",
      },
    });
    assert.equal(passRun.report.status, "PASS");
    assert.equal(passRun.report.sql_policy.scanned_count, 1);
    assert.equal(passRun.report.sql_policy.denied_count, 0);

    // Add destructive SQL containing a sensitive marker that must NEVER appear in Markdown summary
    const secretMarker = "SENSITIVE_CUSTOMER_TOKEN_9981";
    fs.writeFileSync(
      path.join(sqlDir, "02_danger.sql"),
      `DELETE FROM ods.orders WHERE note = '${secretMarker}';\n`,
      "utf8",
    );

    const denyRun = await runGate({
      cwd: tmp,
      sqlwardModule: sqlwardWasm,
      env: {
        SQLWARD_WASM_PATH: wasmPath,
        INPUT_SQL_PATHS: "sql",
        INPUT_DIALECT: "postgres",
        INPUT_POLICY_PROFILE: "read-only",
        INPUT_FAIL_ON_POLICY_DENY: "true",
        INPUT_COMMENT_PR: "false",
      },
    });
    assert.equal(denyRun.report.status, "FAIL");
    assert.equal(denyRun.report.sql_policy.scanned_count, 2);
    assert.equal(denyRun.report.sql_policy.denied_count, 1);
    assert.equal(denyRun.report.sql_policy.findings[0].file, "sql/02_danger.sql");
    assert.equal(denyRun.report.sql_policy.findings[0].decision, "DENY");
    assert.ok(!denyRun.markdown.includes(secretMarker), "raw SQL must never leak into Markdown report");
    assert.ok(!denyRun.markdown.includes(tmp), "absolute host/runner path must never leak into Markdown report");

    // Strict policy-snapshot mode must block unresolved relations as well
    fs.writeFileSync(
      path.join(tmp, "policy.json"),
      JSON.stringify({
        policyId: "strict-v1",
        policyVersion: "1.0.0",
        profile: "read-only",
        relations: { "ods.allowed_only": { kind: "table", sensitivityLabels: [] } },
      }),
      "utf8",
    );
    const strictRun = await runGate({
      cwd: tmp,
      sqlwardModule: sqlwardWasm,
      env: {
        SQLWARD_WASM_PATH: wasmPath,
        INPUT_SQL_PATHS: "sql/01_safe.sql",
        INPUT_DIALECT: "postgres",
        INPUT_POLICY_SNAPSHOT: "policy.json",
        INPUT_COMMENT_PR: "false",
      },
    });
    assert.equal(strictRun.report.status, "FAIL");
    assert.equal(strictRun.report.sql_policy.require_policy_relations, true);
    assert.ok(strictRun.report.sql_policy.findings[0].reason_codes.includes("POLICY_DENIED_UNRESOLVED_RELATION"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("GitHub Action: sticky PR comment creates on first push, updates on second push, and degrades gracefully on 403", async (t) => {
  const wasmPath = resolveWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not available at ${wasmPath}`);
    return;
  }

  const tmp = makeTmpDir();
  try {
    fs.writeFileSync(path.join(tmp, "query.sql"), "SELECT 1;\n", "utf8");
    const eventFile = path.join(tmp, "event.json");
    fs.writeFileSync(eventFile, JSON.stringify({ pull_request: { number: 42 } }), "utf8");

    const calls = [];
    const mockFetchCreate = async (url, opts) => {
      calls.push({ url, method: opts.method });
      if (opts.method === "GET") {
        return { ok: true, status: 200, json: async () => [] };
      }
      return { ok: true, status: 201, json: async () => ({ id: 999 }) };
    };

    const first = await runGate({
      cwd: tmp,
      sqlwardModule: sqlwardWasm,
      fetchImpl: mockFetchCreate,
      env: {
        SQLWARD_WASM_PATH: wasmPath,
        INPUT_SQL_PATHS: "query.sql",
        INPUT_COMMENT_PR: "true",
        INPUT_GITHUB_TOKEN: "test-token",
        GITHUB_REPOSITORY: "shygoly/sqlward",
        GITHUB_EVENT_PATH: eventFile,
      },
    });
    assert.equal(first.commentResult.posted, true);
    assert.equal(first.commentResult.action, "created");
    assert.equal(calls.length, 2);
    assert.equal(calls[1].method, "POST");

    const updateCalls = [];
    const mockFetchUpdate = async (url, opts) => {
      updateCalls.push({ url, method: opts.method });
      if (opts.method === "GET") {
        return {
          ok: true,
          status: 200,
          json: async () => [{ id: 999, body: "<!-- sqlward-pr-gate -->\nold body" }],
        };
      }
      return { ok: true, status: 200, json: async () => ({ id: 999 }) };
    };

    const second = await runGate({
      cwd: tmp,
      sqlwardModule: sqlwardWasm,
      fetchImpl: mockFetchUpdate,
      env: {
        SQLWARD_WASM_PATH: wasmPath,
        INPUT_SQL_PATHS: "query.sql",
        INPUT_COMMENT_PR: "true",
        INPUT_GITHUB_TOKEN: "test-token",
        GITHUB_REPOSITORY: "shygoly/sqlward",
        GITHUB_EVENT_PATH: eventFile,
      },
    });
    assert.equal(second.commentResult.posted, true);
    assert.equal(second.commentResult.action, "updated");
    assert.equal(updateCalls[1].method, "PATCH");
    assert.ok(updateCalls[1].url.endsWith("/issues/comments/999"));

    // 403 without pull-requests: write must warn gracefully and keep gate PASS
    const mockFetch403 = async () => ({ ok: false, status: 403, json: async () => ({}) });
    const third = await runGate({
      cwd: tmp,
      sqlwardModule: sqlwardWasm,
      fetchImpl: mockFetch403,
      env: {
        SQLWARD_WASM_PATH: wasmPath,
        INPUT_SQL_PATHS: "query.sql",
        INPUT_COMMENT_PR: "true",
        INPUT_GITHUB_TOKEN: "test-token",
        GITHUB_REPOSITORY: "shygoly/sqlward",
        GITHUB_EVENT_PATH: eventFile,
      },
    });
    assert.equal(third.report.status, "PASS");
    assert.equal(third.commentResult.posted, false);
    assert.equal(third.commentResult.reason, "http_403");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
