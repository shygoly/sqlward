import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  LineageAgentClient,
  LineageAgentHttpError,
  LineageKitClient,
  LineageKitHttpError,
  SqlWardClient,
  SqlWardHttpError,
  normalizeParseResponse,
} from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const openapiPath = path.resolve(__dirname, "../../../contracts/openapi.json");
const typesSourcePath = path.resolve(__dirname, "../src/types.ts");

const completePrivateLimits = {
  profile: "private", max_http_body_bytes: 4194304, max_sql_bytes: 2000000,
  max_schema_tables: 500, max_schema_columns_per_table: 500, max_schema_total_columns: 20000,
  max_statements: 100, max_tokens: 250000, max_nesting_depth: 64, max_ast_nodes: 100000,
  max_scope_depth: 40, max_edges: 50000, max_ipc_result_bytes: 33554432,
  timeout_seconds: 10, max_concurrency: 16, max_memory_mb: 0, isolate_process: false,
};

test("OpenAPI contract declares 200/413/422/429/500 and aligns with TypeScript SDK definitions", () => {
  const openapi = JSON.parse(fs.readFileSync(openapiPath, "utf-8"));
  const typesSource = fs.readFileSync(typesSourcePath, "utf-8");

  assert.equal(openapi.info["x-contract-version"], "1.0.0");
  assert.ok(openapi.paths["/health"]?.get, "GET /health must exist in OpenAPI");
  assert.ok(openapi.paths["/v1/dialects"]?.get, "GET /v1/dialects must exist in OpenAPI");
  assert.ok(openapi.paths["/v1/contract"]?.get, "GET /v1/contract must exist in OpenAPI");
  const parseOp = openapi.paths["/v1/parse/column"]?.post;
  assert.ok(parseOp, "POST /v1/parse/column must exist in OpenAPI");

  for (const statusCode of ["200", "413", "422", "429", "500"]) {
    assert.ok(parseOp.responses[statusCode], `OpenAPI missing status ${statusCode}`);
  }

  const schemas = openapi.components.schemas;
  for (const schemaName of [
    "CatalogTableSchema",
    "DialectContext",
    "DialectsResponse",
    "ContractMetadataResponse",
    "ParseColumnRequest",
    "ParseColumnResponse",
    "ParseEvidence",
    "StatementLineage",
    "ColumnEdge",
    "Diagnostic",
    "ErrorResponse",
    "ValidationErrorItem",
    "SanitizedValidationErrorResponse",
  ]) {
    assert.ok(schemas[schemaName], `OpenAPI schema ${schemaName} missing`);
    assert.ok(
      typesSource.includes(`interface ${schemaName}`),
      `TS interface ${schemaName} missing in src/types.ts`
    );
    const props = Object.keys(schemas[schemaName].properties ?? {});
    for (const prop of props) {
      assert.ok(
        typesSource.includes(`${prop}:`) || typesSource.includes(`${prop}?:`),
        `Property ${schemaName}.${prop} missing in src/types.ts`
      );
    }
  }
});

test("LineageAgentClient handles OK, 413, 422, 429, 500, malformed JSON, and timeout without raw body leakage", async () => {
  let mode = "ok";
  const canary = "SDK_RAW_BODY_CANARY_99999";

  const server = http.createServer((req, res) => {
    if (req.url === "/health" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    if (req.url === "/v1/parse/column" && req.method === "POST") {
      if (mode === "timeout") {
        setTimeout(() => {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end("{}");
        }, 400);
        return;
      }
      if (mode === "413") {
        res.writeHead(413, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "ERROR", code: "PAYLOAD_TOO_LARGE", message: "too large" }));
        return;
      }
      if (mode === "422") {
        res.writeHead(422, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            status: "ERROR",
            code: "VALIDATION_ERROR",
            message: "request validation failed",
            detail: [{ loc: ["body", "dialect"], type: "value_error", msg: "unsupported dialect" }],
          })
        );
        return;
      }
      if (mode === "429") {
        res.writeHead(429, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "ERROR", code: "CONCURRENCY_LIMIT_EXCEEDED", message: "overloaded" }));
        return;
      }
      if (mode === "500") {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "ERROR", code: "INTERNAL_ERROR", message: "internal failure" }));
        return;
      }
      if (mode === "non_json_500") {
        res.writeHead(500, { "Content-Type": "text/plain" });
        res.end(`HTML stacktrace ${canary}`);
        return;
      }
      if (mode === "non_json_200") {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end(`not json ${canary}`);
        return;
      }
      if (mode === "bad_shape_200") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ unexpected: canary }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          status: "OK",
          sqlHash: "a".repeat(64),
          statements: [
            {
              targetTable: "dws.t",
              edges: [
                {
                  sourceTable: "ods.s",
                  sourceColumn: "x",
                  targetTable: "dws.t",
                  targetColumn: "a",
                  dependencyType: "DIRECT",
                  relation: "COPY",
                  transformExpr: null,
                  maskingApplied: false,
                },
              ],
              warnings: [],
            },
          ],
          diagnostics: [],
          evidence: {
            evidenceVersion: "1.1",
            contractVersion: "1.0.0",
            parserVersion: "0.2.0",
            sqlglotVersion: "30.35.0",
            dependencyLockDigest: "sha256:" + "a".repeat(64),
            buildSourceIdentity: "editable:0.2.0",
            dialect: "postgres",
            identifierPolicy: "postgres:unquoted-lower,quoted-case-sensitive",
            profile: "private",
            defaultSchemaState: "absent",
            defaultSchemaSha256: null,
            catalogSchemaState: "absent",
            schemaSha256: null,
            inputSha256: "a".repeat(64),
            effectiveLimits: completePrivateLimits,
            effectiveLimitsSha256: "b".repeat(64),
            contextSha256: "c".repeat(64),
            statementCount: 1,
            diagnosticCodes: [],
            runtimeEnvironment: null,
          },
        })
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const client = new LineageAgentClient({ baseUrl: `http://127.0.0.1:${port}`, timeoutMs: 150 });

  try {
    assert.deepEqual(await client.health(), { ok: true });

    const ok = await client.parseColumn({ dialect: "postgres", sql: "INSERT INTO dws.t (a) SELECT x FROM ods.s" });
    assert.equal(ok.status, "OK");
    assert.equal(ok.evidence?.evidenceVersion, "1.1");

    mode = "413";
    await assert.rejects(
      () => client.parseColumn({ dialect: "postgres", sql: "SELECT 1" }),
      (e) => e instanceof LineageAgentHttpError && e.statusCode === 413 && e.code === "PAYLOAD_TOO_LARGE"
    );

    mode = "422";
    await assert.rejects(
      () => client.parseColumn({ dialect: "db2", sql: "SELECT 1" }),
      (e) =>
        e instanceof LineageAgentHttpError &&
        e.statusCode === 422 &&
        e.code === "VALIDATION_ERROR" &&
        e.validationDetail?.length === 1
    );

    mode = "429";
    await assert.rejects(
      () => client.parseColumn({ dialect: "postgres", sql: "SELECT 1" }),
      (e) => e instanceof LineageAgentHttpError && e.statusCode === 429 && e.code === "CONCURRENCY_LIMIT_EXCEEDED"
    );

    mode = "500";
    await assert.rejects(
      () => client.parseColumn({ dialect: "postgres", sql: "SELECT 1" }),
      (e) => e instanceof LineageAgentHttpError && e.statusCode === 500 && e.code === "INTERNAL_ERROR"
    );

    mode = "non_json_500";
    await assert.rejects(
      () => client.parseColumn({ dialect: "postgres", sql: "SELECT 1" }),
      (e) => e instanceof LineageAgentHttpError && e.statusCode === 500 && !e.message.includes(canary)
    );

    mode = "non_json_200";
    await assert.rejects(
      () => client.parseColumn({ dialect: "postgres", sql: "SELECT 1" }),
      (e) => e instanceof LineageAgentHttpError && e.code === "INVALID_RESPONSE" && !e.message.includes(canary)
    );

    mode = "bad_shape_200";
    await assert.rejects(
      () => client.parseColumn({ dialect: "postgres", sql: "SELECT 1" }),
      (e) => e instanceof LineageAgentHttpError && e.code === "INVALID_RESPONSE" && !e.message.includes(canary)
    );

    mode = "timeout";
    await assert.rejects(
      () => client.parseColumn({ dialect: "postgres", sql: "SELECT 1" }),
      (e) => e instanceof LineageAgentHttpError && e.code === "CLIENT_TIMEOUT"
    );
  } finally {
    server.close();
  }
});

test("LineageAgentClient against actual live Python sidecar when LINEAGE_LIVE_URL is set", async (t) => {
  const liveUrl = process.env.LINEAGE_LIVE_URL;
  if (!liveUrl) {
    t.skip("LINEAGE_LIVE_URL not set");
    return;
  }
  const client = new LineageAgentClient({ baseUrl: liveUrl, timeoutMs: 5000 });
  assert.deepEqual(await client.health(), { ok: true });

  const ok = await client.parseColumn({
    dialect: "postgres",
    sql: 'INSERT INTO "DWS"."Target" ("UserId", "userid") SELECT "UserId", userid FROM "ODS"."Source"',
  });
  assert.equal(ok.status, "OK");
  assert.equal(ok.statements[0].targetTable, "DWS.Target");
  assert.equal(ok.evidence?.evidenceVersion, "1.2");

  const inc = await client.parseColumn({
    dialect: "postgres",
    sql: "INSERT INTO dws.t SELECT * FROM ods.orders",
  });
  assert.equal(inc.status, "INCONCLUSIVE");
  assert.equal(inc.statements.length, 0);

  await assert.rejects(
    () => client.parseColumn({ dialect: "db2", sql: "SELECT 1" }),
    (e) =>
      e instanceof LineageAgentHttpError &&
      e.statusCode === 422 &&
      e.code === "VALIDATION_ERROR" &&
      Array.isArray(e.validationDetail)
  );
});

test("F04 rejects invalid response members and status invariants", async () => {
  const valid = { status: "OK", sqlHash: "a".repeat(64), diagnostics: [], statements: [] };
  const cases = [
    { ...valid, statements: [{ targetTable: "t", edges: [null], warnings: [] }] },
    { ...valid, evidence: { statementCount: "1" } },
    { ...valid, diagnostics: [{ code: "TEST", severity: "ERROR", message: "fixture" }] },
    { ...valid, status: "INCONCLUSIVE" },
    { ...valid, statements: [{ targetTable: "t", edges: [], warnings: [7] }] },
  ];
  for (const body of cases) {
    const client = new LineageAgentClient({
      baseUrl: "http://127.0.0.1",
      fetchImpl: async () => Response.json(body),
    });
    await assert.rejects(() => client.parseColumn({ dialect: "postgres", sql: "SELECT 1" }),
      { code: "INVALID_RESPONSE" });
  }
});

test("F05 error objects retain only contract codes and bounded safe field paths", async () => {
  const markers = ["SYNTHETIC_SQL_MARKER", "SYNTHETIC_TOKEN_MARKER", "SYNTHETIC_FIELD_MARKER"];
  const cases = [
    [422, {
      status: "ERROR", code: "VALIDATION_ERROR", message: markers[0],
      detail: [{ loc: ["body", "catalogSchema", markers[2]], type: "list_type", msg: markers[1] }],
    }, "VALIDATION_ERROR"],
    [500, { status: "ERROR", code: markers[1], message: markers[0] }, "HTTP_500"],
    [429, { status: "ERROR", code: "INTERNAL_ERROR", message: markers[0] }, "HTTP_429"],
    [422, { status: "ERROR", code: "VALIDATION_ERROR", message: markers[0], detail: [null] }, "HTTP_422"],
  ];
  for (const [status, body, code] of cases) {
    const client = new LineageAgentClient({
      baseUrl: "http://127.0.0.1",
      fetchImpl: async () => Response.json(body, { status }),
    });
    await assert.rejects(() => client.parseColumn({ dialect: "postgres", sql: "SELECT 1" }), (err) => {
      assert.equal(err.code, code);
      const rendered = String(err) + err.stack + JSON.stringify(err);
      for (const marker of markers) assert.ok(!rendered.includes(marker));
      return true;
    });
  }
});

test("F04/F05 exercise all documented statuses through actual Python HTTP handlers", async (t) => {
  const baseUrl = process.env.LINEAGE_LIVE_FIXTURE_URL;
  if (!baseUrl) {
    t.skip("LINEAGE_LIVE_FIXTURE_URL not set");
    return;
  }
  const client = new LineageAgentClient({ baseUrl, timeoutMs: 5000 });
  const request = { dialect: "postgres", sql: "INSERT INTO t (x) SELECT x FROM a" };
  assert.equal((await client.parseColumn(request)).statements[0].edges[0].sourceTable, "a");
  const cases = [
    [{ ...request, sql: "x".repeat(4096) }, 413, "PAYLOAD_TOO_LARGE"],
    [{ ...request, dialect: "unsupported" }, 422, "VALIDATION_ERROR"],
    [{ ...request, sql: "SELECT 'fixture_busy'" }, 429, "CONCURRENCY_LIMIT_EXCEEDED"],
    [{ ...request, sql: "SELECT 'fixture_fault'" }, 500, "INTERNAL_ERROR"],
  ];
  for (const [input, statusCode, code] of cases) {
    await assert.rejects(() => client.parseColumn(input), { statusCode, code });
  }
});

test("F11 treats parse diagnostics and warnings as untrusted text even on HTTP 200", async () => {
  const marker = "SYNTHETIC_DIAGNOSTIC_MARKER";
  const client = new LineageAgentClient({
    baseUrl: "http://127.0.0.1",
    fetchImpl: async () => Response.json({
      status: "INCONCLUSIVE", sqlHash: "a".repeat(64),
      statements: [{ targetTable: "t", edges: [], warnings: [marker] }],
      diagnostics: [{ severity: "INCONCLUSIVE", code: marker, message: marker }],
    }),
  });
  const parsed = await client.parseColumn({ dialect: "postgres", sql: "SELECT 1" });
  assert.equal(parsed.diagnostics[0].code, "UNKNOWN_DIAGNOSTIC");
  assert.ok(!JSON.stringify(parsed).includes(marker));
});

test("evidence rejects incomplete resource limits and makes missing provenance explicit", async () => {
  const response = { status: "OK", sqlHash: "a".repeat(64), statements: [], diagnostics: [] };
  const partial = {
    evidenceVersion: "1.2", contractVersion: "1.0.0", parserVersion: "0.2.0", sqlglotVersion: "30.35.0",
    dependencyLockDigest: "sha256:" + "a".repeat(64), buildSourceIdentity: "sha256:" + "b".repeat(64),
    dialect: "postgres", identifierPolicy: "postgres:unquoted-lower", profile: "private",
    defaultSchemaState: "absent", catalogSchemaState: "absent", inputSha256: response.sqlHash,
    effectiveLimits: { profile: "private" }, effectiveLimitsSha256: "c".repeat(64), contextSha256: "d".repeat(64),
    statementCount: 1, diagnosticCodes: [],
  };
  const request = { dialect: "postgres", sql: "SELECT 1" };
  const client = (body, requireEvidence = false) => new LineageAgentClient({
    baseUrl: "http://127.0.0.1", requireEvidence, fetchImpl: async () => Response.json(body),
  });
  const complete = { ...partial, effectiveLimits: completePrivateLimits };
  const verified = await client({ ...response, evidence: complete }, true).parseColumn(request);
  assert.equal(verified.evidence.evidenceVersion, "1.2");
  for (const version of ["1.1", "1.2"]) {
    await assert.rejects(() => client({
      ...response, evidence: { ...partial, evidenceVersion: version },
    }).parseColumn(request), { code: "INVALID_RESPONSE" });
  }
  for (const omitted of Object.keys(completePrivateLimits)) {
    const { [omitted]: _omitted, ...limits } = completePrivateLimits;
    await assert.rejects(() => client({
      ...response, evidence: { ...complete, effectiveLimits: limits },
    }).parseColumn(request), { code: "INVALID_RESPONSE" }, omitted);
  }
  for (const body of [response, { ...response, evidence: null }]) {
    assert.equal((await client(body).parseColumn(request)).evidence, null);
    await assert.rejects(() => client(body, true).parseColumn(request), { code: "INVALID_RESPONSE" });
  }
});

test("M2 LineageKit aliases, discovery endpoints, and canonical graph normalization", async () => {
  assert.equal(LineageKitClient, LineageAgentClient);
  assert.equal(LineageKitHttpError, LineageAgentHttpError);

  const client = new LineageKitClient({
    baseUrl: "http://127.0.0.1",
    fetchImpl: async (input) => {
      const url = String(input);
      if (url.endsWith("/v1/dialects")) {
        return Response.json({
          dialects: ["postgres", "mysql"],
          identifierPolicies: {
            postgres: "postgres:unquoted-lower,quoted-case-sensitive",
            mysql: "mysql:table-setting-dependent,column-case-insensitive,reject-case-collision",
          },
        });
      }
      if (url.endsWith("/v1/contract")) {
        return Response.json({
          contractVersion: "1.0.0",
          evidenceVersion: "1.2",
          parserVersion: "0.2.0",
          dialects: ["postgres", "mysql"],
          profiles: ["private", "public"],
        });
      }
      return Response.json({ ok: true });
    },
  });

  const dialects = await client.dialects();
  assert.deepEqual(dialects.dialects, ["postgres", "mysql"]);
  assert.ok(dialects.identifierPolicies.postgres.startsWith("postgres:"));

  const contract = await client.contract();
  assert.equal(contract.contractVersion, "1.0.0");
  assert.equal(contract.evidenceVersion, "1.2");
  assert.deepEqual(contract.profiles, ["private", "public"]);

  const badClient = new LineageKitClient({
    baseUrl: "http://127.0.0.1",
    fetchImpl: async () => Response.json({ dialects: ["not_a_dialect"], identifierPolicies: {} }),
  });
  await assert.rejects(() => badClient.dialects(), { code: "INVALID_RESPONSE" });

  const normalized = normalizeParseResponse({
    status: "OK",
    sqlHash: "a".repeat(64),
    statements: [
      {
        targetTable: "dws.t",
        warnings: ["w1"],
        edges: [
          {
            sourceTable: "ods.s",
            sourceColumn: "z",
            targetTable: "dws.t",
            targetColumn: "a",
            dependencyType: "INDIRECT",
            relation: "FILTER",
            transformExpr: null,
            maskingApplied: false,
          },
          {
            sourceTable: "ods.s",
            sourceColumn: "x",
            targetTable: "dws.t",
            targetColumn: "a",
            dependencyType: "DIRECT",
            relation: "COPY",
            transformExpr: null,
            maskingApplied: false,
          },
        ],
      },
    ],
    diagnostics: [],
    evidence: null,
  });
  assert.equal(normalized.statements[0].edges[0].dependencyType, "DIRECT");
  assert.equal(normalized.statements[0].edges[1].dependencyType, "INDIRECT");
  assert.equal(normalized.statements[0].warningCount, 1);
});

test("SqlWardClient and SqlWardHttpError alias LineageAgentClient/LineageKitClient cleanly", () => {
  assert.strictEqual(SqlWardClient, LineageAgentClient);
  assert.strictEqual(SqlWardClient, LineageKitClient);
  assert.strictEqual(SqlWardHttpError, LineageAgentHttpError);
  assert.strictEqual(SqlWardHttpError, LineageKitHttpError);
});

test("M2 live discovery endpoints match contract on actual HTTP server", async (t) => {
  const baseUrl = process.env.LINEAGE_LIVE_URL;
  if (!baseUrl) {
    t.skip("LINEAGE_LIVE_URL not set");
    return;
  }
  const client = new LineageKitClient({ baseUrl, timeoutMs: 5000, requireEvidence: true });
  const dialects = await client.dialects();
  assert.equal(dialects.dialects.length, 8);
  const contract = await client.contract();
  assert.equal(contract.contractVersion, "1.0.0");
  assert.equal(contract.evidenceVersion, "1.2");
  assert.deepEqual(contract.dialects, dialects.dialects);
});
