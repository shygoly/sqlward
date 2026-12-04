import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import {
  analyzeDbtBatched,
  compareEdges,
  defaultWasmPath,
  instantiateWasm,
  runWasmWorker,
  slimDbtManifest,
  PROMOTED,
  CONTRACT_VERSION,
  MAX_WASM_INPUT_BYTES,
  MAX_WASM_DBT_INPUT_BYTES,
} from "../index.js";

test("v0.3.2 pure-Rust WASM contract is promoted and bounds are declared", () => {
  assert.equal(PROMOTED, true);
  assert.equal(CONTRACT_VERSION, "0.3.2");
  assert.equal(MAX_WASM_INPUT_BYTES, 1_048_576);
  assert.equal(MAX_WASM_DBT_INPUT_BYTES, 8 * 1_048_576);
});

test("compareEdges matches shared fixture shape", () => {
  const actual = [
    {
      sourceTable: "ods.orders",
      sourceColumn: "id",
      targetTable: "dws.out",
      targetColumn: "a",
      dependencyType: "Direct",
      relation: "COPY",
      maskingApplied: false,
    },
  ];
  const expectedDirect = [
    {
      sourceTable: "ods.orders",
      sourceColumn: "id",
      targetTable: "dws.out",
      targetColumn: "a",
      relation: "COPY",
      maskingApplied: false,
    },
  ];
  const report = compareEdges(actual, expectedDirect, []);
  assert.equal(report.isMatch, true);
});

test("full-SQL WASM runtime: 8-dialect parse, M6 policy, adapters, byte cap, and worker cancel", async (t) => {
  const wasmPath = defaultWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not staged at ${wasmPath}`);
    return;
  }
  const wasm = await instantiateWasm(wasmPath);
  assert.equal(wasm.promoted, true);
  assert.equal(wasm.maxInputBytes, MAX_WASM_INPUT_BYTES);
  assert.equal(wasm.maxDbtInputBytes, MAX_WASM_DBT_INPUT_BYTES);

  const info = wasm.versionInfo();
  assert.equal(info.version, "0.3.2");
  assert.equal(info.maxDbtInputBytes, MAX_WASM_DBT_INPUT_BYTES);
  assert.equal(info.sqlParseInWasm, true);
  assert.equal(info.pythonRequired, false);
  assert.equal(info.promoted, true);
  assert.equal(info.dialects.length, 8);

  // 1. Real SQL parsing + column lineage directly inside WASM (0 Python!)
  const parsed = wasm.parseColumn({
    dialect: "postgres",
    sql: "INSERT INTO dws.order_summary (user_id, total_amt) SELECT o.user_id, SUM(o.amount) FROM ods.orders o WHERE o.status = 'PAID' GROUP BY o.user_id",
    catalogSchema: { "ods.orders": ["user_id", "amount", "status"] },
  });
  assert.equal(parsed.status, "OK");
  assert.equal(parsed.promoted, true);
  assert.equal(parsed.graphDigest.length, 64);
  assert.ok(parsed.statements[0].edges.length >= 2);

  // Worker execution matches in-process SQL parse
  const workerParsed = await runWasmWorker(
    "parseColumn",
    {
      dialect: "tsql",
      sql: "INSERT INTO [dws].[out] ([id]) SELECT [id] FROM [ods].[src]",
    },
    { wasmPath },
  );
  assert.equal(workerParsed.status, "OK");
  assert.equal(workerParsed.statements[0].edges.length, 1);

  // 2. Real M6 security policy directly inside WASM
  const denied = wasm.evaluatePolicy({
    dialect: "postgres",
    sql: "DELETE FROM ods.orders",
    snapshot: {
      policyId: "pol-wasm-v030",
      policyVersion: "1.0.0",
      profile: "read-only",
      relations: { "ods.orders": { kind: "table", sensitivityLabels: [] } },
    },
    principal: { principalId: "u1", tenantId: "t1", roles: ["analyst"] },
  });
  assert.equal(denied.decision, "DENY");

  // 3. Pure-Rust adapters inside WASM: bind, dbt, OMOP, robot
  const bound = wasm.bind({
    dialect: "postgres",
    sql: "INSERT INTO dws.out (id) SELECT id FROM ods.orders",
    catalogSchema: { "ods.orders": ["id"], "dws.out": ["id"] },
  });
  assert.equal(bound.contractVersion, "binding-report/v1");
  assert.equal(bound.status, "OK");

  const fullDbtManifest = {
    metadata: {
      dbt_schema_version: "https://schemas.getdbt.com/dbt/manifest/v12.json",
      dbt_version: "1.8.0",
      adapter_type: "postgres",
      project_id: "proj-wasm",
      invocation_id: "inv-wasm-1",
    },
    macros: { "macro.p.huge": { macro_sql: "x".repeat(40_000) } },
    docs: { "doc.p.huge": { block_contents: "d".repeat(40_000) } },
    sources: {
      "source.p.raw.orders": {
        unique_id: "source.p.raw.orders",
        resource_type: "source",
        name: "orders",
        database: "dw",
        schema: "raw",
        description: "desc".repeat(2000),
      },
    },
    nodes: {
      "model.p.eph_clean": {
        unique_id: "model.p.eph_clean",
        resource_type: "model",
        name: "eph_clean",
        database: "dw",
        schema: "stg",
        config: { materialized: "ephemeral" },
        depends_on: { nodes: ["source.p.raw.orders"] },
        compiled_code: "SELECT id, amount FROM raw.orders",
        raw_code: "raw".repeat(4000),
      },
      "model.p.stg_orders": {
        unique_id: "model.p.stg_orders",
        resource_type: "model",
        name: "stg_orders",
        database: "dw",
        schema: "stg",
        config: { materialized: "view" },
        depends_on: { nodes: ["model.p.eph_clean"] },
        compiled_code: "SELECT id, amount FROM __dbt__cte__eph_clean",
        raw_code: "raw".repeat(4000),
      },
      "model.p.fct_orders": {
        unique_id: "model.p.fct_orders",
        resource_type: "model",
        name: "fct_orders",
        database: "dw",
        schema: "dws",
        config: { materialized: "table" },
        depends_on: { nodes: [] },
        compiled_code: "SELECT id, SUM(amount) AS total_amount FROM stg.stg_orders GROUP BY id",
      },
    },
    parent_map: {
      "model.p.fct_orders": ["model.p.stg_orders"],
    },
  };

  // Lossless manifest slimming slashes bloat (>90% reduction here) without losing lineage
  const rawFullLen = JSON.stringify(fullDbtManifest).length;
  const slimmedLen = JSON.stringify(slimDbtManifest(fullDbtManifest)).length;
  assert.ok(slimmedLen * 10 < rawFullLen, `expected >90% slimming: ${slimmedLen} vs ${rawFullLen}`);

  // Accepts raw JSON string manifest cleanly (never silently returns empty nodes!)
  const fullDbtManifestRaw = JSON.stringify(fullDbtManifest);
  const dbtSnapRaw = wasm.analyzeDbt(
    { manifest: fullDbtManifestRaw, analyzeSql: true },
    { slim: false },
  );
  const dbtSnap = wasm.analyzeDbt({
    manifest: fullDbtManifestRaw,
    analyzeSql: true,
  });
  assert.equal(dbtSnap.contract_version, "dbt-project-analysis/v1");
  assert.equal(dbtSnap.operation, "analyze");
  assert.ok(dbtSnap.snapshot_id.startsWith("sha256:"));
  assert.ok(dbtSnap.evidence_id.startsWith("sha256:"));
  assert.equal(dbtSnap.snapshot_id, dbtSnapRaw.snapshot_id);
  assert.equal(dbtSnap.evidence_id, dbtSnapRaw.evidence_id);
  assert.deepEqual(dbtSnap.artifacts, dbtSnapRaw.artifacts);
  assert.equal(dbtSnap.nodes.length, 4);
  assert.equal(dbtSnap.edges.declared.length, 3);
  assert.ok(
    dbtSnap.edges.declared.some(
      (e) => e.reason === "MANIFEST_PARENT_MAP" && e.to_node === "model.p.fct_orders",
    ),
  );
  assert.ok(
    dbtSnap.edges.inferred.some(
      (e) =>
        e.to_node === "model.p.stg_orders" &&
        e.from_node === "model.p.eph_clean" &&
        e.reason === "RESOLVED_VIA_EPHEMERAL_CTE",
    ),
  );

  // Fail-closed on non-object or invalid string manifest (never silently empty!)
  assert.throws(() => wasm.analyzeDbt({ manifest: null }), /INVALID_ARTIFACT_JSON/);
  assert.throws(() => wasm.analyzeDbt({ manifest: "/path/to/manifest.json" }), /INVALID_ARTIFACT_JSON/);
  assert.throws(
    () =>
      wasm.analyzeDbt(
        {
          manifest: {
            metadata: { dbt_schema_version: "https://schemas.getdbt.com/dbt/manifest/v99.json" },
            nodes: {},
          },
        },
        { slim: false },
      ),
    /UNSUPPORTED_ARTIFACT_SCHEMA_VERSION/,
  );

  // Automatic batched Worker analysis (batchSize: 1 forces multi-batch Workers!) MUST match
  // unslimmed single-shot byte-for-byte on nodes, edges, artifacts, snapshot_id, and evidence_id!
  const batchedSnap = await analyzeDbtBatched(
    { manifest: fullDbtManifestRaw, analyzeSql: true },
    { wasmPath, batchSize: 1, useWorker: true },
  );
  assert.deepEqual(batchedSnap.nodes, dbtSnapRaw.nodes);
  assert.deepEqual(batchedSnap.edges.declared, dbtSnapRaw.edges.declared);
  assert.deepEqual(batchedSnap.edges.inferred, dbtSnapRaw.edges.inferred);
  assert.deepEqual(batchedSnap.artifacts, dbtSnapRaw.artifacts);
  assert.equal(batchedSnap.snapshot_id, dbtSnapRaw.snapshot_id);
  assert.equal(batchedSnap.evidence_id, dbtSnapRaw.evidence_id);

  // Standalone diffDbt & impactDbt inside WASM
  const dbtDiff = wasm.diffDbt({ base: dbtSnap, head: batchedSnap });
  assert.equal(dbtDiff.operation, "diff");
  assert.equal(dbtDiff.added_nodes.length, 0);
  const dbtImpact = wasm.impactDbt({
    snapshot: dbtSnap,
    origin_node: "source.p.raw.orders",
    direction: "downstream",
  });
  assert.equal(dbtImpact.operation, "impact");
  assert.equal(dbtImpact.impacted_nodes.length, 3);

  const mappingImpact = wasm.analyzeMappingImpact({
    baseRelease: {
      releaseId: "omop",
      version: "1.0.0",
      cdmVersion: "5.4",
      rules: [
        {
          ruleId: "r1",
          sourceTable: "ehr.patient",
          sourceColumn: "birth_year",
          targetTable: "cdm.person",
          targetColumn: "year_of_birth",
          conceptDomain: "Person",
          transformExpr: "birth_year",
          sensitivityTags: ["PHI"],
        },
      ],
    },
    headRelease: {
      releaseId: "omop",
      version: "2.0.0",
      cdmVersion: "5.4",
      rules: [
        {
          ruleId: "r1",
          sourceTable: "ehr.patient",
          sourceColumn: "birth_year",
          targetTable: "cdm.person",
          targetColumn: "year_of_birth",
          conceptDomain: "Person",
          transformExpr: "COALESCE(birth_year, 1900)",
          sensitivityTags: ["PHI"],
        },
      ],
    },
    downstreamEdges: [],
    protectedTables: ["cdm.person"],
  });
  assert.equal(mappingImpact.decision, "BLOCK");

  const robotRes = wasm.queryRobotImpact({
    snapshot: {
      contractVersion: "robot-artifact-lineage/v1",
      snapshotId: "s1",
      capturedAtEpochSec: 1700000000,
      maxAgeSeconds: 3600,
      nodes: [
        { artifactId: "ep-1", kind: "Episode" },
        { artifactId: "ds-1", kind: "Dataset" },
      ],
      edges: [{ sourceId: "ep-1", targetId: "ds-1", relation: "DERIVED_FROM" }],
    },
    artifactId: "ep-1",
    direction: "downstream",
    nowEpochSec: 1700000050,
  });
  assert.equal(robotRes.status, "OK");
  assert.deepEqual(robotRes.impactedArtifacts, ["ds-1"]);

  // 4. Graph digest permutation invariance + downstream impact
  const edgesA = [
    {
      sourceTable: "ods.orders",
      sourceColumn: "amount",
      targetTable: "stg.orders",
      targetColumn: "amount",
      dependencyType: "Direct",
      relation: "COPY",
      transformExpr: null,
      maskingApplied: false,
    },
    {
      sourceTable: "stg.orders",
      sourceColumn: "amount",
      targetTable: "dws.fct_orders",
      targetColumn: "net_amount",
      dependencyType: "Indirect",
      relation: "TRANSFORM",
      transformExpr: null,
      maskingApplied: false,
    },
  ];
  const d1 = wasm.graphDigestFromEdges(edgesA);
  const d2 = wasm.graphDigestFromEdges([...edgesA].reverse());
  assert.equal(d1.length, 64);
  assert.equal(d1, d2);
  assert.equal(await runWasmWorker("graphDigest", { edges: edgesA }, { wasmPath }), d1);

  // 5. Oversized payload (> 1 MiB) rejected fail-closed
  const huge = "x".repeat(MAX_WASM_INPUT_BYTES + 128);
  assert.throws(() => wasm.graphDigestFromEdges(huge), /WASM_INPUT_TOO_LARGE/);
  await assert.rejects(
    () => runWasmWorker("graphDigest", { edges: huge }, { wasmPath }),
    /WASM_INPUT_TOO_LARGE/,
  );

  // 6. Hung worker terminated cleanly via AbortController cancellation
  const ac = new AbortController();
  setTimeout(() => ac.abort(), 30);
  await assert.rejects(
    () => runWasmWorker("__spin_for_cancel_test__", { edges: [] }, { wasmPath, signal: ac.signal, timeoutMs: 5000 }),
    /WASM_CANCELLED/,
  );
});
