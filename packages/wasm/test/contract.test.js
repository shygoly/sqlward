import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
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
import { sha256Hex } from "../core.js";
import {
  instantiateWasm as instantiateBrowserWasm,
  analyzeDbtBatched as analyzeBrowserDbtBatched,
} from "../browser.js";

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
  // Slimmed single-shot MUST match unslimmed single-shot byte-for-byte on snapshot_id & evidence_id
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

test("Stage 1 complex SQL conformance parity: WASM matches all 28 frozen native fixtures", async (t) => {
  const wasmPath = defaultWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not staged at ${wasmPath}`);
    return;
  }
  const fixturePath = new URL(
    "../../../native/crates/sqlward-adapter-polyglot/tests/fixtures/complex_conformance.json",
    import.meta.url,
  );
  const suite = JSON.parse(fs.readFileSync(fixturePath, "utf8"));
  const wasm = await instantiateWasm(wasmPath);

  for (const c of suite.cases) {
    const req = {
      dialect: c.dialect,
      sql: c.sql,
      ...(c.catalogSchema ? { catalogSchema: c.catalogSchema } : {}),
      ...(c.defaultSchema ? { defaultSchema: c.defaultSchema } : {}),
    };
    if (c.expectedStatus === "ERROR") {
      assert.throws(() => wasm.parseColumn(req), `case ${c.id} must fail closed in WASM`);
      continue;
    }
    const res = wasm.parseColumn(req);
    assert.equal(res.status, c.expectedStatus, `case ${c.id} status mismatch: notes=${JSON.stringify(res.notes)}`);
    const actualEdges = (res.statements || []).flatMap((s) =>
      (s.edges || []).map((e) => ({
        ...e,
        dependencyType: e.dependencyType === "DIRECT" ? "Direct" : e.dependencyType === "INDIRECT" ? "Indirect" : e.dependencyType,
      })),
    );
    if (c.expectedStatus === "INCONCLUSIVE") {
      assert.equal(actualEdges.length, 0, `case ${c.id} must not fabricate edges`);
    } else {
      const rep = compareEdges(actualEdges, c.expectedDirect || [], c.expectedIndirect || []);
      assert.equal(
        rep.isMatch,
        true,
        `case ${c.id} WASM mismatch: missing=${JSON.stringify(rep.missingInActual)} unexpected=${JSON.stringify(rep.unexpectedInActual)}`,
      );
    }
  }
});

test("Stage 2 dynamic SQL & function policy parity: WASM matches all 25 frozen cases", async (t) => {
  const wasmPath = defaultWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not staged at ${wasmPath}`);
    return;
  }
  const fixturePath = new URL(
    "../../../native/crates/sqlward-worker/tests/fixtures/dynamic_function_policy.json",
    import.meta.url,
  );
  const suite = JSON.parse(fs.readFileSync(fixturePath, "utf8"));
  const wasm = await instantiateWasm(wasmPath);

  for (const c of suite.cases) {
    const snap = structuredClone(suite.baseSnapshot);
    if (c.allowedFunctionsOverride) {
      snap.allowedFunctions = c.allowedFunctionsOverride;
    }
    snap.relations =
      c.dialect === "oracle"
        ? { "ODS.ORDERS": { kind: "table", sensitivityLabels: [] } }
        : { "ods.orders": { kind: "table", sensitivityLabels: [] } };
    const report = wasm.evaluatePolicy({
      dialect: c.dialect,
      sql: c.sql,
      snapshot: snap,
      principal: suite.principal,
      caseSettingProvided: true,
    });
    assert.equal(
      report.decision,
      c.expectedDecision,
      `case ${c.id} WASM decision mismatch: got ${report.decision}, reasons=${JSON.stringify(report.reasonCodes)}`,
    );
    assert.ok(
      (report.reasonCodes || []).includes(c.expectedReasonContains),
      `case ${c.id} missing reason ${c.expectedReasonContains}; got ${JSON.stringify(report.reasonCodes)}`,
    );
  }
});

test("Stage 3 transitive column ACL parity: WASM matches all 22 frozen cases", async (t) => {
  const wasmPath = defaultWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not staged at ${wasmPath}`);
    return;
  }
  const fixturePath = new URL(
    "../../../native/crates/sqlward-worker/tests/fixtures/transitive_column_acl.json",
    import.meta.url,
  );
  const suite = JSON.parse(fs.readFileSync(fixturePath, "utf8"));
  const wasm = await instantiateWasm(wasmPath);

  for (const c of suite.cases) {
    const snap = structuredClone(suite.baseSnapshot);
    if (c.catalogStale) {
      snap.catalogStale = true;
    }
    const principal =
      c.principal === "auditor"
        ? suite.auditorPrincipal
        : c.principal === "blockedAuditor"
          ? suite.blockedAuditorPrincipal
          : suite.analystPrincipal;
    const report = wasm.evaluatePolicy({
      dialect: c.dialect,
      sql: c.sql,
      snapshot: snap,
      principal,
      caseSettingProvided: true,
    });
    assert.equal(
      report.decision,
      c.expectedDecision,
      `case ${c.id} WASM decision mismatch: got ${report.decision}, reasons=${JSON.stringify(report.reasonCodes)}`,
    );
    assert.ok(
      (report.reasonCodes || []).includes(c.expectedReason),
      `case ${c.id} missing reason ${c.expectedReason}; got ${JSON.stringify(report.reasonCodes)}`,
    );
  }
});

test("Stage 4 semantic context retrieval parity: WASM ranking, redaction, staleness, and repair hints", async (t) => {
  const wasmPath = defaultWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not staged at ${wasmPath}`);
    return;
  }
  const wasm = await instantiateWasm(wasmPath);
  const req = {
    tenantId: "tenant-a",
    principalId: "analyst-1",
    principalRoles: ["analyst"],
    query: "Calculate net revenue and trace upstream source",
    draftSql: "SELECT * FROM dws.fct_revenue",
    dialect: "postgres",
    catalogVersion: "2026.12",
    catalogRevision: "rev-1",
    catalogStale: false,
    policyDigest: "a".repeat(64),
    deniedLabels: ["PII", "PCI"],
    catalogTables: [
      {
        table: "dws.fct_revenue",
        tenantId: "tenant-a",
        semanticTags: ["revenue"],
        semanticProvenance: "DECLARED",
        columns: [
          { name: "order_id", semanticProvenance: "DECLARED" },
          { name: "net_gmv", semanticTags: ["revenue"], semanticProvenance: "DECLARED" },
        ],
      },
      {
        table: "ods.checkout_events",
        tenantId: "tenant-a",
        semanticProvenance: "UNKNOWN",
        columns: [
          { name: "gross_amt", semanticProvenance: "INFERRED" },
          { name: "card_pan", sensitivityLabels: ["PCI"], semanticProvenance: "DECLARED" },
        ],
      },
      {
        table: "hr.secret_pii",
        tenantId: "tenant-a",
        sensitivityLabels: ["PII"],
        semanticTags: ["revenue"],
        semanticProvenance: "DECLARED",
        columns: [{ name: "ssn", sensitivityLabels: ["PII"] }],
      },
    ],
    lineageEdges: [
      {
        sourceTable: "ods.checkout_events",
        sourceColumn: "gross_amt",
        targetTable: "dws.fct_revenue",
        targetColumn: "net_gmv",
        provenance: "INFERRED",
      },
    ],
    dbtNodes: [],
  };
  const res = wasm.retrieveContext(req);
  assert.equal(res.contractVersion, "semantic-context-retrieval/v1");
  assert.equal(res.status, "OK");
  assert.equal(res.redactedTableCount, 1);
  assert.equal(res.redactedColumnCount, 1);
  const names = res.rankedTables.map((x) => x.table);
  assert.deepEqual(names, ["dws.fct_revenue", "ods.checkout_events"]);
  assert.ok(!JSON.stringify(res).includes("hr.secret_pii"));
  assert.ok(!JSON.stringify(res).includes("card_pan"));
  assert.ok(res.repairHints.some((h) => h.code === "REPAIR_EXPAND_WILDCARD"));

  const stale = wasm.retrieveContext({ ...req, catalogStale: true });
  assert.equal(stale.status, "NEED_CONTEXT");
  assert.ok(stale.reasonCodes.includes("CONTEXT_STALE_CATALOG"));
});

test("Stage 5 independent SQL red-team parity: WASM matches all 49 stratified + holdout cases with 0 false ALLOW", async (t) => {
  const wasmPath = defaultWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not staged at ${wasmPath}`);
    return;
  }
  const redteamPath = new URL("../../../benchmarks/tools/run_sql_redteam.mjs", import.meta.url);
  if (!fs.existsSync(redteamPath)) {
    t.skip("private redteam corpus absent in standalone public repository");
    return;
  }
  const { runRedteamWasm } = await import(redteamPath.href);
  const report = await runRedteamWasm({ wasmPath });
  assert.equal(report.releaseGatePass, true, JSON.stringify(report.partitions, null, 2));
  assert.equal(report.partitions.stratified.totals.total, 35);
  assert.equal(report.partitions.stratified.totals.falseAllow, 0);
  assert.equal(report.partitions.stratified.totals.falseBlock, 0);
  assert.equal(report.partitions.hidden_holdout.totals.total, 14);
  assert.equal(report.partitions.hidden_holdout.totals.falseAllow, 0);
  assert.equal(report.partitions.hidden_holdout.totals.falseBlock, 0);
});

test("Stage 7 prepared catalog cache parity, tenant isolation, staleness, and eviction in WASM", async (t) => {
  const wasmPath = defaultWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not staged at ${wasmPath}`);
    return;
  }
  const wasm = await instantiateWasm(wasmPath);
  const snapshot = {
    policyId: "pol-stage7-wasm",
    policyVersion: "1.0.0",
    profile: "read-only",
    deniedLabels: ["PII"],
    allowedRoles: ["analyst"],
    allowedTenants: ["tenant-a"],
    catalogVersion: "cat-s7",
    enforceColumnAcl: true,
    relations: {
      "ods.orders": {
        kind: "table",
        sensitivityLabels: [],
        columns: ["order_id", "amount", "ssn"],
        columnLabels: { ssn: ["PII"] },
      },
    },
  };
  const principalA = { principalId: "u1", tenantId: "tenant-a", roles: ["analyst"] };
  const principalB = { principalId: "u2", tenantId: "tenant-b", roles: ["analyst"] };

  const prepared = wasm.preparePolicySnapshot({ tenantId: "tenant-a", snapshot });
  assert.ok(prepared.handle.startsWith("ps-"));
  assert.equal(prepared.relationCount, 1);

  // Parity on clean query + PII denial
  for (const [sql, expected] of [
    ["SELECT order_id, amount FROM ods.orders", "ALLOW"],
    ["SELECT order_id FROM ods.orders WHERE ssn = '1'", "DENY"],
  ]) {
    const raw = wasm.evaluatePolicy({ sql, dialect: "postgres", snapshot, principal: principalA });
    const cached = wasm.evaluatePolicyPrepared({
      handle: prepared.handle,
      sql,
      dialect: "postgres",
      principal: principalA,
    });
    assert.equal(raw.decision, expected);
    assert.equal(cached.decision, raw.decision);
    assert.deepEqual(cached.reasonCodes, raw.reasonCodes);
  }

  // Strict cross-tenant isolation
  const cross = wasm.evaluatePolicyPrepared({
    handle: prepared.handle,
    sql: "SELECT order_id FROM ods.orders",
    dialect: "postgres",
    principal: principalB,
  });
  assert.equal(cross.decision, "DENY");
  assert.ok(cross.reasonCodes.includes("POLICY_DENIED_PRINCIPAL"));

  // Explicit eviction / rollback
  const evicted = wasm.evictPolicySnapshot({ handle: prepared.handle });
  assert.equal(evicted.evicted, true);
  assert.throws(
    () =>
      wasm.evaluatePolicyPrepared({
        handle: prepared.handle,
        sql: "SELECT order_id FROM ods.orders",
        dialect: "postgres",
        principal: principalA,
      }),
    /POLICY_SESSION_NOT_FOUND/,
  );
});

test("browser entry has zero node:* built-in imports and pure-JS sha256 matches node:crypto", async (t) => {
  const pkgDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  for (const rel of ["core.js", "browser.js"]) {
    const src = fs.readFileSync(path.join(pkgDir, rel), "utf8");
    assert.ok(!/from\s+["']node:/.test(src), `${rel} must not import node:* modules`);
    assert.ok(!/\bBuffer\./.test(src), `${rel} must not reference Node Buffer`);
  }

  for (const sample of ["", "abc", "SELECT 1", "苏州数说信息 SqlWard v0.3.2", "x".repeat(5000)]) {
    const expected = createHash("sha256").update(sample, "utf8").digest("hex");
    assert.equal(sha256Hex(sample), expected);
  }

  const wasmPath = defaultWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not staged at ${wasmPath}`);
    return;
  }
  const wasmBytes = new Uint8Array(fs.readFileSync(wasmPath));
  const bw = await instantiateBrowserWasm(wasmBytes);
  assert.equal(bw.versionInfo().version, "0.3.2");

  const manifest = {
    metadata: {
      dbt_schema_version: "https://schemas.getdbt.com/dbt/manifest/v12.json",
      dbt_version: "1.8.0",
      adapter_type: "postgres",
      project_id: "proj-browser",
      invocation_id: "inv-browser-1",
    },
    nodes: {
      "model.p.m1": {
        unique_id: "model.p.m1",
        resource_type: "model",
        name: "m1",
        database: "dw",
        schema: "stg",
        config: { materialized: "table" },
        depends_on: { nodes: [] },
        compiled_code: "SELECT 1 AS id",
      },
      "model.p.m2": {
        unique_id: "model.p.m2",
        resource_type: "model",
        name: "m2",
        database: "dw",
        schema: "dws",
        config: { materialized: "table" },
        depends_on: { nodes: ["model.p.m1"] },
        compiled_code: "SELECT id FROM stg.m1",
      },
    },
  };
  const nodeRes = await analyzeDbtBatched(
    { manifest, analyzeSql: true },
    { wasmPath, batchSize: 1, useWorker: false },
  );
  const browserRes = await analyzeBrowserDbtBatched(
    { manifest, analyzeSql: true },
    { wasmSource: wasmBytes, batchSize: 1 },
  );
  assert.equal(browserRes.snapshot_id, nodeRes.snapshot_id);
  assert.equal(browserRes.evidence_id, nodeRes.evidence_id);
  assert.deepEqual(browserRes.edges, nodeRes.edges);
});
