import assert from "node:assert/strict";
import test from "node:test";
import { instantiateWasm } from "../index.js";

test("WASM parity: typed catalog target validation, quoted PG identity, decoupled ontology/mapping & relational plan IR", async () => {
  const sw = await instantiateWasm();

  // 1. Typed catalog: nullable VARCHAR -> NOT NULL INTEGER rejected without validated cast
  const typedCatalog = {
    schemaVersion: "1.0.0",
    catalogId: "dw-pg-v1",
    sourceSystemId: "warehouse-a",
    dialect: "postgres",
    completeness: "COMPLETE",
    tables: [
      {
        qualifiedName: "ods.patients",
        completeness: "COMPLETE",
        columns: [
          {
            name: "patient_id",
            rawType: "INTEGER",
            nullable: false,
            hasDefault: false,
            isGenerated: false,
          },
          {
            name: "age",
            rawType: "INTEGER",
            nullable: false,
            hasDefault: false,
            isGenerated: false,
          },
        ],
        primaryKey: ["patient_id"],
      },
    ],
  };

  const catRes = sw.validateTypedCatalog({
    catalog: typedCatalog,
    assignmentCheck: {
      table: "ods.patients",
      column: "age",
      sourceType: { kind: "STRING", maxLength: 32 },
      sourceNullable: true,
      hasValidatedCast: false,
    },
  });
  assert.equal(catRes.report.valid, true);
  assert.equal(catRes.assignment.compatible, false);
  const assignCodes = catRes.assignment.diagnostics.map((d) => d.code);
  assert.ok(assignCodes.includes("TARGET_TYPE_CAST_REQUIRED"));
  assert.ok(assignCodes.includes("TARGET_NULLABILITY_VIOLATION"));

  // Legacy names-only catalog preserves quoted mixed-case PG identity without inventing types
  const legacyRes = sw.validateTypedCatalog({
    catalogId: "legacy-pg",
    dialect: "postgres",
    legacyPhysicalSchema: {
      'public."PatientRecords"': ['"PatientId"', "mrn"],
    },
  });
  assert.equal(legacyRes.report.valid, true);
  assert.equal(legacyRes.report.completeness, "INCOMPLETE_LEGACY_NAMES_ONLY");
  assert.equal(legacyRes.catalog.tables[0].columns[0].name, "PatientId");
  assert.equal(legacyRes.catalog.tables[0].columns[0].quoted, true);
  assert.equal(legacyRes.catalog.tables[0].columns[0].dataType, undefined);

  // 2. Decoupled ontology + multiple independent mappings + v1 lowering guard
  const ontology = {
    schemaVersion: "1.0.0",
    ontologyId: "clinical-core",
    version: "1.0.0",
    entities: [{ entityId: "Patient", name: "Patient", identityAttributes: ["patient_id"] }],
    attributes: [{ attributeId: "patient_id", ownerId: "Patient", objectType: "DIMENSION" }],
  };
  const firstCheck = sw.validateDecoupledMapping({
    ontology,
    catalog: typedCatalog,
    mappingSet: {
      schemaVersion: "1.0.0",
      mappingSetId: "map-1",
      version: "1.0.0",
      ontologyId: "clinical-core",
      ontologyDigest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
      catalogId: "dw-pg-v1",
      catalogDigest: catRes.report.catalogDigest,
      direction: "READ",
      tableBindings: [
        {
          bindingId: "tb_pat",
          tableRole: "DIMENSION",
          targetEntityOrEventId: "Patient",
          physicalRelation: "ods.patients",
        },
      ],
      fieldMappings: [
        {
          mappingId: "fm_1",
          attributeId: "patient_id",
          mappingRole: "KEY",
          bindingId: "tb_pat",
          physicalColumn: "patient_id",
        },
      ],
    },
  });
  assert.equal(firstCheck.report.valid, false);
  assert.ok(firstCheck.report.diagnostics.some((d) => d.code === "STALE_ONTOLOGY_DIGEST"));

  const validMappingRes = sw.validateDecoupledMapping({
    ontology,
    catalog: typedCatalog,
    lowerToV1: true,
    mappingSet: {
      schemaVersion: "1.0.0",
      mappingSetId: "map-1",
      version: "1.0.0",
      ontologyId: "clinical-core",
      ontologyDigest: firstCheck.report.ontologyDigest,
      catalogId: "dw-pg-v1",
      catalogDigest: catRes.report.catalogDigest,
      direction: "READ",
      tableBindings: [
        {
          bindingId: "tb_pat",
          tableRole: "DIMENSION",
          targetEntityOrEventId: "Patient",
          physicalRelation: "ods.patients",
        },
      ],
      fieldMappings: [
        {
          mappingId: "fm_1",
          attributeId: "patient_id",
          mappingRole: "KEY",
          bindingId: "tb_pat",
          physicalColumn: "patient_id",
        },
      ],
    },
  });
  assert.equal(validMappingRes.report.valid, true);
  assert.equal(validMappingRes.loweredV1.ok, true);
  assert.equal(validMappingRes.loweredV1.snapshot.dialect, "postgres");

  // 3. Relational Plan IR validation & deterministic lowering
  const planRes = sw.lowerRelationalPlan({
    catalog: typedCatalog,
    plan: {
      schemaVersion: "1.0.0",
      planId: "p-1",
      dialect: "postgres",
      rootNodeId: "proj_1",
      nodes: [
        {
          nodeId: "scan_1",
          op: { op: "SCAN", relation: "ods.patients", alias: "p" },
          outputSchema: [
            { colId: "c_pid", name: "patient_id", dataType: { kind: "INTEGER", bits: 32 } },
            { colId: "c_age", name: "age", dataType: { kind: "INTEGER", bits: 32 } },
          ],
        },
        {
          nodeId: "proj_1",
          op: {
            op: "PROJECT",
            input: "scan_1",
            items: [
              {
                colId: "out_pid",
                alias: "patient_id",
                expr: { kind: "COLUMN", nodeId: "scan_1", colId: "c_pid", name: "patient_id" },
              },
            ],
          },
          outputSchema: [{ colId: "out_pid", name: "patient_id" }],
        },
      ],
    },
  });
  assert.equal(planRes.status, "OK");
  assert.ok(planRes.sql.includes("SELECT patient_id AS patient_id FROM n_scan_1"));
  assert.ok(planRes.columnLineage.out_pid.includes("ods.patients.patient_id"));
  assert.ok(planRes.columnLineage.out_pid.includes("ir:proj_1:out_pid"));

  // 4. Hardened strict write mode fails closed without PolicySnapshot
  const prep = sw.prepareSemanticSnapshot({
    ontologySnapshot: {
      schemaVersion: "1.0.0",
      snapshotId: "strict-snap",
      dialect: "postgres",
      logicalTables: [
        { logicalTableId: "lt_p", tableRole: "FACT", physicalRelation: "ods.patients" },
      ],
      objects: [
        {
          objectCode: "cnt",
          objectType: "METRIC",
          spec: { metricKind: "BASE", aggregation: "COUNT" },
        },
      ],
      mappings: [
        {
          objectCode: "cnt",
          mappingRole: "MEASURE",
          logicalTableId: "lt_p",
          physicalColumn: "patient_id",
        },
      ],
      links: [],
    },
    physicalSchema: { "ods.patients": ["patient_id", "age"] },
  });
  assert.equal(prep.status, "OK");
  assert.ok(prep.catalogDigest.startsWith("sha256:"));

  const legacyCompile = sw.compileSemanticQuery({
    handle: prep.handle,
    query: { metrics: ["cnt"] },
  });
  assert.equal(legacyCompile.status, "OK");
  assert.equal(
    legacyCompile.policyDecision.evaluationStatus,
    "NOT_EVALUATED_LEGACY_READ_ONLY",
  );

  const strictWrite = sw.compileSemanticQuery({
    handle: prep.handle,
    query: { metrics: ["cnt"] },
    compileMode: "STRICT_EXECUTABLE_WRITE",
  });
  assert.equal(strictWrite.status, "DENIED");
  assert.equal(strictWrite.sql, null);
  assert.equal(strictWrite.policyDecision.evaluationStatus, "MISSING_POLICY");
});
