import { instantiateWasm } from "../../packages/wasm/index.js";

const physicalSchema = {
  "ods.orders": [
    "order_id",
    "customer_id",
    "gross_amount",
    "discount_amount",
    "channel",
    "order_date",
    "customer_ssn",
  ],
  "dim.customers": ["customer_id", "region_code", "gross_amount"],
};

const ontologySnapshot = {
  schemaVersion: "1.0.0",
  snapshotId: "retail-analytics-v12",
  dialect: "postgres",
  logicalTables: [
    {
      logicalTableId: "lt_orders",
      tableRole: "FACT",
      physicalRelation: "ods.orders",
      customViewSql: null,
    },
    {
      logicalTableId: "lt_customers",
      tableRole: "LOOKUP",
      physicalRelation: "dim.customers",
      customViewSql: null,
    },
  ],
  objects: [
    {
      objectCode: "net_revenue",
      objectType: "METRIC",
      maxSensitivity: "L2",
      spec: {
        metricKind: "BASE",
        aggregation: "SUM",
        allowedDimensions: ["region", "order_date", "channel"],
      },
    },
    { objectCode: "region", objectType: "ATTRIBUTE", maxSensitivity: "L1", spec: {} },
    { objectCode: "order_date", objectType: "DIMENSION", maxSensitivity: "L1", spec: {} },
    { objectCode: "channel", objectType: "ATTRIBUTE", maxSensitivity: "L1", spec: {} },
  ],
  mappings: [
    {
      objectCode: "net_revenue",
      mappingRole: "MEASURE",
      logicalTableId: "lt_orders",
      physicalColumn: null,
      expressionSql: "gross_amount - discount_amount",
      valueNormalization: null,
      priority: 100,
    },
    {
      objectCode: "region",
      mappingRole: "DESC",
      logicalTableId: "lt_customers",
      physicalColumn: null,
      expressionSql: "LOWER(TRIM(region_code))",
      valueNormalization: { na: "North America", eu: "Europe" },
      priority: 100,
    },
    {
      objectCode: "order_date",
      mappingRole: "TIME",
      logicalTableId: "lt_orders",
      physicalColumn: "order_date",
      expressionSql: null,
      valueNormalization: null,
      priority: 100,
    },
    {
      objectCode: "channel",
      mappingRole: "FILTER",
      logicalTableId: "lt_orders",
      physicalColumn: "channel",
      expressionSql: null,
      valueNormalization: null,
      priority: 100,
    },
  ],
  links: [
    {
      fromLogicalTableId: "lt_orders",
      toLogicalTableId: "lt_customers",
      linkType: "HAS_ATTRIBUTE",
      cardinality: "N:1",
      joinSpecs: [{ leftColumn: "customer_id", rightColumn: "customer_id", joinType: "LEFT" }],
    },
  ],
};

const policySnapshot = {
  policyId: "pol-retail-ro",
  policyVersion: "1.0.0",
  profile: "read-only",
  deniedLabels: ["PII"],
  enforceColumnAcl: true,
  relations: {
    "ods.orders": {
      kind: "table",
      sensitivityLabels: [],
      columns: physicalSchema["ods.orders"],
      columnLabels: { customer_ssn: ["PII"] },
    },
    "dim.customers": {
      kind: "table",
      sensitivityLabels: [],
      columns: physicalSchema["dim.customers"],
      columnLabels: {},
    },
  },
};

const sw = await instantiateWasm();
const prepared = sw.prepareSemanticSnapshot(ontologySnapshot, physicalSchema, policySnapshot);
if (prepared.status !== "OK") {
  console.error("Prepare failed:", prepared.diagnostics);
  process.exit(1);
}

const result = sw.compileSemanticQuery(
  prepared.handle,
  {
    queryId: "q-001",
    metrics: ["net_revenue"],
    dimensions: [
      { objectCode: "region" },
      { objectCode: "order_date", timeGrain: "MONTH" },
    ],
    filters: [
      { objectCode: "channel", op: "IN", values: ["ONLINE", "PARTNER"] },
      { objectCode: "order_date", op: "GTE", values: ["2025-01-01"] },
    ],
    orderBy: [{ objectCode: "order_date", direction: "ASC" }],
    limit: 100,
  },
  { principalId: "analyst-1", tenantId: "retail", roles: ["analyst"] },
);

console.log(JSON.stringify(result, null, 2));
sw.evictSemanticSnapshot(prepared.handle);
