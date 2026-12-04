// Regression tests for the findings of the independent adversarial review of
// pilot-node-dbt-non-sql. Each test pins one fail-closed rule.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, symlinkSync, mkdirSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeDbtBundle } from '../src/dbt/pilot.mjs';
import { GlueError } from '../src/errors.mjs';

const NATIVE_BIN = process.env.SQLWARD_NATIVE_BIN || process.env.LINEAGEKIT_NATIVE_BIN;
const dirs = [];

function tmp() {
  const d = mkdtempSync(join(tmpdir(), 'lk-dbt-reg-'));
  dirs.push(d);
  return d;
}

function manifest({ nodes = {}, sources = {}, exposures = {}, adapter = 'postgres', semanticModels } = {}) {
  const m = {
    metadata: { dbt_schema_version: 'https://schemas.getdbt.com/dbt/manifest/v11.json', adapter_type: adapter },
    nodes,
    sources,
    exposures,
  };
  if (semanticModels) m.semantic_models = semanticModels;
  return m;
}

function model(id, { name, materialized = 'table', deps = [], sql, db = 'db', schema = 'sch', alias, quoting } = {}) {
  const entry = {
    unique_id: id,
    resource_type: 'model',
    name,
    alias: alias ?? name,
    database: db,
    schema,
    config: { materialized },
    depends_on: { nodes: deps },
  };
  if (sql !== undefined) entry.compiled_code = sql;
  if (quoting) entry.quoting = quoting;
  return entry;
}

function source(id, { name, identifier = name, db = 'db', schema = 'sch' } = {}) {
  return {
    unique_id: id,
    resource_type: 'source',
    name,
    identifier,
    database: db,
    schema,
    depends_on: { nodes: [] },
  };
}

function catalogFor(ids) {
  const nodes = {};
  for (const id of ids) nodes[id] = { columns: { a: { name: 'a', index: 1 } } };
  return { metadata: { dbt_schema_version: 'https://schemas.getdbt.com/dbt/catalog/v1.json' }, nodes };
}

async function withBundle(manifestObj, catalogObj, fn) {
  const dir = tmp();
  writeFileSync(join(dir, 'manifest.json'), JSON.stringify(manifestObj));
  if (catalogObj) writeFileSync(join(dir, 'catalog.json'), JSON.stringify(catalogObj));
  return fn(dir);
}

// Fake native analyzer. Edges use '$TARGET' as the target relation placeholder; it is
// replaced with the INSERT target from the request. Each call returns the same config.
function fakeAnalyzer({ status = 'OK', notes = [], edges = [] } = {}) {
  const cfg = JSON.stringify({ status, notes, edges });
  const script = `#!${process.execPath}
const cfg = ${cfg};
let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (c) => { input += c; });
process.stdin.on('end', () => {
  const req = JSON.parse(input);
  const m = /^INSERT INTO (\\S+) \\(/.exec(req.sql);
  const target = m ? m[1] : 'NO_TARGET';
  const edges = cfg.edges.map((e) => ({
    sourceTable: e.sourceTable,
    sourceColumn: e.sourceColumn ?? 'x',
    targetTable: e.targetTable === '$TARGET' ? target : e.targetTable,
    targetColumn: e.targetColumn ?? 'a',
    dependencyType: e.dependencyType ?? 'DIRECT',
    relation: 'DIRECT',
    maskingApplied: false,
  }));
  process.stdout.write(JSON.stringify({ ok: true, result: { status: cfg.status, notes: cfg.notes, edges } }));
});
`;
  const d = tmp();
  const p = join(d, 'fake-lineagekit');
  writeFileSync(p, script);
  chmodSync(p, 0o755);
  return p;
}

const MISSING_BINARY = '/nonexistent/lineagekit-should-not-spawn';

// ---- Probe 1: CTE scope -------------------------------------------------------

test('REG CTE: a __dbt__cte__ name maps to an ephemeral model only when the model depends on it', async () => {
  const m = manifest({
    nodes: {
      'model.pkg.eph': model('model.pkg.eph', { name: 'eph', materialized: 'ephemeral', sql: 'SELECT 1' }),
      'model.pkg.m': model('model.pkg.m', {
        name: 'm',
        deps: ['source.pkg.raw.real_src'],
        sql: 'WITH __dbt__cte__eph AS (SELECT x AS a FROM db.sch.real_src) SELECT a FROM __dbt__cte__eph',
      }),
    },
    sources: { 'source.pkg.raw.real_src': source('source.pkg.raw.real_src', { name: 'real_src' }) },
  });
  const binary = fakeAnalyzer({ edges: [{ sourceTable: '__dbt__cte__eph', sourceColumn: 'a', targetTable: '$TARGET' }] });
  await withBundle(m, catalogFor(['model.pkg.m']), async (dir) => {
    const out = await analyzeDbtBundle({ dir, binary });
    assert.deepEqual(out.namespaces.inferred, []);
    assert.ok(out.diagnostics.some((d) => d.code === 'UNMAPPED_RELATION' && d.detail === '__dbt__cte__eph'));
  });
});

test('REG CTE: a dependent model maps the CTE name to its ephemeral dependency', async () => {
  const m = manifest({
    nodes: {
      'model.pkg.eph': model('model.pkg.eph', { name: 'eph', materialized: 'ephemeral', sql: 'SELECT 1' }),
      'model.pkg.m': model('model.pkg.m', {
        name: 'm',
        deps: ['model.pkg.eph'],
        sql: 'SELECT a FROM __dbt__cte__eph',
      }),
    },
  });
  const binary = fakeAnalyzer({ edges: [{ sourceTable: '__dbt__cte__eph', sourceColumn: 'a', targetTable: '$TARGET' }] });
  await withBundle(m, catalogFor(['model.pkg.m']), async (dir) => {
    const out = await analyzeDbtBundle({ dir, binary });
    assert.equal(out.namespaces.inferred.length, 1);
    assert.equal(out.namespaces.inferred[0].from_node, 'model.pkg.eph');
    assert.equal(out.namespaces.inferred[0].to_node, 'model.pkg.m');
  });
});

test('REG CTE: an ephemeral model does not shadow a physical source with the same relation', async () => {
  const m = manifest({
    nodes: {
      'model.pkg.eph': model('model.pkg.eph', { name: 'eph', materialized: 'ephemeral', db: 'db', schema: 'sch', alias: 'orders', sql: 'SELECT 1' }),
      'model.pkg.m': model('model.pkg.m', { name: 'm', deps: ['source.pkg.raw.orders'], sql: 'SELECT a FROM db.sch.orders' }),
    },
    sources: { 'source.pkg.raw.orders': source('source.pkg.raw.orders', { name: 'orders' }) },
  });
  const binary = fakeAnalyzer({ edges: [{ sourceTable: 'db.sch.orders', sourceColumn: 'a', targetTable: '$TARGET' }] });
  await withBundle(m, catalogFor(['model.pkg.m']), async (dir) => {
    const out = await analyzeDbtBundle({ dir, binary });
    assert.equal(out.namespaces.inferred.length, 1);
    assert.equal(out.namespaces.inferred[0].from_node, 'source.pkg.raw.orders');
  });
});

test('REG CTE: a physical reference to an ephemeral relation name never resolves to the ephemeral model', async () => {
  const m = manifest({
    nodes: {
      'model.pkg.eph': model('model.pkg.eph', { name: 'eph', materialized: 'ephemeral', db: 'db', schema: 'sch', alias: 'orders', sql: 'SELECT 1' }),
      'model.pkg.m': model('model.pkg.m', { name: 'm', sql: 'SELECT a FROM db.sch.orders' }),
    },
  });
  const binary = fakeAnalyzer({ edges: [{ sourceTable: 'db.sch.orders', sourceColumn: 'a', targetTable: '$TARGET' }] });
  await withBundle(m, catalogFor(['model.pkg.m']), async (dir) => {
    const out = await analyzeDbtBundle({ dir, binary });
    assert.ok(!out.namespaces.inferred.some((e) => e.from_node === 'model.pkg.eph'));
    assert.ok(out.diagnostics.some((d) => d.code === 'UNMAPPED_RELATION' && d.detail === 'db.sch.orders'));
  });
});

// ---- Probe 2: multi-statement and status -------------------------------------

test('REG statements: a model with two statements is rejected by the native adapter', { skip: NATIVE_BIN ? false : 'LINEAGEKIT_NATIVE_BIN not set' }, async () => {
  const m = manifest({
    nodes: {
      'model.pkg.m': model('model.pkg.m', {
        name: 'm',
        sql: 'SELECT x AS a FROM db.sch.s1; INSERT INTO db.sch.m (a) SELECT y FROM db.sch.s2',
      }),
    },
  });
  await withBundle(m, catalogFor(['model.pkg.m']), async (dir) => {
    const out = await analyzeDbtBundle({ dir, binary: NATIVE_BIN });
    assert.ok(!out.namespaces.inferred.some((e) => e.from_node.includes('s2')), 'second statement must not contribute edges');
    assert.ok(out.diagnostics.some((d) => d.code === 'SQL_CALL_FAILED' && d.subject === 'model.pkg.m'));
    assert.equal(out.limits.maxStatements, 1);
  });
});

test('REG statements: non-OK native status and notes are surfaced as diagnostics', async () => {
  const m = manifest({ nodes: { 'model.pkg.m': model('model.pkg.m', { name: 'm', sql: 'SELECT x AS a FROM db.sch.s1' }) } });
  const binary = fakeAnalyzer({
    status: 'INCONCLUSIVE',
    notes: ['UNSUPPORTED_STATEMENT'],
    edges: [{ sourceTable: 'db.sch.s1', sourceColumn: 'x', targetTable: '$TARGET' }],
  });
  await withBundle(m, catalogFor(['model.pkg.m']), async (dir) => {
    const out = await analyzeDbtBundle({ dir, binary });
    assert.equal(out.counts.sqlNotOk, 1);
    assert.ok(out.diagnostics.some((d) => d.code === 'SQL_NOT_OK' && d.detail === 'INCONCLUSIVE'));
    assert.ok(out.diagnostics.some((d) => d.code === 'SQL_NOTE' && d.detail === 'UNSUPPORTED_STATEMENT'));
  });
});

test('REG statements: SQL containing quote characters is not sent to the native adapter', async () => {
  const m = manifest({ nodes: { 'model.pkg.m': model('model.pkg.m', { name: 'm', sql: 'SELECT "Orders".a FROM db.sch.s1 "Orders"' }) } });
  await withBundle(m, catalogFor(['model.pkg.m']), async (dir) => {
    const out = await analyzeDbtBundle({ dir, binary: MISSING_BINARY });
    assert.equal(out.counts.sqlCalls, 0);
    assert.ok(out.diagnostics.some((d) => d.code === 'QUOTED_IDENTIFIER_IN_SQL' && d.subject === 'model.pkg.m'));
  });
});

// ---- Probe 3: case, quoting, dotted names -----------------------------------

test('REG case: Oracle dialect produces no inferred edges and makes no native call', async () => {
  const m = manifest({ nodes: { 'model.pkg.m': model('model.pkg.m', { name: 'm', sql: 'SELECT a FROM db.sch.orders' }) }, adapter: 'oracle' });
  await withBundle(m, catalogFor(['model.pkg.m']), async (dir) => {
    const out = await analyzeDbtBundle({ dir, binary: MISSING_BINARY });
    assert.deepEqual(out.namespaces.inferred, []);
    assert.equal(out.counts.sqlCalls, 0);
    assert.ok(out.diagnostics.some((d) => d.code === 'CASE_FOLDING_UNSUPPORTED'));
  });
});

test('REG case: mixed-case relation in the manifest is not a target and is not a source', async () => {
  const m = manifest({
    nodes: {
      'model.pkg.m': model('model.pkg.m', { name: 'MyModel', sql: 'SELECT a FROM db.sch.s1' }),
    },
    sources: { 'source.pkg.raw.mym': source('source.pkg.raw.mym', { name: 'MyModel' }) },
  });
  const binary = fakeAnalyzer({ edges: [{ sourceTable: 'db.sch.mymodel', sourceColumn: 'a', targetTable: '$TARGET' }] });
  await withBundle(m, catalogFor(['model.pkg.m']), async (dir) => {
    const out = await analyzeDbtBundle({ dir, binary });
    assert.equal(out.counts.sqlCalls, 0, 'mixed-case target must not be analyzed');
    assert.ok(out.diagnostics.some((d) => d.code === 'NON_CANONICAL_RELATION' && d.subject === 'model.pkg.m'));
    assert.ok(!out.namespaces.inferred.some((e) => e.from_node === 'source.pkg.raw.mym'));
  });
});

test('REG case: a dotted schema name never maps onto a different node with the same flattened string', async () => {
  const m = manifest({
    nodes: { 'model.pkg.m': model('model.pkg.m', { name: 'm', sql: 'SELECT a FROM db.a.b.c' }) },
    sources: { 'source.pkg.raw.dot': source('source.pkg.raw.dot', { name: 'c', schema: 'a.b', identifier: 'c' }) },
  });
  const binary = fakeAnalyzer({ edges: [{ sourceTable: 'db.a.b.c', sourceColumn: 'a', targetTable: '$TARGET' }] });
  await withBundle(m, catalogFor(['model.pkg.m']), async (dir) => {
    const out = await analyzeDbtBundle({ dir, binary });
    assert.ok(!out.namespaces.inferred.some((e) => e.from_node === 'source.pkg.raw.dot'));
    assert.ok(out.diagnostics.some((d) => d.code === 'NON_CANONICAL_RELATION' && d.subject === 'source.pkg.raw.dot'));
  });
});

// ---- Input integrity and sanitization ---------------------------------------

test('REG integrity: the same unique_id in two manifest groups blocks the id', async () => {
  const m = manifest({
    nodes: { 'model.pkg.dup': model('model.pkg.dup', { name: 'dup' }) },
    exposures: { 'model.pkg.dup': { unique_id: 'model.pkg.dup', resource_type: 'exposure', depends_on: { nodes: [] } } },
  });
  await withBundle(m, null, async (dir) => {
    const out = await analyzeDbtBundle({ dir, sql: false });
    assert.ok(out.diagnostics.some((d) => d.code === 'DUPLICATE_UNIQUE_ID' && d.subject === 'model.pkg.dup'));
    assert.ok(!out.nodes.some((n) => n.unique_id === 'model.pkg.dup'));
  });
});

test('REG integrity: a self-dependency is a diagnostic, not a declared edge', async () => {
  const m = manifest({ nodes: { 'model.pkg.a': { ...model('model.pkg.a', { name: 'a' }), depends_on: { nodes: ['model.pkg.a'] } } } });
  await withBundle(m, null, async (dir) => {
    const out = await analyzeDbtBundle({ dir, sql: false });
    assert.deepEqual(out.namespaces.declared, []);
    assert.ok(out.diagnostics.some((d) => d.code === 'SELF_DEPENDENCY' && d.subject === 'model.pkg.a'));
  });
});

test('REG integrity: a repeated dependency yields one declared edge', async () => {
  const m = manifest({
    nodes: {
      'model.pkg.a': model('model.pkg.a', { name: 'a' }),
      'model.pkg.b': { ...model('model.pkg.b', { name: 'b' }), depends_on: { nodes: ['model.pkg.a', 'model.pkg.a'] } },
    },
  });
  await withBundle(m, null, async (dir) => {
    const out = await analyzeDbtBundle({ dir, sql: false });
    assert.equal(out.namespaces.declared.length, 1);
  });
});

test('REG integrity: a symlinked bundle directory is rejected', async () => {
  const real = tmp();
  writeFileSync(join(real, 'manifest.json'), JSON.stringify(manifest()));
  const link = join(tmp(), 'bundle-link');
  symlinkSync(real, link);
  await assert.rejects(
    analyzeDbtBundle({ dir: link, sql: false }),
    (err) => err instanceof GlueError && err.code === 'BUNDLE_DIR_INVALID',
  );
});

test('REG sanitization: adapter metadata that is not a plain token is not echoed', async () => {
  const m = manifest({ nodes: {}, adapter: 'postgres SECRET_PAYLOAD\nSELECT * FROM secret' });
  await withBundle(m, null, async (dir) => {
    const out = await analyzeDbtBundle({ dir, sql: false, dialect: 'postgres' });
    assert.equal(out.adapter, '<invalid>');
    assert.ok(!JSON.stringify(out).includes('SECRET_PAYLOAD'));
  });
});

test('REG integrity: a duplicate-key manifest group fails closed even when a sibling is valid', async () => {
  const dir = tmp();
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'manifest.json'), '{"metadata":{"dbt_schema_version":"https://schemas.getdbt.com/dbt/manifest/v11.json"},"nodes":{},"nodes":{}}');
  await assert.rejects(analyzeDbtBundle({ dir, sql: false }), (err) => err.code === 'DUPLICATE_KEY');
});

test('REG integrity: a symlinked bundle directory with a trailing separator is rejected', async () => {
  const real = tmp();
  writeFileSync(join(real, 'manifest.json'), JSON.stringify(manifest()));
  const link = join(tmp(), 'bundle-link');
  symlinkSync(real, link);
  await assert.rejects(
    analyzeDbtBundle({ dir: `${link}/`, sql: false }),
    (err) => err instanceof GlueError && err.code === 'BUNDLE_DIR_INVALID',
  );
});

test('REG case: a source whose lower-cased relation is shadowed by a mixed-case node is not mapped', async () => {
  const m = manifest({
    adapter: 'mysql',
    nodes: {
      'model.pkg.Orders': model('model.pkg.Orders', { name: 'Orders', sql: 'SELECT 1' }),
      'model.pkg.m': model('model.pkg.m', { name: 'm', sql: 'SELECT a FROM db.sch.Orders' }),
    },
    sources: { 'source.pkg.raw.orders': source('source.pkg.raw.orders', { name: 'orders' }) },
  });
  const binary = fakeAnalyzer({ edges: [{ sourceTable: 'db.sch.orders', sourceColumn: 'a', targetTable: '$TARGET' }] });
  await withBundle(m, catalogFor(['model.pkg.m']), async (dir) => {
    const out = await analyzeDbtBundle({ dir, binary });
    assert.ok(!out.namespaces.inferred.some((e) => e.from_node === 'source.pkg.raw.orders'));
    assert.ok(out.diagnostics.some((d) => d.code === 'UNMAPPED_RELATION' && d.detail === 'db.sch.orders'));
  });
});

test('REG coverage: SQL on a non-model node is reported, not silently skipped', async () => {
  const m = manifest({
    nodes: {
      'snapshot.pkg.snap': { unique_id: 'snapshot.pkg.snap', resource_type: 'snapshot', name: 'snap', alias: 'snap', database: 'db', schema: 'sch', depends_on: { nodes: [] }, compiled_code: 'SELECT a FROM db.sch.s1' },
    },
  });
  const binary = fakeAnalyzer({});
  await withBundle(m, catalogFor([]), async (dir) => {
    const out = await analyzeDbtBundle({ dir, binary });
    assert.ok(out.diagnostics.some((d) => d.code === 'NON_MODEL_SQL_NOT_ANALYZED' && d.subject === 'snapshot.pkg.snap'));
  });
});
