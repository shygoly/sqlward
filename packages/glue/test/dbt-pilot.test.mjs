import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, cpSync, symlinkSync, chmodSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeDbtBundle, DBT_PILOT_CONTRACT } from '../src/dbt/pilot.mjs';
import { GlueError } from '../src/errors.mjs';
import { canonicalSha256 } from '../src/canonical-json.mjs';

const GOLDEN = fileURLToPath(new URL('./fixtures/dbt/golden/', import.meta.url));
const EXPECTED = JSON.parse(readFileSync(new URL('./fixtures/dbt/expected-golden.json', import.meta.url), 'utf8'));
const NATIVE_BIN = process.env.SQLWARD_NATIVE_BIN || process.env.LINEAGEKIT_NATIVE_BIN;

const dirs = [];
function tmp() {
  const d = mkdtempSync(join(tmpdir(), 'lk-dbt-pilot-'));
  dirs.push(d);
  return d;
}
function goldenCopy() {
  const d = tmp();
  cpSync(GOLDEN, d, { recursive: true });
  return d;
}
function manifestPath(dir) {
  return join(dir, 'manifest.json');
}

async function expectCode(promise, code) {
  await assert.rejects(promise, (err) => err instanceof GlueError && err.code === code);
}

// Fake native analyzer: derives the INSERT target from the request and returns
// one mapped edge, one unmapped source and one target mismatch per model.
const FAKE_ANALYZER = `#!${process.execPath}
let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (c) => { input += c; });
process.stdin.on('end', () => {
  const req = JSON.parse(input);
  const m = /^INSERT INTO (\\S+) \\(([^)]*)\\)/.exec(req.sql);
  const target = m[1];
  const firstCol = m[2].split(',')[0].trim();
  const edges = [
    { sourceTable: 'analytics.raw.customers', sourceColumn: 'customer_id', targetTable: target, targetColumn: firstCol, dependencyType: 'DIRECT', relation: 'DIRECT', maskingApplied: false },
    { sourceTable: 'analytics.raw.nowhere', sourceColumn: 'x', targetTable: target, targetColumn: firstCol, dependencyType: 'DIRECT', relation: 'DIRECT', maskingApplied: false },
    { sourceTable: 'analytics.raw.customers', sourceColumn: 'customer_id', targetTable: 'other.x.y', targetColumn: 'z', dependencyType: 'DIRECT', relation: 'DIRECT', maskingApplied: false },
  ];
  process.stdout.write(JSON.stringify({ ok: true, result: { status: 'OK', edges } }));
});
`;

function fakeBinary() {
  const d = tmp();
  const p = join(d, 'fake-lineagekit');
  writeFileSync(p, FAKE_ANALYZER);
  chmodSync(p, 0o755);
  return p;
}

test('declared namespace equals the Python golden expectation on the shared node set', async () => {
  const out = await analyzeDbtBundle({ dir: GOLDEN, sql: false });
  assert.equal(out.contract, DBT_PILOT_CONTRACT);
  assert.deepEqual(out.namespaces.declared, EXPECTED.declared);
  assert.equal(
    canonicalSha256(out.namespaces.declared),
    canonicalSha256(EXPECTED.declared),
  );
});

test('node set equals the expected shared node set', async () => {
  const out = await analyzeDbtBundle({ dir: GOLDEN, sql: false });
  assert.deepEqual(out.nodes.map((n) => n.unique_id), EXPECTED.nodeIds);
});

test('semantic models are unsupported diagnostics, never declared edges', async () => {
  const out = await analyzeDbtBundle({ dir: GOLDEN, sql: false });
  const unsupported = out.diagnostics.filter((d) => d.code === 'UNSUPPORTED_RESOURCE');
  assert.deepEqual(unsupported, [{
    code: 'UNSUPPORTED_RESOURCE',
    subject: 'semantic_model.golden_analytics.sm_orders',
    detail: 'semantic_model',
  }]);
  assert.ok(!out.namespaces.declared.some((e) => e.to_node.startsWith('semantic_model.')));
  assert.ok(!out.nodes.some((n) => n.unique_id.startsWith('semantic_model.')));
});

test('a dependency on an undefined node is a diagnostic, never an edge', async () => {
  const dir = goldenCopy();
  const manifest = JSON.parse(readFileSync(manifestPath(dir), 'utf8'));
  manifest.nodes['model.golden_analytics.fct_orders'].depends_on.nodes.push('model.golden_analytics.undefined_ref');
  writeFileSync(manifestPath(dir), JSON.stringify(manifest));
  const out = await analyzeDbtBundle({ dir, sql: false });
  assert.deepEqual(
    out.diagnostics.filter((d) => d.code === 'UNKNOWN_DEPENDENCY'),
    [{ code: 'UNKNOWN_DEPENDENCY', subject: 'model.golden_analytics.fct_orders', detail: 'model.golden_analytics.undefined_ref' }],
  );
  assert.ok(!out.namespaces.declared.some((e) => e.from_node.includes('undefined_ref')));
});

test('observed namespace carries run and freshness status without messages', async () => {
  const out = await analyzeDbtBundle({ dir: GOLDEN, sql: false });
  assert.ok(out.namespaces.observed.every((o) => o.namespace === 'observed'));
  const kinds = new Set(out.namespaces.observed.map((o) => o.kind));
  assert.deepEqual([...kinds].sort(), ['run_result', 'source_freshness']);
  // run_results has 4 entries; 'mart_revenue.v2' and the snapshot are in the manifest.
  const runs = out.namespaces.observed.filter((o) => o.kind === 'run_result');
  assert.equal(runs.length, 4);
  assert.equal(runs.find((o) => o.node === 'snapshot.golden_analytics.snap_customer_tier').status, 'error');
});

test('output never echoes SQL, descriptions or run messages', async () => {
  const out = await analyzeDbtBundle({ dir: GOLDEN, sql: false });
  const text = JSON.stringify(out);
  for (const forbidden of ['sensitive_token', 'vault_secret', 'hidden_src', 'hidden_pii', 'raw_secret', 'DROP TABLE', 'secret_note', 'SELECT ']) {
    assert.ok(!text.includes(forbidden), `output leaked: ${forbidden}`);
  }
});

test('unknown run_results node is a diagnostic and produces no observed record', async () => {
  const dir = goldenCopy();
  const runPath = join(dir, 'run_results.json');
  const run = JSON.parse(readFileSync(runPath, 'utf8'));
  run.results.push({ unique_id: 'model.golden_analytics.ghost', status: 'success' });
  writeFileSync(runPath, JSON.stringify(run));
  const out = await analyzeDbtBundle({ dir, sql: false });
  assert.ok(out.diagnostics.some((d) => d.code === 'UNKNOWN_RESULT_NODE' && d.subject === 'model.golden_analytics.ghost'));
  assert.ok(!out.namespaces.observed.some((o) => o.node.includes('ghost')));
});

test('quoted-identifier models are reported, not analyzed with case-folded targets', async () => {
  const out = await analyzeDbtBundle({ dir: GOLDEN, binary: fakeBinary(), dialect: 'postgres' });
  assert.ok(out.diagnostics.some((d) => d.code === 'QUOTED_IDENTIFIER_NOT_SUPPORTED' && d.subject === 'model.golden_analytics.mart_revenue.v1'));
  assert.ok(!out.diagnostics.some((d) => d.code === 'TARGET_MISMATCH' && d.subject === 'model.golden_analytics.mart_revenue.v1'));
  assert.ok(!out.namespaces.inferred.some((e) => e.to_node === 'model.golden_analytics.mart_revenue.v1'));
});

test('inferred namespace is empty when SQL routing is disabled', async () => {
  const out = await analyzeDbtBundle({ dir: GOLDEN, sql: false });
  assert.equal(out.sqlEnabled, false);
  assert.equal(out.limits, null);
  assert.deepEqual(out.namespaces.inferred, []);
});

test('unsupported dialect is rejected before any child process is started', async () => {
  const out = await analyzeDbtBundle({
    dir: GOLDEN,
    binary: '/nonexistent/lineagekit',
    dialect: 'nosuch',
  });
  assert.deepEqual(out.namespaces.inferred, []);
  assert.ok(out.diagnostics.some((d) => d.code === 'UNSUPPORTED_DIALECT'));
});

test('SQL routing requires a binary path when enabled', async () => {
  await expectCode(analyzeDbtBundle({ dir: GOLDEN }), 'INVALID_BINARY');
});

test('fake analyzer: only mapped source relations become inferred edges; mismatches and unknown relations are diagnostics', async () => {
  const out = await analyzeDbtBundle({ dir: GOLDEN, binary: fakeBinary(), dialect: 'postgres', timeoutMs: 10_000 });
  const fct = out.namespaces.inferred.filter((e) => e.to_node === 'model.golden_analytics.fct_orders');
  assert.ok(fct.length >= 1);
  for (const e of fct) {
    assert.equal(e.namespace, 'inferred');
    assert.equal(e.reason, 'RUST_ANALYZE_JSON');
    assert.equal(e.from_node, 'source.golden_analytics.raw.customers');
  }
  assert.ok(out.diagnostics.some((d) => d.code === 'UNMAPPED_RELATION' && d.detail === 'analytics.raw.nowhere'));
  assert.ok(out.diagnostics.some((d) => d.code === 'TARGET_MISMATCH'));
  assert.equal(out.counts.ephemeralSkipped, 1);
  assert.ok(!out.namespaces.inferred.some((e) => e.to_node === 'model.golden_analytics.stg_orders'));
  assert.ok(out.counts.sqlOk >= 1);
});

test('fake analyzer: no inferred edge is ever created from a declared-only relation', async () => {
  const out = await analyzeDbtBundle({ dir: GOLDEN, binary: fakeBinary(), dialect: 'postgres' });
  for (const e of out.namespaces.inferred) {
    assert.ok(out.nodes.some((n) => n.unique_id === e.from_node), `unknown from_node ${e.from_node}`);
    assert.ok(out.nodes.some((n) => n.unique_id === e.to_node), `unknown to_node ${e.to_node}`);
  }
});

test('duplicate key in manifest fails closed', async () => {
  const dir = tmp();
  writeFileSync(manifestPath(dir), '{"metadata":{"dbt_schema_version":"https://schemas.getdbt.com/dbt/manifest/v11.json"},"nodes":{},"nodes":{}}');
  await expectCode(analyzeDbtBundle({ dir, sql: false }), 'DUPLICATE_KEY');
});

test('non-finite number in manifest fails closed', async () => {
  const dir = tmp();
  writeFileSync(manifestPath(dir), '{"metadata":{"dbt_schema_version":"https://schemas.getdbt.com/dbt/manifest/v11.json"},"nodes":{},"sources":{},"x":1e999}');
  await expectCode(analyzeDbtBundle({ dir, sql: false }), 'NON_FINITE_NUMBER');
});

test('unsafe integer in manifest fails closed', async () => {
  const dir = tmp();
  writeFileSync(manifestPath(dir), '{"metadata":{"dbt_schema_version":"https://schemas.getdbt.com/dbt/manifest/v11.json"},"nodes":{},"sources":{},"x":9007199254740993}');
  await expectCode(analyzeDbtBundle({ dir, sql: false }), 'UNSAFE_INTEGER');
});

test('artifact over the byte cap is rejected before parsing', async () => {
  await expectCode(analyzeDbtBundle({ dir: GOLDEN, sql: false, maxArtifactBytes: 1000 }), 'INPUT_TOO_LARGE');
});

test('symlinked manifest is rejected', async () => {
  const dir = tmp();
  symlinkSync(join(GOLDEN, 'manifest.json'), manifestPath(dir));
  await expectCode(analyzeDbtBundle({ dir, sql: false }), 'ARTIFACT_NOT_REGULAR_FILE');
});

test('missing manifest is rejected', async () => {
  await expectCode(analyzeDbtBundle({ dir: tmp(), sql: false }), 'ARTIFACT_MISSING');
});

test('unsupported manifest schema version is rejected', async () => {
  const dir = tmp();
  writeFileSync(manifestPath(dir), '{"metadata":{"dbt_schema_version":"https://schemas.getdbt.com/dbt/manifest/v9.json"},"nodes":{}}');
  await expectCode(analyzeDbtBundle({ dir, sql: false }), 'UNSUPPORTED_ARTIFACT_VERSION');
});

test('real Rust binary: fct_orders inferred edges come only from the native analyzer', { skip: NATIVE_BIN ? false : 'LINEAGEKIT_NATIVE_BIN not set' }, async () => {
  const out = await analyzeDbtBundle({ dir: GOLDEN, binary: NATIVE_BIN, dialect: 'postgres', timeoutMs: 30_000 });
  const fct = out.namespaces.inferred.filter((e) => e.to_node === 'model.golden_analytics.fct_orders');
  // Earlier direct run of the same INSERT-wrapped SQL returned 25 column edges.
  assert.equal(fct.length, 25);
  for (const e of out.namespaces.inferred) {
    assert.equal(e.namespace, 'inferred');
    assert.equal(e.reason, 'RUST_ANALYZE_JSON');
  }
  assert.ok(out.counts.sqlOk >= 1);
});

test.after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});
