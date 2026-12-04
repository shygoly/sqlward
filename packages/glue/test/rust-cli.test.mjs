import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { GlueError, runAnalyzeJson } from '../src/index.mjs';

// Fake stand-in for `lineagekit analyze-json`. It reads the request from stdin and
// behaves according to request.mode, so the process boundary can be tested without Rust.
const FAKE_BINARY = `#!${process.execPath}
let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (d) => { input += d; });
process.stdin.on('end', () => {
  const req = JSON.parse(input);
  switch (req.mode) {
    case 'ok':
      process.stdout.write(JSON.stringify({ ok: true, result: { echo: req.sql } }) + '\\n');
      return;
    case 'error':
      process.stdout.write(JSON.stringify({ ok: false, error: 'bad' }) + '\\n');
      return;
    case 'exit1':
      process.exit(1);
      return;
    case 'bigout':
      process.stdout.write('x'.repeat(200000));
      return;
    case 'hang':
      setInterval(() => {}, 1000);
      return;
    case 'badjson':
      process.stdout.write('{"ok":true,"ok":false}');
      return;
    case 'env':
      process.stdout.write(JSON.stringify({ ok: true, result: { marker: 'LINEAGEKIT_GLUE_MARKER' in process.env } }));
      return;
    default:
      process.exit(3);
  }
});
`;

let dir;
let fake;

before(() => {
  dir = mkdtempSync(join(tmpdir(), 'lineagekit-glue-'));
  fake = join(dir, 'fake-lineagekit');
  writeFileSync(fake, FAKE_BINARY, 'utf8');
  chmodSync(fake, 0o755);
});

after(() => {
  rmSync(dir, { recursive: true, force: true });
});

const call = (mode, extra = {}) =>
  runAnalyzeJson({ binary: fake, request: { mode, sql: 'SELECT 1' }, timeoutMs: 15000, ...extra });

test('returns result of an ok response', async () => {
  const result = await call('ok');
  assert.equal(result.echo, 'SELECT 1');
  assert.equal(Object.keys(result).length, 1);
});

test('maps ok:false to CHILD_RESPONSE_ERROR', async () => {
  await assert.rejects(call('error'), (err) => err instanceof GlueError && err.code === 'CHILD_RESPONSE_ERROR');
});

test('maps non-zero exit to CHILD_EXIT_NONZERO', async () => {
  await assert.rejects(call('exit1'), (err) => err.code === 'CHILD_EXIT_NONZERO');
});

test('enforces stdout cap and kills the child', async () => {
  await assert.rejects(
    call('bigout', { maxStdoutBytes: 1024 }),
    (err) => err.code === 'CHILD_OUTPUT_TOO_LARGE',
  );
});

test('enforces timeout and kills the child', async () => {
  const started = Date.now();
  await assert.rejects(call('hang', { timeoutMs: 300 }), (err) => err.code === 'CHILD_TIMEOUT');
  assert.ok(Date.now() - started < 5000);
});

test('rejects malformed or duplicate-key responses', async () => {
  await assert.rejects(call('badjson'), (err) => err.code === 'DUPLICATE_KEY');
});

test('child runs without inheriting parent environment variables', async () => {
  process.env.LINEAGEKIT_GLUE_MARKER = 'parent-secret';
  try {
    const result = await call('env');
    assert.equal(result.marker, false);
  } finally {
    delete process.env.LINEAGEKIT_GLUE_MARKER;
  }
});

test('rejects missing binary path and oversized requests before spawning', async () => {
  await assert.rejects(runAnalyzeJson({ binary: '', request: {} }), (err) => err.code === 'INVALID_BINARY');
  await assert.rejects(
    runAnalyzeJson({ binary: fake, request: { sql: 'x'.repeat(2000) }, maxStdinBytes: 100 }),
    (err) => err.code === 'INPUT_TOO_LARGE',
  );
});

test('reports spawn failure without leaking the path', async () => {
  const missing = join(dir, 'does-not-exist');
  await assert.rejects(
    runAnalyzeJson({ binary: missing, request: { mode: 'ok' } }),
    (err) => err.code === 'CHILD_SPAWN_FAILED' && !err.message.includes(dir),
  );
});
