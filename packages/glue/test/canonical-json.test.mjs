import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { GlueError, canonicalJson, canonicalSha256, parseStrictJson } from '../src/index.mjs';

const fixtureUrl = new URL('./fixtures/canonical-golden.json', import.meta.url);
const golden = parseStrictJson(readFileSync(fileURLToPath(fixtureUrl), 'utf8'));

test('golden fixtures: canonical text and SHA-256 match committed values', () => {
  assert.ok(golden.cases.length >= 5);
  for (const c of golden.cases) {
    assert.equal(canonicalJson(c.value), c.canonical, c.name);
    assert.equal(canonicalSha256(c.value), c.sha256, c.name);
  }
});

test('keys are sorted by UTF-16 code units, not locale or insertion order', () => {
  const out = canonicalJson({ b: 1, a: 2, '\u{1F600}': 3, '\uFF5E': 4 });
  // Code units: U+1F600 starts with 0xD83D, which is below U+FF5E (0xFF5E), so the emoji key sorts first.
  // This differs from code-point order, which would put U+FF5E first.
  assert.equal(out, '{"a":2,"b":1,"\u{1F600}":3,"\uFF5E":4}');
});

test('repeat canonicalization is byte-identical', () => {
  const value = { z: [3, { y: true, x: null }], a: 'x' };
  assert.equal(canonicalJson(value), canonicalJson(value));
  assert.equal(canonicalJson({ a: 1, b: 2 }), canonicalJson({ b: 2, a: 1 }));
});

test('-0 is normalized to 0 and non-finite numbers are rejected', () => {
  assert.equal(canonicalJson(-0), '0');
  for (const bad of [Number.NaN, Infinity, -Infinity]) {
    assert.throws(() => canonicalJson({ n: bad }), (err) => err instanceof GlueError && err.code === 'NON_FINITE_NUMBER');
  }
});

test('unsupported values and lone surrogates are rejected', () => {
  assert.throws(() => canonicalJson(undefined), (err) => err.code === 'UNSUPPORTED_TYPE');
  assert.throws(() => canonicalJson(() => 1), (err) => err.code === 'UNSUPPORTED_TYPE');
  assert.throws(() => canonicalJson(new Date(0)), (err) => err.code === 'UNSUPPORTED_TYPE');
  assert.throws(() => canonicalJson('\ud800'), (err) => err.code === 'LONE_SURROGATE');
  assert.throws(() => canonicalJson({ '\udc00': 1 }), (err) => err.code === 'LONE_SURROGATE');
});

test('depth limit applies to canonicalization', () => {
  let v = 1;
  for (let i = 0; i < 70; i += 1) v = [v];
  assert.throws(() => canonicalJson(v), (err) => err.code === 'DEPTH_EXCEEDED');
});
