import { test } from 'node:test';
import assert from 'node:assert/strict';
import { GlueError, decodeUtf8Strict, parseStrictJson } from '../src/index.mjs';

function expectCode(fn, code) {
  assert.throws(fn, (err) => err instanceof GlueError && err.code === code);
}

test('accepts ordinary JSON and returns null-prototype objects', () => {
  const v = parseStrictJson('{"a":[1,2.5,"x",true,null],"b":{"c":-0}}');
  assert.deepEqual(v.a, [1, 2.5, 'x', true, null]);
  assert.equal(Object.getPrototypeOf(v), null);
  assert.ok(Object.is(v.b.c, 0));
});

test('rejects duplicate keys at top level and nested', () => {
  expectCode(() => parseStrictJson('{"a":1,"a":2}'), 'DUPLICATE_KEY');
  expectCode(() => parseStrictJson('{"x":{"k":1,"k":1}}'), 'DUPLICATE_KEY');
  expectCode(() => parseStrictJson('[{"k":1},{"k":2,"k":3}]'), 'DUPLICATE_KEY');
});

test('rejects non-finite numbers', () => {
  expectCode(() => parseStrictJson('NaN'), 'NON_FINITE_NUMBER');
  expectCode(() => parseStrictJson('Infinity'), 'NON_FINITE_NUMBER');
  expectCode(() => parseStrictJson('{"a":-Infinity}'), 'NON_FINITE_NUMBER');
  expectCode(() => parseStrictJson('1e999'), 'NON_FINITE_NUMBER');
});

test('rejects unsafe integer literals instead of losing precision', () => {
  expectCode(() => parseStrictJson('9007199254740993'), 'UNSAFE_INTEGER');
  assert.equal(parseStrictJson('9007199254740991'), 9007199254740991);
});

test('rejects lone surrogates in raw and escaped form', () => {
  expectCode(() => parseStrictJson('"\\ud800"'), 'LONE_SURROGATE');
  expectCode(() => parseStrictJson('"\\udc00x"'), 'LONE_SURROGATE');
  expectCode(() => parseStrictJson('"\\ud800\\u0041"'), 'LONE_SURROGATE');
  assert.equal(parseStrictJson('"\\ud83d\\ude00"'), '\u{1F600}');
});

test('rejects raw control characters inside strings', () => {
  expectCode(() => parseStrictJson('"a\u0001b"'), 'INVALID_JSON');
  expectCode(() => parseStrictJson('"a\nb"'), 'INVALID_JSON');
});

test('enforces nesting depth', () => {
  const deep = `${'['.repeat(70)}${']'.repeat(70)}`;
  expectCode(() => parseStrictJson(deep), 'DEPTH_EXCEEDED');
  assert.deepEqual(parseStrictJson(`${'['.repeat(10)}${']'.repeat(10)}`).length, 1);
  expectCode(() => parseStrictJson('[[[1]]]', { maxDepth: 2 }), 'DEPTH_EXCEEDED');
});

test('enforces input byte limit', () => {
  expectCode(() => parseStrictJson('"abcdef"', { maxBytes: 4 }), 'INPUT_TOO_LARGE');
});

test('rejects malformed and trailing content without echoing input', () => {
  for (const bad of ['{', '[1,]', '{"a" 1}', '01', '1 2', 'tru', '"\\x"']) {
    try {
      parseStrictJson(bad);
      assert.fail(`expected rejection for ${bad}`);
    } catch (err) {
      assert.ok(err instanceof GlueError);
      assert.ok(!err.message.includes(bad));
    }
  }
});

test('decodeUtf8Strict rejects invalid byte sequences', () => {
  assert.equal(decodeUtf8Strict(new TextEncoder().encode('héllo')), 'héllo');
  expectCode(() => decodeUtf8Strict(new Uint8Array([0xff, 0xfe])), 'INVALID_UTF8');
  expectCode(() => decodeUtf8Strict(new Uint8Array([0xc3])), 'INVALID_UTF8');
  expectCode(() => decodeUtf8Strict(new Uint8Array(10), { maxBytes: 4 }), 'INPUT_TOO_LARGE');
});
