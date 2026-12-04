import { test } from 'node:test';
import assert from 'node:assert/strict';
import { GlueError, compileSchema, parseStrictJson } from '../src/index.mjs';

const schema = {
  type: 'object',
  required: ['status', 'count'],
  additionalProperties: false,
  properties: {
    status: { enum: ['OK', 'PARTIAL', 'INCONCLUSIVE', 'BLOCKED'] },
    count: { type: 'integer', minimum: 0 },
  },
};

test('accepts a conforming payload parsed strictly', () => {
  const check = compileSchema(schema);
  assert.equal(check(parseStrictJson('{"status":"OK","count":2}')), true);
});

test('rejects non-conforming payloads with a sanitized code', () => {
  const check = compileSchema(schema);
  assert.throws(
    () => check(parseStrictJson('{"status":"MAYBE","count":2}')),
    (err) => err instanceof GlueError && err.code === 'SCHEMA_INVALID' && !err.message.includes('MAYBE'),
  );
  assert.throws(() => check(parseStrictJson('{"status":"OK","count":1,"extra":true}')), (err) => err.code === 'SCHEMA_INVALID');
});

test('compiled validators are cached per schema object', () => {
  assert.equal(compileSchema(schema), compileSchema(schema));
});
