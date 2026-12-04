// Canonical JSON profile `lineagekit-canonical-json/v1`.
//
// Follows RFC 8785 (JCS) for the value domain used by glue payloads:
//   - object keys sorted by UTF-16 code units, no whitespace;
//   - strings serialized with JSON.stringify (JCS escaping);
//   - numbers must be finite and serialized with ECMAScript Number#toString
//     (-0 is emitted as 0);
//   - undefined, functions, symbols, bigint and non-plain objects are rejected.
// Floats are NOT covered by cross-language equality with the Rust
// `canonical_json_sha256` helper (serde compact output); see the OpenSpec proposal.

import { createHash } from 'node:crypto';
import { fail } from './errors.mjs';
import { DEFAULT_MAX_DEPTH } from './strict-json.mjs';

export const CANONICAL_JSON_PROFILE = 'lineagekit-canonical-json/v1';

/**
 * @param {unknown} value
 * @param {{ maxDepth?: number }} [options]
 * @returns {string}
 */
export function canonicalJson(value, options = {}) {
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  return encode(value, 1, maxDepth);
}

/**
 * @param {unknown} value
 * @param {{ maxDepth?: number }} [options]
 * @returns {string} lowercase hex SHA-256 of the UTF-8 canonical bytes
 */
export function canonicalSha256(value, options = {}) {
  return createHash('sha256').update(canonicalJson(value, options), 'utf8').digest('hex');
}

function encode(value, depth, maxDepth) {
  if (depth > maxDepth) fail('DEPTH_EXCEEDED', 'canonical JSON nesting depth exceeds maximum');
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'string':
      assertWellFormed(value);
      return JSON.stringify(value);
    case 'number':
      if (!Number.isFinite(value)) fail('NON_FINITE_NUMBER', 'non-finite numbers cannot be canonicalized');
      return Object.is(value, -0) ? '0' : String(value);
    case 'object':
      if (Array.isArray(value)) {
        return `[${value.map((item) => encode(item, depth + 1, maxDepth)).join(',')}]`;
      }
      return encodeObject(value, depth, maxDepth);
    default:
      return fail('UNSUPPORTED_TYPE', 'value type cannot be canonicalized');
  }
}

function encodeObject(value, depth, maxDepth) {
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) fail('UNSUPPORTED_TYPE', 'only plain objects can be canonicalized');
  const keys = Object.keys(value).sort();
  const parts = keys.map((key) => {
    assertWellFormed(key);
    return `${JSON.stringify(key)}:${encode(value[key], depth + 1, maxDepth)}`;
  });
  return `{${parts.join(',')}}`;
}

function assertWellFormed(text) {
  // Reject lone surrogates: they have no valid UTF-8 encoding and would hash differently across runtimes.
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
        continue;
      }
      fail('LONE_SURROGATE', 'lone surrogate cannot be canonicalized');
    }
    if (code >= 0xdc00 && code <= 0xdfff) fail('LONE_SURROGATE', 'lone surrogate cannot be canonicalized');
  }
}
