// Strict JSON reader for untrusted input.
//
// Rejects what JSON.parse silently accepts or mangles: duplicate keys (at any
// depth), non-finite numbers, integer literals beyond Number.MAX_SAFE_INTEGER,
// lone surrogates, raw control characters inside strings, nesting deeper than
// maxDepth and input larger than maxBytes. Errors carry fixed codes and never
// echo the input.

import { fail } from './errors.mjs';

export const DEFAULT_MAX_DEPTH = 64;
export const DEFAULT_MAX_BYTES = 4 * 1024 * 1024;

const WS = new Set([0x20, 0x09, 0x0a, 0x0d]);

/**
 * Decode bytes as UTF-8 strictly (invalid sequences fail closed).
 * @param {Uint8Array} bytes
 * @param {{ maxBytes?: number }} [options]
 * @returns {string}
 */
export function decodeUtf8Strict(bytes, options = {}) {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  if (bytes.byteLength > maxBytes) fail('INPUT_TOO_LARGE', 'input exceeds configured byte limit');
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes);
  } catch {
    return fail('INVALID_UTF8', 'input is not valid UTF-8');
  }
}

/**
 * Parse a JSON text with strict rules.
 * @param {string} text
 * @param {{ maxDepth?: number, maxBytes?: number }} [options]
 * @returns {unknown}
 */
export function parseStrictJson(text, options = {}) {
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    fail('INPUT_TOO_LARGE', 'input exceeds configured byte limit');
  }
  const reader = new Reader(text, maxDepth);
  reader.skipWs();
  const value = reader.readValue(1);
  reader.skipWs();
  if (reader.pos !== text.length) fail('INVALID_JSON', 'unexpected trailing content');
  return value;
}

class Reader {
  /**
   * @param {string} text
   * @param {number} maxDepth
   */
  constructor(text, maxDepth) {
    this.text = text;
    this.pos = 0;
    this.maxDepth = maxDepth;
  }

  skipWs() {
    while (this.pos < this.text.length && WS.has(this.text.charCodeAt(this.pos))) this.pos += 1;
  }

  peek() {
    return this.text.charAt(this.pos);
  }

  expect(ch) {
    if (this.text.charAt(this.pos) !== ch) fail('INVALID_JSON', 'malformed JSON');
    this.pos += 1;
  }

  /** @param {number} depth */
  readValue(depth) {
    if (depth > this.maxDepth) fail('DEPTH_EXCEEDED', 'JSON nesting depth exceeds maximum');
    const ch = this.peek();
    if (ch === '{') return this.readObject(depth);
    if (ch === '[') return this.readArray(depth);
    if (ch === '"') return this.readString();
    if (this.text.startsWith('NaN', this.pos) || this.text.startsWith('Infinity', this.pos)
      || this.text.startsWith('-Infinity', this.pos)) {
      fail('NON_FINITE_NUMBER', 'non-finite numbers are not allowed');
    }
    if (ch === '-' || (ch >= '0' && ch <= '9')) return this.readNumber();
    if (this.text.startsWith('true', this.pos)) return this.literal('true', true);
    if (this.text.startsWith('false', this.pos)) return this.literal('false', false);
    if (this.text.startsWith('null', this.pos)) return this.literal('null', null);
    return fail('INVALID_JSON', 'malformed JSON');
  }

  literal(word, value) {
    this.pos += word.length;
    return value;
  }

  readObject(depth) {
    this.expect('{');
    const out = Object.create(null);
    this.skipWs();
    if (this.peek() === '}') {
      this.pos += 1;
      return out;
    }
    for (;;) {
      this.skipWs();
      if (this.peek() !== '"') fail('INVALID_JSON', 'malformed JSON object key');
      const key = this.readString();
      if (Object.prototype.hasOwnProperty.call(out, key)) {
        fail('DUPLICATE_KEY', 'duplicate object key');
      }
      this.skipWs();
      this.expect(':');
      this.skipWs();
      out[key] = this.readValue(depth + 1);
      this.skipWs();
      const next = this.peek();
      if (next === ',') {
        this.pos += 1;
        continue;
      }
      if (next === '}') {
        this.pos += 1;
        return out;
      }
      return fail('INVALID_JSON', 'malformed JSON object');
    }
  }

  readArray(depth) {
    this.expect('[');
    const out = [];
    this.skipWs();
    if (this.peek() === ']') {
      this.pos += 1;
      return out;
    }
    for (;;) {
      this.skipWs();
      out.push(this.readValue(depth + 1));
      this.skipWs();
      const next = this.peek();
      if (next === ',') {
        this.pos += 1;
        continue;
      }
      if (next === ']') {
        this.pos += 1;
        return out;
      }
      return fail('INVALID_JSON', 'malformed JSON array');
    }
  }

  readString() {
    this.expect('"');
    let out = '';
    for (;;) {
      if (this.pos >= this.text.length) fail('INVALID_JSON', 'unterminated string');
      const code = this.text.charCodeAt(this.pos);
      if (code === 0x22) {
        this.pos += 1;
        return out;
      }
      if (code < 0x20) fail('INVALID_JSON', 'raw control character in string');
      if (code === 0x5c) {
        out += this.readEscape();
        continue;
      }
      if (code >= 0xd800 && code <= 0xdfff) {
        // Only valid high+low pairs may appear raw in a JS string; lone surrogates fail closed.
        const next = this.text.charCodeAt(this.pos + 1);
        if (code <= 0xdbff && next >= 0xdc00 && next <= 0xdfff) {
          out += this.text.slice(this.pos, this.pos + 2);
          this.pos += 2;
          continue;
        }
        fail('LONE_SURROGATE', 'lone surrogate in string');
      }
      out += this.text.charAt(this.pos);
      this.pos += 1;
    }
  }

  readEscape() {
    this.pos += 1; // consume backslash
    const ch = this.peek();
    const simple = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
    if (Object.prototype.hasOwnProperty.call(simple, ch)) {
      this.pos += 1;
      return simple[ch];
    }
    if (ch !== 'u') fail('INVALID_JSON', 'invalid escape sequence');
    this.pos += 1; // consume 'u'
    const unit = this.readHex4();
    if (unit >= 0xd800 && unit <= 0xdbff) {
      if (this.text.charAt(this.pos) !== '\\' || this.text.charAt(this.pos + 1) !== 'u') {
        fail('LONE_SURROGATE', 'lone surrogate in string');
      }
      this.pos += 2;
      const low = this.readHex4();
      if (low < 0xdc00 || low > 0xdfff) fail('LONE_SURROGATE', 'lone surrogate in string');
      return String.fromCharCode(unit, low);
    }
    if (unit >= 0xdc00 && unit <= 0xdfff) fail('LONE_SURROGATE', 'lone surrogate in string');
    return String.fromCharCode(unit);
  }

  readHex4() {
    const hex = this.text.slice(this.pos, this.pos + 4);
    if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail('INVALID_JSON', 'invalid unicode escape');
    this.pos += 4;
    return Number.parseInt(hex, 16);
  }

  readNumber() {
    const match = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(this.text.slice(this.pos, this.pos + 400));
    if (!match) fail('INVALID_JSON', 'malformed number');
    const literal = match[0];
    this.pos += literal.length;
    const isInteger = match[2] === undefined && match[3] === undefined;
    const value = Number(literal);
    if (!Number.isFinite(value)) fail('NON_FINITE_NUMBER', 'non-finite numbers are not allowed');
    if (isInteger && !Number.isSafeInteger(value)) {
      fail('UNSAFE_INTEGER', 'integer literal exceeds safe integer range');
    }
    return value === 0 ? 0 : value;
  }
}
