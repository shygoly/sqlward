// JSON Schema shape checks for glue payloads. ajv validates structure only and is
// always applied AFTER strict parsing; it is never used to parse untrusted text.

import Ajv from 'ajv';
import { fail } from './errors.mjs';

const ajv = new Ajv({
  strict: true,
  allErrors: false,
  useDefaults: false,
  removeAdditional: false,
  coerceTypes: false,
  allowUnionTypes: false,
});

const compiledCache = new WeakMap();

/**
 * @param {object} schema JSON Schema (draft-07 or 2019-09 subset supported by ajv 8)
 * @returns {(data: unknown) => true}
 */
export function compileSchema(schema) {
  if (compiledCache.has(schema)) return compiledCache.get(schema);
  const validate = ajv.compile(schema);
  const check = (data) => {
    if (!validate(data)) fail('SCHEMA_INVALID', 'payload does not match schema');
    return true;
  };
  compiledCache.set(schema, check);
  return check;
}
