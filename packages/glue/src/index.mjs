// Public entry points of the Node glue layer.

export { GlueError } from './errors.mjs';
export {
  DEFAULT_MAX_BYTES,
  DEFAULT_MAX_DEPTH,
  decodeUtf8Strict,
  parseStrictJson,
} from './strict-json.mjs';
export { CANONICAL_JSON_PROFILE, canonicalJson, canonicalSha256 } from './canonical-json.mjs';
export {
  DEFAULT_MAX_STDIN_BYTES,
  DEFAULT_MAX_STDOUT_BYTES,
  DEFAULT_TIMEOUT_MS,
  runAnalyzeJson,
} from './rust-cli.mjs';
export { compileSchema } from './schema.mjs';
