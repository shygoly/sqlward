// Offline loader for a local dbt artifact directory.
//
// Reads only four fixed file names, rejects symlinks and non-regular files,
// enforces a byte cap before reading, decodes UTF-8 strictly and parses JSON
// with the strict reader. Never runs dbt, Jinja or SQL.

import { lstatSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fail } from '../errors.mjs';
import { decodeUtf8Strict, parseStrictJson } from '../strict-json.mjs';

export const DEFAULT_MAX_ARTIFACT_BYTES = 8 * 1024 * 1024;

const SPECS = Object.freeze({
  manifest: {
    file: 'manifest.json',
    required: true,
    version: /^https:\/\/schemas\.getdbt\.com\/dbt\/manifest\/v(10|11|12)\.json$/,
  },
  catalog: {
    file: 'catalog.json',
    required: false,
    version: /^https:\/\/schemas\.getdbt\.com\/dbt\/catalog\/v1\.json$/,
  },
  runResults: {
    file: 'run_results.json',
    required: false,
    version: /^https:\/\/schemas\.getdbt\.com\/dbt\/run-results\/v[456]\.json$/,
  },
  sources: {
    file: 'sources.json',
    required: false,
    version: /^https:\/\/schemas\.getdbt\.com\/dbt\/sources\/v3\.json$/,
  },
});

/**
 * @param {string} dir local directory containing dbt artifacts
 * @param {{ maxArtifactBytes?: number }} [options]
 * @returns {{ manifest: object, catalog: object|null, runResults: object|null, sources: object|null }}
 */
export function loadBundle(dir, options = {}) {
  if (typeof dir !== 'string' || dir.length === 0) fail('INVALID_BUNDLE_DIR', 'bundle directory is required');
  const maxBytes = options.maxArtifactBytes ?? DEFAULT_MAX_ARTIFACT_BYTES;
  // Trailing separators make lstat follow a symlink, so strip them before the check.
  const bare = dir.length > 1 ? dir.replace(/[\\/]+$/, '') : dir;
  const dirStat = lstatSync(bare, { throwIfNoEntry: false });
  if (!dirStat || !dirStat.isDirectory() || dirStat.isSymbolicLink()) {
    fail('BUNDLE_DIR_INVALID', 'bundle path must be a real directory');
  }
  const out = {};
  for (const [key, spec] of Object.entries(SPECS)) {
    out[key] = loadArtifact(dir, spec, maxBytes);
  }
  return out;
}

function loadArtifact(dir, spec, maxBytes) {
  const path = join(dir, spec.file);
  const st = lstatSync(path, { throwIfNoEntry: false });
  if (!st) {
    if (spec.required) fail('ARTIFACT_MISSING', `required artifact missing: ${spec.file}`);
    return null;
  }
  if (!st.isFile()) fail('ARTIFACT_NOT_REGULAR_FILE', `artifact is not a regular file: ${spec.file}`);
  if (st.size > maxBytes) fail('INPUT_TOO_LARGE', `artifact exceeds byte limit: ${spec.file}`);

  const bytes = readFileSync(path);
  const text = decodeUtf8Strict(bytes, { maxBytes });
  const value = parseStrictJson(text, { maxBytes });
  const version = value?.metadata?.dbt_schema_version;
  if (typeof version !== 'string' || !spec.version.test(version)) {
    fail('UNSUPPORTED_ARTIFACT_VERSION', `unsupported schema version for ${spec.file}`);
  }
  return value;
}
