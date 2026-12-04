// dbt non-SQL pilot (offline). Reads local dbt artifacts, keeps declared,
// inferred and observed facts in separate namespaces, and delegates every SQL
// statement to the Rust CLI `analyze-json`. Node never parses SQL, never runs
// Jinja and never echoes SQL text, descriptions or run messages into output.
//
// Fail-closed rules (each one has a regression test):
// - a model's compiled SQL is sent as exactly one statement (maxStatements: 1);
// - physical relations are matched only in canonical lowercase form without dots;
// - ephemeral models are never physical relations and are reachable only through
//   the `__dbt__cte__<name>` convention AND an explicit depends_on edge;
// - duplicate unique_id across manifest groups blocks the id;
// - quoted identifiers, quoted SQL and Oracle (case-folding to upper) are not analyzed;
// - non-OK native status and notes are surfaced as diagnostics.

import { canonicalSha256 } from '../canonical-json.mjs';
import { fail } from '../errors.mjs';
import { runAnalyzeJson } from '../rust-cli.mjs';
import { loadBundle } from './artifacts.mjs';

export const DBT_PILOT_CONTRACT = 'dbt-node-pilot/v0';

/** Dialects accepted by the Rust `analyze-json` adapter (native/ worker). */
export const PILOT_SQL_DIALECTS = Object.freeze([
  'postgres', 'mysql', 'doris', 'starrocks', 'oracle', 'spark', 'hive', 'tsql',
]);

/** Limits sent with every SQL call; recorded in the pilot output. One statement per model. */
export const PILOT_SQL_LIMITS = Object.freeze({
  profile: 'private',
  maxInputBytes: 2_000_000,
  maxStatements: 1,
  maxEdges: 50_000,
  maxWallMs: 30_000,
  maxMemoryMb: 0,
  maxHttpBodyBytes: 4 * 1024 * 1024,
  isolateProcess: false,
});

const IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const CANONICAL_PART = /^[a-z_][a-z0-9_]{0,127}$/;
const SAFE_TOKEN = /^[A-Za-z0-9_.-]{1,256}$/;
const QUOTE_CHARS = /["`[\]]/;
const CTE_PREFIX = '__dbt__cte__';

/**
 * @param {{
 *   dir: string,
 *   binary?: string,
 *   dialect?: string,
 *   sql?: boolean,
 *   timeoutMs?: number,
 *   maxArtifactBytes?: number,
 * }} options
 */
export async function analyzeDbtBundle(options) {
  const {
    dir,
    binary,
    dialect,
    sql = true,
    timeoutMs = 30_000,
    maxArtifactBytes,
  } = options ?? {};

  const bundle = loadBundle(dir, { maxArtifactBytes });
  const diagnostics = [];
  const counts = {
    nodes: 0,
    models: 0,
    nonModelNodes: 0,
    declaredEdges: 0,
    observedRecords: 0,
    sqlCalls: 0,
    sqlOk: 0,
    sqlNotOk: 0,
    sqlFailed: 0,
    ephemeralSkipped: 0,
    inferredEdges: 0,
    diagnostics: 0,
  };

  const adapterRaw = str(bundle.manifest.metadata?.adapter_type);
  const dialectName = dialect ?? adapterRaw ?? null;
  const nodes = buildNodes(bundle.manifest, diagnostics);
  const relationIndex = buildRelationIndex(nodes);
  const declared = buildDeclared(nodes, diagnostics);
  const observed = buildObserved(bundle, nodes, diagnostics);

  let inferred = [];
  if (sql) {
    if (typeof binary !== 'string' || binary.length === 0) fail('INVALID_BINARY', 'native binary path is required');
    inferred = await buildInferred({
      nodes,
      relationIndex,
      catalog: bundle.catalog,
      binary,
      dialectName,
      timeoutMs,
      diagnostics,
      counts,
    });
  }

  const nodesOut = [...nodes.values()]
    .sort(byId)
    .map((n) => ({ unique_id: n.unique_id, resource_type: n.resource_type, relation: n.relation }));

  counts.nodes = nodesOut.length;
  counts.models = nodesOut.filter((n) => n.resource_type === 'model').length;
  counts.nonModelNodes = nodesOut.length - counts.models;
  counts.declaredEdges = declared.length;
  counts.observedRecords = observed.length;
  counts.inferredEdges = inferred.length;
  counts.diagnostics = diagnostics.length;

  const sortedDiagnostics = [...diagnostics].sort(byDiagnostic);

  return {
    contract: DBT_PILOT_CONTRACT,
    adapter: adapterRaw === null ? null : safeToken(adapterRaw),
    dialect: dialectName === null ? null : safeToken(dialectName),
    sqlEnabled: sql,
    limits: sql ? { ...PILOT_SQL_LIMITS } : null,
    nodes: nodesOut,
    namespaces: { declared, inferred, observed },
    diagnostics: sortedDiagnostics,
    counts,
    digests: {
      nodes: canonicalSha256(nodesOut),
      declared: canonicalSha256(declared),
      inferred: canonicalSha256(inferred),
      observed: canonicalSha256(observed),
    },
  };
}

function buildNodes(manifest, diagnostics) {
  const map = new Map();
  const blocked = new Set();

  // Resource types the pilot does not model are reported, never turned into edges.
  if (isPlainObject(manifest.semantic_models)) {
    for (const key of Object.keys(manifest.semantic_models)) {
      diagnostics.push({ code: 'UNSUPPORTED_RESOURCE', subject: safeToken(key), detail: 'semantic_model' });
    }
  }

  for (const group of ['nodes', 'sources', 'exposures']) {
    const entries = manifest[group] ?? {};
    if (!isPlainObject(entries)) {
      diagnostics.push({ code: 'MALFORMED_MANIFEST_GROUP', subject: group, detail: null });
      continue;
    }
    for (const key of Object.keys(entries)) {
      const entry = entries[key];
      const id = str(entry?.unique_id);
      if (id === null || id !== key) {
        diagnostics.push({ code: 'ID_MISMATCH', subject: safeToken(key), detail: null });
        continue;
      }
      if (map.has(id) || blocked.has(id)) {
        // The same id in two groups is ambiguous: block it rather than let one overwrite the other.
        diagnostics.push({ code: 'DUPLICATE_UNIQUE_ID', subject: safeToken(id), detail: null });
        map.delete(id);
        blocked.add(id);
        continue;
      }

      const resourceType = str(entry.resource_type) ?? 'unknown';
      const name = str(entry.name);
      const nameForRelation = group === 'sources'
        ? str(entry.identifier) ?? name
        : str(entry.alias) ?? name;
      const parts = resourceType === 'exposure'
        ? null
        : [str(entry.database), str(entry.schema), nameForRelation];
      const relation = parts !== null && parts.every((p) => p !== null) ? parts.join('.') : null;
      const relationKey = parts !== null && parts.every((p) => p !== null && CANONICAL_PART.test(p))
        ? relation
        : null;
      if (relation !== null && relationKey === null) {
        diagnostics.push({ code: 'NON_CANONICAL_RELATION', subject: safeToken(id), detail: null });
      }

      let dependsOn = [];
      if (entry.depends_on !== undefined) {
        const list = entry.depends_on?.nodes ?? [];
        if (Array.isArray(list) && list.every((d) => typeof d === 'string')) {
          dependsOn = list;
        } else {
          diagnostics.push({ code: 'MALFORMED_DEPENDS_ON', subject: safeToken(id), detail: null });
        }
      }

      map.set(id, {
        unique_id: id,
        resource_type: resourceType,
        name,
        relation,
        relationKey,
        ephemeral: resourceType === 'model' && str(entry.config?.materialized) === 'ephemeral',
        dependsOn,
        compiledCode: str(entry.compiled_code),
        database: str(entry.database),
        schema: str(entry.schema),
        alias: str(entry.alias),
        quoted: isPlainObject(entry.quoting)
          && ['database', 'schema', 'identifier'].some((k) => entry.quoting[k] === true),
      });
    }
  }
  return map;
}

function buildRelationIndex(nodes) {
  // Ephemeral models are not physical relations; they must not shadow real tables.
  const index = new Map();
  // Non-canonical relations (mixed case, dots) that fold onto a canonical key are a
  // collision the native lower-casing cannot resolve; such keys are never mapped.
  index.shadowed = new Set();
  for (const node of nodes.values()) {
    if (node.relation !== null && node.relationKey === null && !node.ephemeral) {
      index.shadowed.add(node.relation.toLowerCase());
    }
    if (node.relationKey === null || node.ephemeral) continue;
    const list = index.get(node.relationKey) ?? [];
    list.push(node.unique_id);
    index.set(node.relationKey, list);
  }
  return index;
}

function buildDeclared(nodes, diagnostics) {
  const out = [];
  for (const node of nodes.values()) {
    const seen = new Set();
    for (const dep of node.dependsOn) {
      if (dep === node.unique_id) {
        diagnostics.push({ code: 'SELF_DEPENDENCY', subject: safeToken(node.unique_id), detail: null });
        continue;
      }
      if (seen.has(dep)) continue;
      seen.add(dep);
      if (nodes.has(dep)) {
        out.push({
          namespace: 'declared',
          from_node: dep,
          to_node: node.unique_id,
          reason: 'MANIFEST_DEPENDS_ON',
          relation: 'DIRECT',
        });
      } else {
        diagnostics.push({ code: 'UNKNOWN_DEPENDENCY', subject: safeToken(node.unique_id), detail: safeToken(dep) });
      }
    }
  }
  return out.sort((a, b) => cmp(a.from_node, b.from_node) || cmp(a.to_node, b.to_node));
}

function buildObserved(bundle, nodes, diagnostics) {
  const out = [];
  const sources = [
    ['runResults', 'run_result'],
    ['sources', 'source_freshness'],
  ];
  for (const [artifact, kind] of sources) {
    const results = bundle[artifact]?.results;
    if (!Array.isArray(results)) continue;
    for (const r of results) {
      const id = str(r?.unique_id);
      const status = str(r?.status);
      if (id === null || status === null) {
        diagnostics.push({ code: 'MALFORMED_RESULT', subject: kind, detail: null });
        continue;
      }
      if (!nodes.has(id)) {
        diagnostics.push({ code: 'UNKNOWN_RESULT_NODE', subject: safeToken(id), detail: null });
        continue;
      }
      out.push({ namespace: 'observed', kind, node: id, status: safeToken(status) });
    }
  }
  return out.sort((a, b) => cmp(a.node, b.node) || cmp(a.kind, b.kind));
}

async function buildInferred({ nodes, relationIndex, catalog, binary, dialectName, timeoutMs, diagnostics, counts }) {
  if (!PILOT_SQL_DIALECTS.includes(dialectName)) {
    diagnostics.push({ code: 'UNSUPPORTED_DIALECT', subject: safeToken(String(dialectName)), detail: null });
    return [];
  }
  if (dialectName === 'oracle') {
    // Oracle folds unquoted identifiers to upper case; the native adapter folds to lower case.
    // Node cannot tell the two apart without parsing SQL, so no inferred edges are produced.
    diagnostics.push({ code: 'CASE_FOLDING_UNSUPPORTED', subject: 'dialect', detail: 'oracle' });
    return [];
  }

  const catalogNodes = isPlainObject(catalog?.nodes) ? catalog.nodes : {};
  const cteByName = new Map();
  for (const node of nodes.values()) {
    if (node.ephemeral && node.name) {
      const list = cteByName.get(node.name) ?? [];
      list.push(node.unique_id);
      cteByName.set(node.name, list);
    }
  }

  const out = [];
  const seen = new Set();
  const models = [...nodes.values()].filter((n) => n.resource_type === 'model').sort(byId);

  for (const node of nodes.values()) {
    if (node.resource_type !== 'model' && node.compiledCode !== null) {
      diagnostics.push({ code: 'NON_MODEL_SQL_NOT_ANALYZED', subject: safeToken(node.unique_id), detail: safeToken(node.resource_type) });
    }
  }

  for (const node of models) {
    const subject = safeToken(node.unique_id);
    if (node.ephemeral) {
      // Ephemeral models have no physical relation; they are reached only as CTEs of consumers.
      counts.ephemeralSkipped += 1;
      continue;
    }
    if (node.compiledCode === null) {
      diagnostics.push({ code: 'NO_COMPILED_CODE', subject, detail: null });
      continue;
    }
    if (QUOTE_CHARS.test(node.compiledCode)) {
      // Quoted identifiers in SQL are case-sensitive; Node cannot tokenize SQL to tell them apart.
      diagnostics.push({ code: 'QUOTED_IDENTIFIER_IN_SQL', subject, detail: null });
      continue;
    }
    if (node.quoted) {
      diagnostics.push({ code: 'QUOTED_IDENTIFIER_NOT_SUPPORTED', subject, detail: null });
      continue;
    }
    const parts = [node.database, node.schema, node.alias ?? node.name];
    if (!parts.every((p) => p !== null && IDENT.test(p))) {
      diagnostics.push({ code: 'INVALID_IDENTIFIER', subject, detail: null });
      continue;
    }
    if (node.relationKey === null) continue; // already reported by buildNodes
    if ((relationIndex.get(node.relationKey) ?? []).length !== 1) {
      diagnostics.push({ code: 'AMBIGUOUS_RELATION', subject, detail: null });
      continue;
    }
    const columns = columnNames(catalogNodes[node.unique_id]);
    if (columns === null) {
      diagnostics.push({ code: 'MISSING_COLUMNS', subject, detail: null });
      continue;
    }

    // The compiled SELECT is wrapped as an INSERT with the catalog column list so the
    // native adapter has an explicit target. Only validated identifiers are interpolated;
    // the compiled SQL is passed through unmodified and must be a single statement.
    const sqlText = `INSERT INTO ${node.relationKey} (${columns.join(', ')}) ${node.compiledCode}`;
    const request = { sql: sqlText, dialect: dialectName, limits: { ...PILOT_SQL_LIMITS } };

    counts.sqlCalls += 1;
    let result;
    try {
      result = await runAnalyzeJson({ binary, request, timeoutMs });
    } catch (err) {
      counts.sqlFailed += 1;
      diagnostics.push({ code: 'SQL_CALL_FAILED', subject, detail: safeToken(String(err?.code ?? 'UNKNOWN')) });
      continue;
    }
    if (!isPlainObject(result) || !Array.isArray(result.edges)) {
      counts.sqlFailed += 1;
      diagnostics.push({ code: 'SQL_RESULT_MALFORMED', subject, detail: null });
      continue;
    }
    counts.sqlOk += 1;

    if (result.status !== 'OK') {
      counts.sqlNotOk += 1;
      diagnostics.push({ code: 'SQL_NOT_OK', subject, detail: safeToken(String(result.status)) });
    }
    if (Array.isArray(result.notes)) {
      for (const note of result.notes) {
        diagnostics.push({ code: 'SQL_NOTE', subject, detail: safeToken(String(note)) });
      }
    }

    for (const edge of result.edges) {
      const srcRel = str(edge?.sourceTable);
      const srcCol = str(edge?.sourceColumn);
      const tgtRel = str(edge?.targetTable);
      const tgtCol = str(edge?.targetColumn);
      const dep = str(edge?.dependencyType);
      if ([srcRel, srcCol, tgtRel, tgtCol, dep].some((v) => v === null)) {
        diagnostics.push({ code: 'MALFORMED_EDGE', subject, detail: null });
        continue;
      }
      if (tgtRel !== node.relationKey) {
        diagnostics.push({ code: 'TARGET_MISMATCH', subject, detail: null });
        continue;
      }
      const fromNode = resolveSource(srcRel, relationIndex, cteByName, node);
      if (fromNode === null) {
        diagnostics.push({ code: 'UNMAPPED_RELATION', subject, detail: safeToken(srcRel) });
        continue;
      }
      const item = {
        namespace: 'inferred',
        from_node: fromNode,
        from_column: srcCol,
        to_node: node.unique_id,
        to_column: tgtCol,
        dependency_type: safeToken(dep),
        reason: 'RUST_ANALYZE_JSON',
      };
      const key = `${item.from_node}\u0000${item.from_column}\u0000${item.to_node}\u0000${item.to_column}\u0000${item.dependency_type}`;
      if (!seen.has(key)) {
        seen.add(key);
        out.push(item);
      }
    }
  }

  return out.sort((a, b) =>
    cmp(a.from_node, b.from_node) || cmp(a.from_column, b.from_column)
    || cmp(a.to_node, b.to_node) || cmp(a.to_column, b.to_column)
    || cmp(a.dependency_type, b.dependency_type));
}

function resolveSource(relation, relationIndex, cteByName, model) {
  if (relationIndex.shadowed?.has(relation)) return null;
  const ids = relationIndex.get(relation);
  if (ids && ids.length === 1) return ids[0];
  if (relation.startsWith(CTE_PREFIX)) {
    // A CTE name only maps to an ephemeral model that this model explicitly depends on.
    const candidates = (cteByName.get(relation.slice(CTE_PREFIX.length)) ?? [])
      .filter((id) => model.dependsOn.includes(id));
    if (candidates.length === 1) return candidates[0];
  }
  return null;
}

function columnNames(catalogNode) {
  const columns = catalogNode?.columns;
  if (!isPlainObject(columns)) return null;
  const list = Object.values(columns);
  if (list.length === 0) return null;
  const sorted = [...list].sort((a, b) => (a?.index ?? 0) - (b?.index ?? 0));
  const names = sorted.map((c) => str(c?.name));
  if (!names.every((n) => n !== null && IDENT.test(n))) return null;
  return names;
}

function str(value) {
  return typeof value === 'string' ? value : null;
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function safeToken(value) {
  return typeof value === 'string' && SAFE_TOKEN.test(value) ? value : '<invalid>';
}

function cmp(a, b) {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

function byId(a, b) {
  return cmp(a.unique_id ?? a.id ?? '', b.unique_id ?? b.id ?? '');
}

function byDiagnostic(a, b) {
  return cmp(a.code, b.code) || cmp(a.subject, b.subject) || cmp(a.detail ?? '', b.detail ?? '');
}
