#!/usr/bin/env node
/**
 * SqlWard Official GitHub Action Runner (zero external dependencies beyond @szdatatalk/sqlward).
 *
 * Capabilities:
 *   1. Offline dbt project analysis (`analyzeDbtBatched`) with automatic manifest slimming & worker batching.
 *   2. Optional base vs. head dbt lineage diff (`diffDbt`) and downstream blast-radius impact (`impactDbt`).
 *   3. Optional M6 SQL security policy scan (`evaluatePolicy`) across `.sql` files/directories.
 *   4. Markdown summary rendered to `$GITHUB_STEP_SUMMARY` and sticky PR comment upsert (`<!-- sqlward-pr-gate -->`).
 *
 * Security invariants:
 *   - Never executes user SQL or connects to any database.
 *   - Never prints raw customer SQL or absolute runner paths in PR comments or step summaries.
 *   - All inputs are read from environment variables (never interpolated into shell commands).
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const COMMENT_MARKER = "<!-- sqlward-pr-gate -->";
const ALLOWED_DIALECTS = new Set([
  "postgres",
  "mysql",
  "doris",
  "starrocks",
  "oracle",
  "spark",
  "hive",
  "tsql",
]);
const ALLOWED_PROFILES = new Set(["read-only", "analysis"]);
const MAX_DISPLAY_ITEMS = 25;

export function parseBool(raw, fallback = false) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return fallback;
  const v = String(raw).trim().toLowerCase();
  if (v === "true" || v === "1" || v === "yes") return true;
  if (v === "false" || v === "0" || v === "no") return false;
  throw new Error(`Invalid boolean input: ${JSON.stringify(raw)}`);
}

export function parsePositiveInt(raw, fallback, max = 1000) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return fallback;
  const n = Number.parseInt(String(raw).trim(), 10);
  if (!Number.isFinite(n) || n < 1 || n > max) {
    throw new Error(`Invalid integer input (expected 1..${max}): ${JSON.stringify(raw)}`);
  }
  return n;
}

export function collectSqlFiles(rawPaths, cwd = process.cwd()) {
  if (!rawPaths || !String(rawPaths).trim()) return [];
  const entries = String(rawPaths)
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);

  const files = new Set();

  function walk(targetAbs) {
    const stat = fs.statSync(targetAbs);
    if (stat.isFile()) {
      if (targetAbs.toLowerCase().endsWith(".sql")) {
        files.add(targetAbs);
      }
      return;
    }
    if (stat.isDirectory()) {
      const children = fs.readdirSync(targetAbs, { withFileTypes: true }).sort((a, b) =>
        a.name.localeCompare(b.name),
      );
      for (const child of children) {
        if (child.name === ".git" || child.name === "node_modules" || child.name === "target") {
          continue;
        }
        walk(path.join(targetAbs, child.name));
      }
    }
  }

  for (const entry of entries) {
    const abs = path.resolve(cwd, entry);
    if (!fs.existsSync(abs)) {
      throw new Error(`sql-paths entry not found: ${entry}`);
    }
    walk(abs);
  }

  return [...files].sort((a, b) => a.localeCompare(b));
}

function toSafeRelPath(absPath, cwd) {
  const rel = path.relative(cwd, absPath).split(path.sep).join("/");
  return rel && !rel.startsWith("..") ? rel : path.basename(absPath);
}

function readOptionalFile(filePath, cwd, label) {
  if (!filePath || !String(filePath).trim()) return null;
  const abs = path.resolve(cwd, String(filePath).trim());
  if (!fs.existsSync(abs)) {
    throw new Error(`${label} file not found: ${filePath}`);
  }
  return fs.readFileSync(abs, "utf8");
}

function formatEdgeSummary(edge) {
  if (edge.from_node && edge.to_node) {
    return `\`${edge.from_node}\` -> \`${edge.to_node}\``;
  }
  const src = [edge.source_table || edge.sourceTable, edge.source_column || edge.sourceColumn]
    .filter(Boolean)
    .join(".");
  const dst = [edge.target_table || edge.targetTable, edge.target_column || edge.targetColumn]
    .filter(Boolean)
    .join(".");
  const dep = edge.dependency_type || edge.dependencyType || "";
  return `\`${src || "?"}\` -> \`${dst || "?"}\`${dep ? ` (${dep})` : ""}`;
}

function collectChangedOriginNodes(diff) {
  const origins = new Set();
  for (const n of diff.modified_nodes || []) origins.add(n.unique_id);
  for (const n of diff.added_nodes || []) origins.add(n);
  for (const e of diff.added_declared_edges || []) {
    if (e.to_node) origins.add(e.to_node);
    if (e.from_node) origins.add(e.from_node);
  }
  for (const e of diff.removed_declared_edges || []) {
    if (e.to_node) origins.add(e.to_node);
  }
  for (const e of diff.added_inferred_edges || []) {
    if (e.to_node) origins.add(e.to_node);
  }
  for (const e of diff.removed_inferred_edges || []) {
    if (e.to_node) origins.add(e.to_node);
  }
  return [...origins].sort((a, b) => a.localeCompare(b));
}

export function renderMarkdownReport(report) {
  const lines = [
    COMMENT_MARKER,
    `## ${report.status === "PASS" ? "✅" : "🛑"} SqlWard Offline Lineage & Security Gate — \`${report.status}\``,
    "",
  ];

  if (report.dbt) {
    const d = report.dbt;
    lines.push("### dbt Project Lineage Snapshot");
    lines.push("");
    lines.push("| Metric | Value |");
    lines.push("| --- | --- |");
    lines.push(`| Status | \`${d.status}\` |`);
    lines.push(`| Protected Decision Allowed | \`${d.protected_decision_allowed}\` |`);
    lines.push(`| Snapshot ID | \`${d.snapshot_id}\` |`);
    lines.push(`| Evidence ID | \`${d.evidence_id}\` |`);
    lines.push(`| Dialect | \`${d.dialect}\` |`);
    lines.push(`| Nodes | \`${d.node_count}\` |`);
    lines.push(`| Declared DAG Edges | \`${d.declared_edge_count}\` |`);
    lines.push(`| SQL-Inferred Column Edges | \`${d.inferred_edge_count}\` |`);
    lines.push("");

    if (Array.isArray(d.capability_gaps) && d.capability_gaps.length > 0) {
      lines.push("**Completeness / Capability Gaps:**");
      for (const gap of d.capability_gaps.slice(0, MAX_DISPLAY_ITEMS)) {
        lines.push(`- \`${String(gap)}\``);
      }
      lines.push("");
    }
  }

  if (report.diff) {
    const diff = report.diff;
    lines.push("### PR Lineage Diff & Downstream Blast Radius");
    lines.push("");
    lines.push("| Change Category | Count |");
    lines.push("| --- | --- |");
    lines.push(`| Added Nodes | \`${diff.added_nodes.length}\` |`);
    lines.push(`| Removed Nodes | \`${diff.removed_nodes.length}\` |`);
    lines.push(`| Added Declared Edges | \`${diff.added_declared_edges.length}\` |`);
    lines.push(`| Removed Declared Edges | \`${diff.removed_declared_edges.length}\` |`);
    lines.push(`| Added Inferred Column Edges | \`${diff.added_inferred_edges.length}\` |`);
    lines.push(`| Removed Inferred Column Edges | \`${diff.removed_inferred_edges.length}\` |`);
    lines.push(`| Impacted Downstream Nodes | \`${diff.impacted_nodes.length}\` |`);
    lines.push("");

    if (diff.modified_nodes?.length) {
      lines.push(`Compiled SQL changed in ${diff.modified_nodes.length} model(s). Review the SQL diff.`, "");
      for (const node of diff.modified_nodes.slice(0, MAX_DISPLAY_ITEMS)) {
        lines.push(`- \`${node.unique_id}\` (\`${node.before_sha256}\` → \`${node.after_sha256}\`)`);
      }
      lines.push("");
    }

    if (diff.added_nodes.length > 0) {
      lines.push("<details><summary>Added Nodes</summary>");
      lines.push("");
      for (const n of diff.added_nodes.slice(0, MAX_DISPLAY_ITEMS)) lines.push(`- \`${n}\``);
      if (diff.added_nodes.length > MAX_DISPLAY_ITEMS) {
        lines.push(`- ...and ${diff.added_nodes.length - MAX_DISPLAY_ITEMS} more`);
      }
      lines.push("");
      lines.push("</details>");
      lines.push("");
    }

    if (diff.removed_nodes.length > 0) {
      lines.push("<details><summary>Removed Nodes</summary>");
      lines.push("");
      for (const n of diff.removed_nodes.slice(0, MAX_DISPLAY_ITEMS)) lines.push(`- \`${n}\``);
      if (diff.removed_nodes.length > MAX_DISPLAY_ITEMS) {
        lines.push(`- ...and ${diff.removed_nodes.length - MAX_DISPLAY_ITEMS} more`);
      }
      lines.push("");
      lines.push("</details>");
      lines.push("");
    }

    if (diff.impacted_nodes.length > 0) {
      lines.push("<details open><summary>Impacted Downstream Nodes</summary>");
      lines.push("");
      for (const item of diff.impacted_nodes.slice(0, MAX_DISPLAY_ITEMS)) {
        lines.push(`- \`${item.node}\` (min hop: \`${item.min_hop}\`)`);
      }
      if (diff.impacted_nodes.length > MAX_DISPLAY_ITEMS) {
        lines.push(`- ...and ${diff.impacted_nodes.length - MAX_DISPLAY_ITEMS} more`);
      }
      lines.push("");
      lines.push("</details>");
      lines.push("");
    }

    if (diff.removed_inferred_edges.length > 0 || diff.added_inferred_edges.length > 0) {
      lines.push("<details><summary>Column Lineage Edge Changes</summary>");
      lines.push("");
      for (const e of diff.removed_inferred_edges.slice(0, MAX_DISPLAY_ITEMS)) {
        lines.push(`- [-] ${formatEdgeSummary(e)}`);
      }
      for (const e of diff.added_inferred_edges.slice(0, MAX_DISPLAY_ITEMS)) {
        lines.push(`- [+] ${formatEdgeSummary(e)}`);
      }
      lines.push("");
      lines.push("</details>");
      lines.push("");
    }
  }

  if (report.sql_policy) {
    const sp = report.sql_policy;
    lines.push("### M6 SQL Security Guardrail Scan");
    lines.push("");
    lines.push(
      `- **Dialect**: \`${sp.dialect}\` | **Profile**: \`${sp.profile}\` | **Scanned**: \`${sp.scanned_count}\` | **Blocked**: \`${sp.denied_count}\` | **Strict Relation Check**: \`${sp.require_policy_relations}\``,
    );
    if (!sp.require_policy_relations) {
      lines.push(
        "- _Note: Running in zero-config guardrail mode (writes/DDL/dynamic SQL/side-effects/disallowed functions blocked; pass `policy-snapshot` for strict table & column ACL enforcement)._",
      );
    }
    lines.push("");
    if (sp.findings.length > 0) {
      lines.push("| File | Decision | Reason Codes |");
      lines.push("| --- | --- | --- |");
      for (const f of sp.findings.slice(0, MAX_DISPLAY_ITEMS)) {
        const codes = (f.reason_codes || []).map((c) => `\`${c}\``).join(", ") || "`NONE`";
        lines.push(`| \`${f.file}\` | \`${f.decision}\` | ${codes} |`);
      }
      lines.push("");
    }
  }

  if (report.failures.length > 0) {
    lines.push("### Gate Blocking Reasons");
    lines.push("");
    for (const reason of report.failures) {
      lines.push(`- ${reason}`);
    }
    lines.push("");
  }

  lines.push("_Powered by [SqlWard](https://github.com/shygoly/sqlward) (100% offline Pure-Rust WASM, zero SQL execution)._");
  return lines.join("\n") + "\n";
}

function getPullRequestNumber(env) {
  if (!env.GITHUB_EVENT_PATH || !fs.existsSync(env.GITHUB_EVENT_PATH)) return null;
  try {
    const payload = JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, "utf8"));
    return payload?.pull_request?.number || payload?.issue?.number || null;
  } catch {
    return null;
  }
}

export async function upsertPrComment({ body, env, fetchImpl = globalThis.fetch }) {
  const token = env.INPUT_GITHUB_TOKEN || env.GITHUB_TOKEN || "";
  const repo = env.GITHUB_REPOSITORY || "";
  const prNumber = getPullRequestNumber(env);
  if (!token || !repo || !prNumber) {
    return { posted: false, reason: "not_a_pr_or_missing_token" };
  }
  const apiBase = (env.GITHUB_API_URL || "https://api.github.com").replace(/\/+$/, "");
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: "application/vnd.github+json",
    "User-Agent": "sqlward-github-action",
    "X-GitHub-Api-Version": "2022-11-28",
  };

  try {
    const listUrl = `${apiBase}/repos/${repo}/issues/${prNumber}/comments?per_page=100`;
    const listRes = await fetchImpl(listUrl, { method: "GET", headers });
    if (!listRes.ok) {
      console.warn(`::warning::Unable to list PR comments (HTTP ${listRes.status}); ensure 'pull-requests: write' permission if PR comments are desired.`);
      return { posted: false, reason: `http_${listRes.status}` };
    }
    const comments = await listRes.json();
    const existing = Array.isArray(comments)
      ? comments.find((c) => typeof c?.body === "string" && c.body.includes(COMMENT_MARKER))
      : null;

    if (existing?.id) {
      const patchUrl = `${apiBase}/repos/${repo}/issues/comments/${existing.id}`;
      const patchRes = await fetchImpl(patchUrl, {
        method: "PATCH",
        headers: { ...headers, "Content-Type": "application/json" },
        body: JSON.stringify({ body }),
      });
      if (!patchRes.ok) {
        console.warn(`::warning::Unable to update PR comment (HTTP ${patchRes.status}).`);
        return { posted: false, reason: `http_${patchRes.status}` };
      }
      return { posted: true, action: "updated", commentId: existing.id };
    }

    const createUrl = `${apiBase}/repos/${repo}/issues/${prNumber}/comments`;
    const createRes = await fetchImpl(createUrl, {
      method: "POST",
      headers: { ...headers, "Content-Type": "application/json" },
      body: JSON.stringify({ body }),
    });
    if (!createRes.ok) {
      console.warn(`::warning::Unable to create PR comment (HTTP ${createRes.status}); ensure 'pull-requests: write' permission.`);
      return { posted: false, reason: `http_${createRes.status}` };
    }
    const created = await createRes.json();
    return { posted: true, action: "created", commentId: created?.id || null };
  } catch (err) {
    console.warn(`::warning::PR comment skipped due to transport error: ${err?.message || err}`);
    return { posted: false, reason: "network_error" };
  }
}

function writeGithubOutput(outputPath, map) {
  if (!outputPath) return;
  const lines = [];
  for (const [k, v] of Object.entries(map)) {
    const val = String(v ?? "").replace(/[\r\n]/g, " ");
    lines.push(`${k}=${val}`);
  }
  fs.appendFileSync(outputPath, lines.join("\n") + "\n", "utf8");
}

export async function runGate({ env = process.env, cwd = process.cwd(), sqlwardModule, fetchImpl = globalThis.fetch } = {}) {
  const manifestPath = (env.INPUT_MANIFEST || "").trim();
  const catalogPath = (env.INPUT_CATALOG || "").trim();
  const runResultsPath = (env.INPUT_RUN_RESULTS || "").trim();
  const baseManifestPath = (env.INPUT_BASE_MANIFEST || "").trim();
  const baseCatalogPath = (env.INPUT_BASE_CATALOG || "").trim();
  const sqlPathsRaw = (env.INPUT_SQL_PATHS || "").trim();

  if (!manifestPath && !sqlPathsRaw) {
    throw new Error("At least one of 'manifest' or 'sql-paths' must be provided.");
  }

  const analyzeSql = parseBool(env.INPUT_ANALYZE_SQL, true);
  const batchSize = parsePositiveInt(env.INPUT_DBT_BATCH_SIZE, 50, 500);
  const maxImpactHops = parsePositiveInt(env.INPUT_MAX_IMPACT_HOPS, 6, 32);
  const dialect = (env.INPUT_DIALECT || "postgres").trim().toLowerCase();
  const policyProfile = (env.INPUT_POLICY_PROFILE || "read-only").trim().toLowerCase();
  const policySnapshotPath = (env.INPUT_POLICY_SNAPSHOT || "").trim();
  const requirePolicyRelations = parseBool(
    env.INPUT_REQUIRE_POLICY_RELATIONS,
    Boolean(policySnapshotPath),
  );
  const failOnIncomplete = parseBool(env.INPUT_FAIL_ON_INCOMPLETE, false);
  const failOnPolicyDeny = parseBool(env.INPUT_FAIL_ON_POLICY_DENY, true);
  const commentPr = parseBool(env.INPUT_COMMENT_PR, true);
  const reportPathRaw = (env.INPUT_REPORT_PATH || "sqlward-gate-report.json").trim();

  if (!ALLOWED_DIALECTS.has(dialect)) {
    throw new Error(`Unsupported dialect: ${dialect}`);
  }
  if (!policySnapshotPath && !ALLOWED_PROFILES.has(policyProfile)) {
    throw new Error(`Unsupported policy-profile: ${policyProfile} (expected read-only or analysis)`);
  }

  let sw = sqlwardModule;
  if (!sw) {
    const modPath = env.SQLWARD_MODULE_PATH;
    if (!modPath) {
      throw new Error("SQLWARD_MODULE_PATH is not set");
    }
    sw = await import(pathToFileURL(path.resolve(modPath)).href);
  }

  const wasmPath = env.SQLWARD_WASM_PATH || sw.defaultWasmPath();
  const wasm = await sw.instantiateWasm(wasmPath);

  const report = {
    status: "PASS",
    dbt: null,
    diff: null,
    sql_policy: null,
    failures: [],
  };

  let headSnapshot = null;

  // 1. dbt project analysis (head)
  if (manifestPath) {
    const manifest = readOptionalFile(manifestPath, cwd, "manifest");
    const catalog = readOptionalFile(catalogPath, cwd, "catalog");
    const runResults = readOptionalFile(runResultsPath, cwd, "run-results");

    headSnapshot = await sw.analyzeDbtBatched(
      {
        manifest,
        ...(catalog ? { catalog } : {}),
        ...(runResults ? { run_results: runResults } : {}),
        analyze_sql: analyzeSql,
      },
      { wasmPath, batchSize, useWorker: true },
    );

    const gaps = headSnapshot?.completeness?.capability_gaps || [];
    report.dbt = {
      status: headSnapshot.status,
      snapshot_id: headSnapshot.snapshot_id,
      evidence_id: headSnapshot.evidence_id,
      dialect: headSnapshot.dialect,
      protected_decision_allowed: Boolean(headSnapshot.protected_decision_allowed),
      node_count: Array.isArray(headSnapshot.nodes) ? headSnapshot.nodes.length : 0,
      declared_edge_count: Array.isArray(headSnapshot.edges?.declared) ? headSnapshot.edges.declared.length : 0,
      inferred_edge_count: Array.isArray(headSnapshot.edges?.inferred) ? headSnapshot.edges.inferred.length : 0,
      capability_gaps: gaps,
    };

    if (failOnIncomplete && !headSnapshot.protected_decision_allowed) {
      report.failures.push(
        `dbt snapshot completeness gate blocked merge (protected_decision_allowed=false; status=${headSnapshot.status}).`,
      );
    }
  }

  // 2. Optional base vs. head dbt lineage diff + downstream blast radius
  if (baseManifestPath) {
    if (!headSnapshot) {
      throw new Error("'base-manifest' requires 'manifest' to also be provided.");
    }
    const baseManifest = readOptionalFile(baseManifestPath, cwd, "base-manifest");
    const baseCatalog = readOptionalFile(baseCatalogPath, cwd, "base-catalog");

    const baseSnapshot = await sw.analyzeDbtBatched(
      {
        manifest: baseManifest,
        ...(baseCatalog ? { catalog: baseCatalog } : {}),
        analyze_sql: analyzeSql,
      },
      { wasmPath, batchSize, useWorker: true },
    );

    const diff = wasm.diffDbt({ base: baseSnapshot, head: headSnapshot });
    // Previously published runtimes expose the SQL digests on snapshots only.
    if (!Array.isArray(diff.modified_nodes)) {
      const prior = new Map(baseSnapshot.nodes.map(n => [n.unique_id, n.compiled_sql_sha256]));
      diff.modified_nodes = [];
      for (const { unique_id, compiled_sql_sha256: after } of headSnapshot.nodes) {
        const before = prior.get(unique_id);
        if (before && after && before !== after) {
          diff.modified_nodes.push({ unique_id, before_sha256: before, after_sha256: after });
        }
      }
    }
    const headNodeIds = new Set((headSnapshot.nodes || []).map((n) => n.unique_id));
    const changedOrigins = collectChangedOriginNodes(diff).filter((id) => headNodeIds.has(id));

    const minHopByNode = new Map();
    for (const origin of changedOrigins) {
      const imp = wasm.impactDbt({
        snapshot: headSnapshot,
        origin_node: origin,
        direction: "downstream",
        max_hops: maxImpactHops,
      });
      for (const [nodeId, depth] of Object.entries(imp.depth_by_node || {})) {
        if (nodeId === origin) continue;
        const prev = minHopByNode.get(nodeId);
        if (prev === undefined || depth < prev) {
          minHopByNode.set(nodeId, depth);
        }
      }
    }

    const impactedNodes = [...minHopByNode.entries()]
      .map(([node, min_hop]) => ({ node, min_hop }))
      .sort((a, b) => (a.min_hop !== b.min_hop ? a.min_hop - b.min_hop : a.node.localeCompare(b.node)));

    report.diff = {
      base_snapshot_id: diff.base_snapshot_id,
      head_snapshot_id: diff.head_snapshot_id,
      added_nodes: diff.added_nodes || [],
      removed_nodes: diff.removed_nodes || [],
      added_declared_edges: diff.added_declared_edges || [],
      removed_declared_edges: diff.removed_declared_edges || [],
      added_inferred_edges: diff.added_inferred_edges || [],
      removed_inferred_edges: diff.removed_inferred_edges || [],
      modified_nodes: diff.modified_nodes || [],
      changed_origin_nodes: changedOrigins,
      impacted_nodes: impactedNodes,
    };
  }

  // 3. Optional M6 SQL security policy scan
  if (sqlPathsRaw) {
    let snapshot;
    let effectiveProfile = policyProfile;
    if (policySnapshotPath) {
      const rawSnap = readOptionalFile(policySnapshotPath, cwd, "policy-snapshot");
      snapshot = JSON.parse(rawSnap);
      effectiveProfile = snapshot.profile || "custom";
    } else {
      snapshot = {
        policyId: "sqlward-github-action-v1",
        policyVersion: "1.0.0",
        profile: policyProfile,
        relations: {},
      };
    }

    const sqlFiles = collectSqlFiles(sqlPathsRaw, cwd);
    const findings = [];
    let deniedCount = 0;

    for (const absFile of sqlFiles) {
      const relFile = toSafeRelPath(absFile, cwd);
      const sql = fs.readFileSync(absFile, "utf8");
      let decision = "ERROR";
      let reasonCodes = [];
      try {
        const res = wasm.evaluatePolicy({
          dialect,
          sql,
          snapshot,
          principal: {
            principalId: "github-actions",
            tenantId: env.GITHUB_REPOSITORY || "default",
            roles: ["developer"],
          },
        });
        decision = res.decision || "DENY";
        reasonCodes = Array.isArray(res.reasonCodes) ? res.reasonCodes : [];
      } catch {
        decision = "ERROR";
        reasonCodes = ["POLICY_EVAL_ERROR"];
      }

      const onlyUnresolvedRelation =
        decision === "DENY" &&
        reasonCodes.length > 0 &&
        reasonCodes.every((c) => c === "POLICY_DENIED_UNRESOLVED_RELATION");

      if (decision !== "ALLOW" && (requirePolicyRelations || !onlyUnresolvedRelation)) {
        deniedCount += 1;
        findings.push({ file: relFile, decision, reason_codes: reasonCodes });
      }
    }

    report.sql_policy = {
      dialect,
      profile: effectiveProfile,
      require_policy_relations: requirePolicyRelations,
      scanned_count: sqlFiles.length,
      denied_count: deniedCount,
      findings,
    };

    if (failOnPolicyDeny && deniedCount > 0) {
      report.failures.push(
        `M6 SQL security policy blocked ${deniedCount} of ${sqlFiles.length} SQL file(s).`,
      );
    }
  }

  if (report.failures.length > 0) {
    report.status = "FAIL";
  }

  // 4. Write structured JSON report
  const reportAbs = path.resolve(cwd, reportPathRaw);
  fs.mkdirSync(path.dirname(reportAbs), { recursive: true });
  fs.writeFileSync(reportAbs, JSON.stringify(report, null, 2) + "\n", "utf8");

  // 5. Write Markdown summary & optional PR comment
  const markdown = renderMarkdownReport(report);
  if (env.GITHUB_STEP_SUMMARY) {
    fs.appendFileSync(env.GITHUB_STEP_SUMMARY, markdown, "utf8");
  }

  let commentResult = null;
  if (commentPr) {
    commentResult = await upsertPrComment({ body: markdown, env, fetchImpl });
  }

  // 6. Export GitHub Action outputs
  writeGithubOutput(env.GITHUB_OUTPUT, {
    status: report.status,
    "snapshot-id": report.dbt?.snapshot_id || "",
    "evidence-id": report.dbt?.evidence_id || "",
    "protected-decision-allowed": report.dbt ? String(report.dbt.protected_decision_allowed) : "",
    "node-count": report.dbt ? String(report.dbt.node_count) : "0",
    "inferred-edge-count": report.dbt ? String(report.dbt.inferred_edge_count) : "0",
    "impacted-node-count": report.diff ? String(report.diff.impacted_nodes.length) : "0",
    "sql-denied-count": report.sql_policy ? String(report.sql_policy.denied_count) : "0",
    "report-path": toSafeRelPath(reportAbs, cwd),
  });

  return { report, markdown, commentResult };
}

// CLI entrypoint when executed directly by GitHub Actions
const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  runGate()
    .then(({ report }) => {
      console.log(`SqlWard Gate status=${report.status}`);
      if (report.status !== "PASS") {
        for (const f of report.failures) {
          console.error(`::error::${f}`);
        }
        process.exit(1);
      }
    })
    .catch((err) => {
      console.error(`::error::SqlWard Action failed: ${err?.message || err}`);
      process.exit(1);
    });
}
