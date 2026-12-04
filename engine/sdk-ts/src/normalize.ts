import type {
  NormalizedColumnEdge,
  NormalizedParseResponse,
  NormalizedStatementLineage,
  ParseColumnResponse,
} from "./types.js";

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareEdges(a: NormalizedColumnEdge, b: NormalizedColumnEdge): number {
  return (
    compareStrings(a.dependencyType, b.dependencyType) ||
    compareStrings(a.sourceTable, b.sourceTable) ||
    compareStrings(a.sourceColumn, b.sourceColumn) ||
    compareStrings(a.targetTable, b.targetTable) ||
    compareStrings(a.targetColumn, b.targetColumn) ||
    compareStrings(a.relation, b.relation) ||
    compareStrings(a.transformExpr ?? "", b.transformExpr ?? "") ||
    (a.maskingApplied === b.maskingApplied ? 0 : a.maskingApplied ? 1 : -1)
  );
}

function compareStatements(a: NormalizedStatementLineage, b: NormalizedStatementLineage): number {
  const base =
    compareStrings(a.targetTable, b.targetTable) ||
    a.edges.length - b.edges.length ||
    a.warningCount - b.warningCount;
  if (base !== 0) return base;
  for (let i = 0; i < a.edges.length; i += 1) {
    const cmp = compareEdges(a.edges[i], b.edges[i]);
    if (cmp !== 0) return cmp;
  }
  return 0;
}

/**
 * Canonical transport-independent normalization matching Python ``normalize_parse_response``.
 */
export function normalizeParseResponse(response: ParseColumnResponse): NormalizedParseResponse {
  const statements: NormalizedStatementLineage[] = response.statements.map((stmt) => {
    const edges: NormalizedColumnEdge[] = stmt.edges
      .map((edge) => ({
        sourceTable: edge.sourceTable,
        sourceColumn: edge.sourceColumn,
        targetTable: edge.targetTable,
        targetColumn: edge.targetColumn,
        dependencyType: edge.dependencyType,
        relation: edge.relation,
        transformExpr: edge.transformExpr ?? null,
        maskingApplied: Boolean(edge.maskingApplied),
      }))
      .sort(compareEdges);
    return {
      targetTable: stmt.targetTable,
      edges,
      warningCount: stmt.warnings.length,
    };
  });
  statements.sort(compareStatements);

  const diagnostics = response.diagnostics.map((diag) => ({
    code: diag.code,
    severity: diag.severity,
    statementIndex: diag.statementIndex ?? null,
  }));

  const ev = response.evidence;
  const evidence = ev
    ? {
        evidenceVersion: ev.evidenceVersion,
        contractVersion: ev.contractVersion,
        parserVersion: ev.parserVersion,
        dialect: ev.dialect,
        identifierPolicy: ev.identifierPolicy,
        profile: ev.profile,
        inputSha256: ev.inputSha256,
        effectiveLimitsSha256: ev.effectiveLimitsSha256,
        contextSha256: ev.contextSha256,
        statementCount: ev.statementCount,
        diagnosticCodes: [...ev.diagnosticCodes],
      }
    : null;

  return {
    status: response.status,
    sqlHash: response.sqlHash,
    statements,
    diagnostics,
    evidence,
  };
}
