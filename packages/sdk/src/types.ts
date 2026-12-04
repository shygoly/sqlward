/**
 * Typed contracts aligned with lineage-parser-service/contracts/openapi.json (contract v1.0.0).
 * Provisional product candidate: lineageAgent (private staging only; no public license granted).
 */

export type SupportedDialect =
  | "postgres"
  | "mysql"
  | "doris"
  | "starrocks"
  | "oracle"
  | "spark"
  | "hive"
  | "tsql";

export type DependencyType = "DIRECT" | "INDIRECT";
export type DiagnosticSeverity = "INFO" | "INCONCLUSIVE" | "ERROR";
export type ParseStatus = "OK" | "INCONCLUSIVE" | "ERROR";
export type ExecutionProfile = "private" | "public";
export type InputPresenceState = "absent" | "empty" | "provided";

export interface CatalogTableSchema {
  columns: string[];
  complete: boolean;
}

export interface DialectContext {
  lowerCaseTableNames?: 0 | 1 | 2 | null;
  collation?: "Latin1_General_100_BIN2" | "Latin1_General_100_CI_AS" | null;
}

export interface ParseColumnRequest {
  dialect: SupportedDialect | string;
  sql: string;
  defaultSchema?: string | null;
  catalogSchema?: Record<string, string[] | CatalogTableSchema> | null;
  dialectContext?: DialectContext | null;
}

export interface ColumnEdge {
  sourceTable: string;
  sourceColumn: string;
  targetTable: string;
  targetColumn: string;
  dependencyType: DependencyType;
  relation: string;
  transformExpr?: string | null;
  /** Syntactic detection only; NOT proof of safe de-identification or compliance. */
  maskingApplied: boolean;
}

export interface StatementLineage {
  targetTable: string;
  edges: ColumnEdge[];
  warnings: string[];
}

export interface Diagnostic {
  code: string;
  severity: DiagnosticSeverity;
  message: string;
  statementIndex?: number | null;
}

/**
 * Optional, backward-compatible versioned parse evidence envelope (v1.2).
 * Note: SHA-256 hashes are reproducibility fingerprints, NOT anonymization guarantees.
 */
export interface ParseEvidence {
  evidenceVersion: string;
  contractVersion: string;
  parserVersion: string;
  sqlglotVersion: string;
  dependencyLockDigest: string;
  buildSourceIdentity: string;
  dialect: string;
  identifierPolicy: string;
  dialectContext?: DialectContext | null;
  profile: ExecutionProfile;
  defaultSchemaState: InputPresenceState;
  defaultSchemaSha256?: string | null;
  catalogSchemaState: InputPresenceState;
  schemaSha256?: string | null;
  inputSha256: string;
  effectiveLimits: Record<string, number | boolean | string>;
  effectiveLimitsSha256: string;
  contextSha256: string;
  statementCount: number;
  diagnosticCodes: string[];
  runtimeEnvironment?: Record<string, string> | null;
}

export interface ParseColumnResponse {
  status: ParseStatus;
  sqlHash: string;
  statements: StatementLineage[];
  diagnostics: Diagnostic[];
  /** The SDK uses null for a legacy response without provenance. */
  evidence?: ParseEvidence | null;
}

export interface HealthResponse {
  ok: boolean;
}

export interface DialectsResponse {
  dialects: SupportedDialect[];
  identifierPolicies: Record<string, string>;
}

export interface ContractMetadataResponse {
  contractVersion: string;
  evidenceVersion: string;
  parserVersion: string;
  dialects: SupportedDialect[];
  profiles: ExecutionProfile[];
}

export interface NormalizedColumnEdge {
  sourceTable: string;
  sourceColumn: string;
  targetTable: string;
  targetColumn: string;
  dependencyType: DependencyType;
  relation: string;
  transformExpr: string | null;
  maskingApplied: boolean;
}

export interface NormalizedStatementLineage {
  targetTable: string;
  edges: NormalizedColumnEdge[];
  warningCount: number;
}

export interface NormalizedDiagnostic {
  code: string;
  severity: DiagnosticSeverity;
  statementIndex: number | null;
}

export interface NormalizedParseEvidence {
  evidenceVersion: string;
  contractVersion: string;
  parserVersion: string;
  dialect: string;
  identifierPolicy: string;
  profile: ExecutionProfile;
  inputSha256: string;
  effectiveLimitsSha256: string;
  contextSha256: string;
  statementCount: number;
  diagnosticCodes: string[];
}

export interface NormalizedParseResponse {
  status: ParseStatus;
  sqlHash: string;
  statements: NormalizedStatementLineage[];
  diagnostics: NormalizedDiagnostic[];
  evidence: NormalizedParseEvidence | null;
}

export interface ErrorResponse {
  status: "ERROR";
  code: string;
  message: string;
}

export interface ValidationErrorItem {
  loc: Array<string | number>;
  type: string;
  msg: string;
}

export interface SanitizedValidationErrorResponse {
  status: "ERROR";
  code: "VALIDATION_ERROR";
  message: string;
  detail: ValidationErrorItem[];
}

/**
 * Contract-only interface for future shared SaaS Control Plane integration (T2/T4).
 * Never carries raw SQL, table names, or column names.
 */
export interface ControlPlaneUsageEvent {
  contract_version: "1.0.0";
  product_id: string;
  tenant_ref: string;
  instance_id: string;
  usage_event_id: string;
  entitlement: {
    plan: "community" | "pro" | "team" | "enterprise";
    features: string[];
  };
  release_version: string;
  event_type: "parse.completed" | "parse.rejected";
  occurred_at: string;
  metrics: {
    dialect: SupportedDialect;
    status: ParseStatus;
    statement_count: number;
    duration_ms: number;
  };
}
