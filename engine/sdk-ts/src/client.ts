import type {
  ColumnEdge,
  ContractMetadataResponse,
  Diagnostic,
  DialectsResponse,
  ExecutionProfile,
  HealthResponse,
  ParseEvidence,
  StatementLineage,
  SupportedDialect,
  ParseColumnRequest,
  ParseColumnResponse,
  ValidationErrorItem,
} from "./types.js";

export interface LineageAgentClientOptions {
  baseUrl: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  headers?: Record<string, string>;
  /** Require a complete evidence envelope from the server. Defaults to legacy compatibility. */
  requireEvidence?: boolean;
}

export class LineageAgentHttpError extends Error {
  public readonly statusCode: number;
  public readonly code: string;
  public readonly validationDetail?: ValidationErrorItem[];

  constructor(
    statusCode: number,
    code: string,
    message: string,
    validationDetail?: ValidationErrorItem[]
  ) {
    super(message);
    this.name = "LineageAgentHttpError";
    this.statusCode = statusCode;
    this.code = code;
    this.validationDetail = validationDetail;
  }
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

const SHA256 = /^[a-f0-9]{64}$/;
const TAGGED_SHA256 = /^sha256:[a-f0-9]{64}$/;
const VERSION = /^\d+\.\d+(?:\.\d+)?$/;
const CODE = /^[A-Z][A-Z0-9_]{0,63}$/;
const DIAGNOSTIC_CODES = new Set([
  "AMBIGUOUS_DERIVED_COLUMN", "AMBIGUOUS_TARGET_COLUMN", "ANALYSIS_FAILED", "AST_LIMIT_EXCEEDED",
  "CATALOG_CASE_COLLISION", "COLUMN_COUNT_MISMATCH", "DIALECT_SETTING_REQUIRED", "DYNAMIC_SQL",
  "EDGE_LIMIT_EXCEEDED", "EMPTY_SQL", "ISOLATION_UNAVAILABLE", "LIMIT_ENFORCEMENT_FAILED",
  "MEMORY_LIMIT_EXCEEDED", "NESTING_LIMIT_EXCEEDED", "NO_LINEAGE", "NO_QUERY_SCOPE", "NO_TARGET",
  "PARSE_ERROR", "PARSE_TIMEOUT", "QUALIFY_FAILED", "RECURSION_LIMIT", "RESULT_TOO_LARGE",
  "SCHEMA_LIMIT_EXCEEDED", "SQL_TOO_LARGE", "STAR_WITHOUT_SCHEMA", "STATEMENT_LIMIT_EXCEEDED",
  "TARGET_COLUMNS_UNKNOWN", "TOKEN_LIMIT_EXCEEDED", "UNION_ARITY_MISMATCH", "UNNAMED_OUTPUT_COLUMN",
  "UNREPRESENTABLE_NAMESPACE", "UNRESOLVED_COLUMN", "UNSUPPORTED_SOURCE", "UNSUPPORTED_STATEMENT",
  "UNSUPPORTED_SYNTAX", "WORKER_CLEANUP_FAILED", "WORKER_FAILED", "WORKER_IPC_INVALID", "WORKER_KILLED", "WORKER_SPAWN_FAILED",
]);
const DIALECTS = new Set(["postgres", "mysql", "doris", "starrocks", "oracle", "spark", "hive", "tsql"]);
const EVIDENCE_FIELDS = new Set([
  "evidenceVersion", "contractVersion", "parserVersion", "sqlglotVersion", "dependencyLockDigest",
  "buildSourceIdentity", "dialect", "identifierPolicy", "dialectContext", "profile", "defaultSchemaState",
  "defaultSchemaSha256", "catalogSchemaState", "schemaSha256", "inputSha256", "effectiveLimits",
  "effectiveLimitsSha256", "contextSha256", "statementCount", "diagnosticCodes", "runtimeEnvironment",
]);
const LIMIT_FIELDS = new Set([
  "profile", "max_http_body_bytes", "max_sql_bytes", "max_schema_tables", "max_schema_columns_per_table",
  "max_schema_total_columns", "max_statements", "max_tokens", "max_nesting_depth", "max_ast_nodes",
  "max_scope_depth", "max_edges", "max_ipc_result_bytes", "timeout_seconds", "max_concurrency",
  "max_memory_mb", "isolate_process",
]);
const REQUEST_FIELDS = new Set(["dialect", "sql", "defaultSchema", "catalogSchema", "dialectContext"]);
const DIAGNOSTIC_MESSAGES = {
  INFO: "statement did not produce column lineage",
  INCONCLUSIVE: "available evidence does not establish column lineage",
  ERROR: "column lineage parsing failed",
} as const;

function isHash(v: unknown): v is string {
  return typeof v === "string" && SHA256.test(v);
}

function isVersion(v: unknown): v is string {
  return typeof v === "string" && VERSION.test(v);
}

function isCount(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

function isStringList(v: unknown): v is string[] {
  return Array.isArray(v) && v.every((item) => typeof item === "string");
}

function isEdge(v: unknown, target: string): v is ColumnEdge {
  if (!isObject(v)) return false;
  const validRelation = v.dependencyType === "DIRECT"
    ? v.relation === "COPY" || v.relation === "TRANSFORM"
    : v.dependencyType === "INDIRECT" && ["FILTER", "JOIN", "GROUP_BY"].some((r) => r === v.relation);
  return validRelation && typeof v.sourceTable === "string" && v.sourceTable.length > 0
    && typeof v.sourceColumn === "string" && v.sourceColumn.length > 0
    && typeof v.targetColumn === "string" && v.targetColumn.length > 0
    && v.targetTable === target && typeof v.maskingApplied === "boolean"
    && (v.transformExpr == null || typeof v.transformExpr === "string");
}

function isStatement(v: unknown): v is StatementLineage {
  return isObject(v) && typeof v.targetTable === "string" && v.targetTable.length > 0
    && Array.isArray(v.edges) && v.edges.every((edge) => isEdge(edge, String(v.targetTable)))
    && isStringList(v.warnings);
}

function isDiagnostic(v: unknown): v is Diagnostic {
  return isObject(v) && typeof v.code === "string" && CODE.test(v.code) && typeof v.message === "string"
    && (v.severity === "INFO" || v.severity === "INCONCLUSIVE" || v.severity === "ERROR")
    && (v.statementIndex == null || isCount(v.statementIndex));
}

function isPresence(state: unknown, hash: unknown, hashEmpty = false): boolean {
  if (state === "provided" || (state === "empty" && hashEmpty)) return isHash(hash);
  return (state === "absent" || state === "empty") && hash == null;
}

function isDialectContext(value: unknown, dialect: unknown): boolean {
  if (value == null) return true;
  if (!isObject(value)) return false;
  if (Object.keys(value).some((k) => k !== "lowerCaseTableNames" && k !== "collation")) return false;
  if (dialect === "mysql") {
    return value.collation == null && [0, 1, 2].some((setting) => setting === value.lowerCaseTableNames);
  }
  return dialect === "tsql" && value.lowerCaseTableNames == null
    && (value.collation === "Latin1_General_100_BIN2" || value.collation === "Latin1_General_100_CI_AS");
}

function isEvidence(
  v: unknown,
  sqlHash: string,
  statements: StatementLineage[],
  diagnostics: Diagnostic[],
): v is ParseEvidence {
  if (!isObject(v) || (v.evidenceVersion !== "1.1" && v.evidenceVersion !== "1.2")
    || Object.keys(v).some((field) => !EVIDENCE_FIELDS.has(field))) return false;
  if (typeof v.buildSourceIdentity !== "string" || typeof v.dependencyLockDigest !== "string") return false;
  const legacyIdentity = v.evidenceVersion === "1.1"
    && /^(?:source|wheel|editable|installed|dist):\d+\.\d+\.\d+$/.test(v.buildSourceIdentity);
  if (!legacyIdentity && v.buildSourceIdentity !== "unverified" && !TAGGED_SHA256.test(v.buildSourceIdentity)) {
    return false;
  }
  return v.contractVersion === "1.0.0" && isVersion(v.parserVersion) && isVersion(v.sqlglotVersion)
    && (v.dependencyLockDigest === "unavailable" || TAGGED_SHA256.test(v.dependencyLockDigest))
    && typeof v.dialect === "string" && DIALECTS.has(v.dialect) && typeof v.identifierPolicy === "string"
    && v.identifierPolicy.startsWith(v.dialect + ":") && isDialectContext(v.dialectContext, v.dialect)
    && (v.profile === "private" || v.profile === "public")
    && isHash(v.contextSha256) && isHash(v.effectiveLimitsSha256) && v.inputSha256 === sqlHash
    && isPresence(v.defaultSchemaState, v.defaultSchemaSha256)
    && isPresence(v.catalogSchemaState, v.schemaSha256, true)
    && isObject(v.effectiveLimits) && Object.keys(v.effectiveLimits).length === LIMIT_FIELDS.size
    && Object.entries(v.effectiveLimits).every(([key, limit]) => {
      if (!LIMIT_FIELDS.has(key)) return false;
      if (key === "profile") return limit === v.profile;
      if (key === "isolate_process") return typeof limit === "boolean";
      if (key === "timeout_seconds") return typeof limit === "number" && Number.isFinite(limit) && limit > 0;
      return isCount(limit) && (limit > 0 || key === "max_memory_mb");
    })
    && (v.runtimeEnvironment == null || (isObject(v.runtimeEnvironment)
      && Object.keys(v.runtimeEnvironment).every((k) => k === "pythonVersion" || k === "platformSystem")
      && isVersion(v.runtimeEnvironment.pythonVersion) && typeof v.runtimeEnvironment.platformSystem === "string"
      && /^[A-Za-z]{1,20}$/.test(v.runtimeEnvironment.platformSystem)))
    && isCount(v.statementCount) && v.statementCount >= statements.length
    && diagnostics.every((d) => d.statementIndex == null || d.statementIndex < Number(v.statementCount))
    && isStringList(v.diagnosticCodes) && v.diagnosticCodes.length === diagnostics.length
    && v.diagnosticCodes.every((code, index) => code === diagnostics[index].code)
    && (v.profile !== "public" || statements.every((s) => s.edges.every((e) => e.transformExpr == null)));
}

function invalidResponse(): LineageAgentHttpError {
  return new LineageAgentHttpError(502, "INVALID_RESPONSE", "parser response does not match the contract");
}

function validateParseResponse(raw: unknown, requireEvidence: boolean): ParseColumnResponse {
  if (!isObject(raw) || !isHash(raw.sqlHash)
    || !Array.isArray(raw.statements) || !raw.statements.every(isStatement)
    || !Array.isArray(raw.diagnostics) || !raw.diagnostics.every(isDiagnostic)) {
    throw invalidResponse();
  }
  const { status, sqlHash, statements, diagnostics, evidence } = raw;
  const hasError = diagnostics.some((d: Diagnostic) => d.severity === "ERROR");
  const hasUnknown = diagnostics.some((d: Diagnostic) => d.severity === "INCONCLUSIVE");
  const statusValid = (status === "OK" && !hasError && !hasUnknown)
    || (status === "INCONCLUSIVE" && hasUnknown && !hasError)
    || (status === "ERROR" && hasError && !hasUnknown && statements.length === 0);
  if (!statusValid) throw invalidResponse();
  if (evidence == null) {
    if (requireEvidence) throw invalidResponse();
  } else if (!isEvidence(evidence, sqlHash, statements, diagnostics)) {
    throw invalidResponse();
  }
  const safeDiagnostics = diagnostics.map((d: Diagnostic) => ({
    code: DIAGNOSTIC_CODES.has(d.code) ? d.code : "UNKNOWN_DIAGNOSTIC",
    severity: d.severity,
    message: DIAGNOSTIC_MESSAGES[d.severity],
    statementIndex: d.statementIndex,
  }));
  return {
    status, sqlHash,
    evidence: evidence ? { ...evidence, diagnosticCodes: safeDiagnostics.map((d) => d.code) } : null,
    statements: statements.map((s: StatementLineage) => ({
      targetTable: s.targetTable,
      edges: s.edges.map(({
        sourceTable, sourceColumn, targetTable, targetColumn, dependencyType, relation, transformExpr, maskingApplied,
      }) => ({
        sourceTable, sourceColumn, targetTable, targetColumn, dependencyType, relation, transformExpr, maskingApplied,
      })),
      warnings: s.warnings.map(() => "a target column has no source column"),
    })),
    diagnostics: safeDiagnostics,
  };
}

const HTTP_ERRORS: Readonly<Record<number, readonly [string, string]>> = {
  413: ["PAYLOAD_TOO_LARGE", "parser request exceeds the size limit"],
  422: ["VALIDATION_ERROR", "parser request validation failed"],
  429: ["CONCURRENCY_LIMIT_EXCEEDED", "parser concurrency limit reached; retry later"],
  500: ["INTERNAL_ERROR", "internal parser failure"],
};

function safeValidationDetails(raw: unknown): ValidationErrorItem[] | undefined {
  if (!Array.isArray(raw) || raw.length > 32) return undefined;
  const issues: ValidationErrorItem[] = [];
  for (const item of raw) {
    if (!isObject(item) || !Array.isArray(item.loc) || typeof item.type !== "string"
      || typeof item.msg !== "string" || !item.loc.every((part) => typeof part === "string" || isCount(part))) {
      return undefined;
    }
    const loc = ["body"];
    if (item.loc[0] === "body" && typeof item.loc[1] === "string" && REQUEST_FIELDS.has(item.loc[1])) {
      loc.push(item.loc[1]);
    }
    const jsonInvalid = item.type === "json_invalid";
    issues.push({
      loc,
      type: jsonInvalid ? "json_invalid" : "validation_error",
      msg: jsonInvalid ? "invalid JSON request body" : "invalid request field",
    });
  }
  return issues;
}

function decodeHttpError(status: number, text: string): LineageAgentHttpError {
  const fallback = new LineageAgentHttpError(status, `HTTP_${status}`, `request failed with HTTP ${status}`);
  const expected = HTTP_ERRORS[status];
  if (!expected) return fallback;
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return fallback;
  }
  const [code, message] = expected;
  if (!isObject(raw) || raw.status !== "ERROR" || raw.code !== code || typeof raw.message !== "string") {
    return fallback;
  }
  if (status === 422) {
    const detail = safeValidationDetails(raw.detail);
    return detail ? new LineageAgentHttpError(status, code, message, detail) : fallback;
  }
  return new LineageAgentHttpError(status, code, message);
}

function validateHealthResponse(raw: unknown): HealthResponse {
  if (!isObject(raw) || typeof raw.ok !== "boolean") {
    throw new LineageAgentHttpError(502, "INVALID_RESPONSE", "health response missing boolean ok");
  }
  return { ok: raw.ok };
}

function validateDialectsResponse(raw: unknown): DialectsResponse {
  if (!isObject(raw) || Object.keys(raw).some((k) => k !== "dialects" && k !== "identifierPolicies")
    || !Array.isArray(raw.dialects) || raw.dialects.length === 0 || !isObject(raw.identifierPolicies)) {
    throw invalidResponse();
  }
  const dialects: SupportedDialect[] = [];
  const seen = new Set<string>();
  for (const item of raw.dialects) {
    if (typeof item !== "string" || !DIALECTS.has(item) || seen.has(item)) {
      throw invalidResponse();
    }
    seen.add(item);
    dialects.push(item as SupportedDialect);
  }
  const identifierPolicies: Record<string, string> = {};
  for (const [key, value] of Object.entries(raw.identifierPolicies)) {
    if (!seen.has(key) || typeof value !== "string" || !value.startsWith(`${key}:`)) {
      throw invalidResponse();
    }
    identifierPolicies[key] = value;
  }
  if (dialects.some((d) => !(d in identifierPolicies))) {
    throw invalidResponse();
  }
  return { dialects, identifierPolicies };
}

function validateContractMetadataResponse(raw: unknown): ContractMetadataResponse {
  const allowedKeys = new Set(["contractVersion", "evidenceVersion", "parserVersion", "dialects", "profiles"]);
  if (!isObject(raw) || Object.keys(raw).some((k) => !allowedKeys.has(k))
    || !isVersion(raw.contractVersion) || !isVersion(raw.evidenceVersion)
    || !isVersion(raw.parserVersion) || !Array.isArray(raw.dialects) || raw.dialects.length === 0
    || !Array.isArray(raw.profiles) || raw.profiles.length === 0) {
    throw invalidResponse();
  }
  const dialects: SupportedDialect[] = [];
  const seenDialects = new Set<string>();
  for (const item of raw.dialects) {
    if (typeof item !== "string" || !DIALECTS.has(item) || seenDialects.has(item)) {
      throw invalidResponse();
    }
    seenDialects.add(item);
    dialects.push(item as SupportedDialect);
  }
  const profiles: ExecutionProfile[] = [];
  const seenProfiles = new Set<string>();
  for (const profile of raw.profiles) {
    if ((profile !== "private" && profile !== "public") || seenProfiles.has(profile)) {
      throw invalidResponse();
    }
    seenProfiles.add(profile);
    profiles.push(profile);
  }
  return {
    contractVersion: raw.contractVersion,
    evidenceVersion: raw.evidenceVersion,
    parserVersion: raw.parserVersion,
    dialects,
    profiles,
  };
}

export class LineageAgentClient {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly requireEvidence: boolean;
  private readonly fetchImpl: typeof fetch;
  private readonly headers: Record<string, string>;

  constructor(options: LineageAgentClientOptions) {
    if (!options.baseUrl || !options.baseUrl.trim()) {
      throw new Error("baseUrl is required");
    }
    this.baseUrl = options.baseUrl.trim().replace(/\/+$/, "");
    this.timeoutMs = Math.max(100, options.timeoutMs ?? 5000);
    this.requireEvidence = options.requireEvidence ?? false;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.headers = { ...(options.headers ?? {}) };
  }

  async health(): Promise<HealthResponse> {
    const raw = await this.requestJson("GET", "/health");
    return validateHealthResponse(raw);
  }

  async dialects(): Promise<DialectsResponse> {
    const raw = await this.requestJson("GET", "/v1/dialects");
    return validateDialectsResponse(raw);
  }

  async contract(): Promise<ContractMetadataResponse> {
    const raw = await this.requestJson("GET", "/v1/contract");
    return validateContractMetadataResponse(raw);
  }

  async parseColumn(request: ParseColumnRequest): Promise<ParseColumnResponse> {
    const raw = await this.requestJson("POST", "/v1/parse/column", request);
    return validateParseResponse(raw, this.requireEvidence);
  }

  private async requestJson(method: string, path: string, body?: unknown): Promise<unknown> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method,
        headers: {
          Accept: "application/json",
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
          ...this.headers,
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });

      const text = await response.text();
      if (!response.ok) {
        throw decodeHttpError(response.status, text);
      }

      try {
        return JSON.parse(text) as unknown;
      } catch {
        // Never echo raw body on malformed/non-JSON 200 response
        throw new LineageAgentHttpError(502, "INVALID_RESPONSE", "parser returned non-JSON response body");
      }
    } catch (err) {
      if (err instanceof LineageAgentHttpError) {
        throw err;
      }
      if (err instanceof Error && err.name === "AbortError") {
        throw new LineageAgentHttpError(408, "CLIENT_TIMEOUT", `request timed out after ${this.timeoutMs}ms`);
      }
      throw new LineageAgentHttpError(0, "NETWORK_ERROR", "unable to reach the parser");
    } finally {
      clearTimeout(timer);
    }
  }
}
