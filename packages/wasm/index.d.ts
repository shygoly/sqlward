export const PROMOTED: true;
export const CONTRACT_VERSION: "0.3.2";
export const MAX_WASM_INPUT_BYTES: 1048576;
export const MAX_WASM_DBT_INPUT_BYTES: 8388608;

export interface LineageEdge {
  sourceTable: string;
  sourceColumn: string;
  targetTable: string;
  targetColumn: string;
  dependencyType: string;
  relation: string;
  transformExpr?: string | null;
  maskingApplied?: boolean;
}

export interface EdgeComparisonReport {
  matchCount: number;
  missingInActual: string[];
  unexpectedInActual: string[];
  isMatch: boolean;
}

export interface WasmVersionInfo {
  version: string;
  promoted: boolean;
  sqlParseInWasm: boolean;
  pythonRequired?: boolean;
  maxInputBytes?: number;
  maxDbtInputBytes?: number;
  dialects?: string[];
  [key: string]: unknown;
}

export interface SqlWardWasmInstance {
  promoted: true;
  maxInputBytes: number;
  maxDbtInputBytes: number;
  versionInfo(): WasmVersionInfo;
  parseColumn(request: Record<string, unknown> | string): Record<string, unknown>;
  evaluatePolicy(request: Record<string, unknown> | string): Record<string, unknown>;
  preparePolicySnapshot(request: Record<string, unknown> | string): Record<string, unknown>;
  evaluatePolicyPrepared(request: Record<string, unknown> | string): Record<string, unknown>;
  evictPolicySnapshot(request: Record<string, unknown> | string): Record<string, unknown>;
  verifyReceipt(request: Record<string, unknown> | string): Record<string, unknown>;
  verifyWorkflowEvidence(bundle: Record<string, unknown> | string): Record<string, unknown>;
  bind(request: Record<string, unknown> | string): Record<string, unknown>;
  analyzeDbt(request: Record<string, unknown> | string, options?: { slim?: boolean }): Record<string, unknown>;
  diffDbt(request: Record<string, unknown> | string): Record<string, unknown>;
  impactDbt(request: Record<string, unknown> | string): Record<string, unknown>;
  sealDbt(snapshot: Record<string, unknown> | string): Record<string, unknown>;
  profileOmop(request: Record<string, unknown> | string): Record<string, unknown>;
  analyzeMappingImpact(request: Record<string, unknown> | string): Record<string, unknown>;
  queryRobotImpact(query: Record<string, unknown> | string): Record<string, unknown>;
  verifyInterop(request: Record<string, unknown> | string): Record<string, unknown>;
  retrieveContext(request: Record<string, unknown> | string): Record<string, unknown>;
  graphDigestFromEdges(edges: LineageEdge[] | string): string;
  impactDownstream(edges: LineageEdge[] | string, originTable: string, originColumn: string): unknown;
  impactUpstream(edges: LineageEdge[] | string, originTable: string, originColumn: string): unknown;
}

export function edgeKey(edge: LineageEdge): string;
export function compareEdges(
  actual: LineageEdge[],
  expectedDirect: Omit<LineageEdge, "dependencyType">[],
  expectedIndirect: Omit<LineageEdge, "dependencyType">[],
): EdgeComparisonReport;
export function slimDbtManifest(
  manifest: Record<string, unknown> | string,
  options?: { includeCompiledCode?: boolean; onlyModelIds?: string[] | null },
): Record<string, unknown>;
export function slimDbtCatalog(
  catalog: Record<string, unknown> | string | null | undefined,
): Record<string, unknown> | null;

export interface WasmWorkerOptions {
  timeoutMs?: number;
  signal?: AbortSignal;
  wasmPath?: string;
}

export type WasmWorkerOperation =
  | "graphDigest"
  | "impactDownstream"
  | "impactUpstream"
  | "parseColumn"
  | "evaluatePolicy"
  | "verifyReceipt"
  | "verifyWorkflowEvidence"
  | "bind"
  | "analyzeDbt"
  | "diffDbt"
  | "impactDbt"
  | "profileOmop"
  | "analyzeMappingImpact"
  | "queryRobotImpact"
  | "verifyInterop"
  | "retrieveContext";

export function defaultWasmPath(): string;
export function instantiateWasm(wasmSource?: string | URL | Uint8Array | ArrayBuffer): Promise<SqlWardWasmInstance>;
export function runWasmWorker(
  operation: WasmWorkerOperation,
  payload: unknown,
  options?: WasmWorkerOptions,
): Promise<unknown>;
export function analyzeDbtBatched(
  request: Record<string, unknown>,
  options?: WasmWorkerOptions & { batchSize?: number; maxBatchBytes?: number; useWorker?: boolean },
): Promise<Record<string, unknown>>;
