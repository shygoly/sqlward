//! SqlWard WASM runtime (`v0.3.0`): full 8-dialect SQL lineage, graph digest/impact,
//! M6 security policy, receipt/workflow-evidence verification, and pure-Rust domain adapters
//! (binding-report/v1, dbt, OMOP CDM 5.4, RobotDataOps, control-plane-interop/v1).
//!
//! Exposes both `#[wasm_bindgen]` bindings and a zero-glue C-ABI linear-memory
//! protocol (`sw_wasm_*`, with `lk_wasm_*` 0.x compatibility aliases) usable directly
//! via `WebAssembly.instantiate` in browsers, Node.js, Deno, Bun, and edge workers with
//! zero Python, zero native binary, and zero network/filesystem access.
//! Enforces strict input byte bounds (`MAX_WASM_INPUT_BYTES`). Never executes SQL.

use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlward_adapter_polyglot::{
    analyze_sql_with_options, extract_policy_facts, AnalyzeOptions, CatalogMap, ADAPTER_VERSION,
    UPSTREAM_PIN,
};
use sqlward_adapters::{
    bind::{build_binding_report, BindingReportRequest},
    dbt::{
        analyze_dbt_project, diff_dbt_snapshots, impact_dbt_node, seal_dbt_snapshot,
        DbtDiffRequest, DbtImpactRequest, DbtProjectAnalysisRequest, DbtProjectSnapshot,
    },
    interop::{verify_local_entitlement, EntitlementVerifyRequest},
    omop::{
        analyze_mapping_impact, profile_omop_lineage, MappingImpactRequest, OmopProfileRequest,
    },
    robot::{query_robot_impact, RobotImpactQuery},
};
use sqlward_binding::{identifier_policy, normalize_dialect};
use sqlward_ir::{CatalogCompleteness, ColumnEdge, DependencyType, IR_SCHEMA_VERSION};
use sqlward_lineage::{
    bound_graph_from_edges, canonical_graph_digest, impact_downstream, impact_upstream,
};
use sqlward_policy::{
    m6_policy::{evaluate_policy_v1, PolicyEvaluationInput, PolicySnapshot, TrustedPrincipal},
    m6_receipt::{
        verify_decision_receipt_v1, DecisionReceipt, ReceiptKey, ReceiptKeyRegistry,
        ReceiptKeyState,
    },
    WorkflowEvidenceBundleV1,
};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::slice;
use wasm_bindgen::prelude::*;

pub const WASM_VERSION: &str = "0.3.2";
pub const MAX_WASM_INPUT_BYTES: usize = 1_048_576; // 1 MiB ceiling for single-SQL WASM payloads
pub const MAX_WASM_DBT_INPUT_BYTES: usize = 8 * 1_048_576; // 8 MiB ceiling for slimmed/batched dbt payloads

thread_local! {
    static LAST_RESULT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn set_last_result(bytes: Vec<u8>) {
    LAST_RESULT.with(|buf| {
        *buf.borrow_mut() = bytes;
    });
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let out = h.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn version_info_json() -> String {
    json!({
        "version": WASM_VERSION,
        "irSchemaVersion": IR_SCHEMA_VERSION,
        "adapterVersion": ADAPTER_VERSION,
        "upstreamPin": UPSTREAM_PIN,
        "maxInputBytes": MAX_WASM_INPUT_BYTES,
        "maxDbtInputBytes": MAX_WASM_DBT_INPUT_BYTES,
        "sqlParseInWasm": true,
        "pythonRequired": false,
        "promoted": true,
        "dialects": [
            "postgres", "mysql", "doris", "starrocks",
            "oracle", "spark", "hive", "tsql"
        ]
    })
    .to_string()
}

pub fn compute_graph_digest_bounded(edges_json: &str) -> Result<String, String> {
    if edges_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: edges_json exceeds 1 MiB limit".into());
    }
    let edges: Vec<ColumnEdge> =
        serde_json::from_str(edges_json).map_err(|e| format!("edges_json: {e}"))?;
    let graph = bound_graph_from_edges(edges, CatalogCompleteness::Absent);
    canonical_graph_digest(&graph).map_err(|e| e.to_string())
}

pub fn compute_impact_downstream_bounded(
    edges_json: &str,
    origin_table: &str,
    origin_column: &str,
) -> Result<String, String> {
    if edges_json.len() > MAX_WASM_INPUT_BYTES
        || origin_table.len() > 1024
        || origin_column.len() > 1024
    {
        return Err("WASM_INPUT_TOO_LARGE: input exceeds WASM bounds".into());
    }
    let edges: Vec<ColumnEdge> =
        serde_json::from_str(edges_json).map_err(|e| format!("edges_json: {e}"))?;
    let report = impact_downstream(&edges, origin_table, origin_column);
    serde_json::to_string(&report).map_err(|e| e.to_string())
}

pub fn compute_impact_upstream_bounded(
    edges_json: &str,
    origin_table: &str,
    origin_column: &str,
) -> Result<String, String> {
    if edges_json.len() > MAX_WASM_INPUT_BYTES
        || origin_table.len() > 1024
        || origin_column.len() > 1024
    {
        return Err("WASM_INPUT_TOO_LARGE: input exceeds WASM bounds".into());
    }
    let edges: Vec<ColumnEdge> =
        serde_json::from_str(edges_json).map_err(|e| format!("edges_json: {e}"))?;
    let report = impact_upstream(&edges, origin_table, origin_column);
    serde_json::to_string(&report).map_err(|e| e.to_string())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ParseColumnWasmReq {
    dialect: String,
    sql: String,
    #[serde(default)]
    default_schema: Option<String>,
    #[serde(default)]
    catalog_schema: Option<CatalogMap>,
}

pub fn parse_column_bounded(req_json: &str) -> Result<String, String> {
    if req_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: request exceeds 1 MiB limit".into());
    }
    let req: ParseColumnWasmReq =
        serde_json::from_str(req_json).map_err(|e| format!("parse request json: {e}"))?;
    if req.sql.trim().is_empty() {
        return Err("sql must be non-empty".into());
    }
    let norm_dialect =
        normalize_dialect(&req.dialect).ok_or_else(|| "unsupported dialect".to_string())?;
    let opts = AnalyzeOptions {
        catalog: req.catalog_schema.as_ref(),
        default_schema: req.default_schema.as_deref(),
        case_sensitive_relations: None,
    };
    let analyzed = analyze_sql_with_options(&req.sql, norm_dialect, opts)
        .map_err(|e| format!("analyze error: {e}"))?;
    let graph = bound_graph_from_edges(
        analyzed.edges.clone(),
        if req.catalog_schema.is_some() {
            CatalogCompleteness::Complete
        } else {
            CatalogCompleteness::Absent
        },
    );
    let graph_digest = canonical_graph_digest(&graph).map_err(|e| e.to_string())?;
    let mut by_target: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for e in &analyzed.edges {
        let dep = match e.dependency_type {
            DependencyType::Direct => "DIRECT",
            DependencyType::Indirect => "INDIRECT",
            DependencyType::Unknown => "UNKNOWN",
        };
        by_target
            .entry(e.target_table.clone())
            .or_default()
            .push(json!({
                "sourceTable": e.source_table,
                "sourceColumn": e.source_column,
                "targetTable": e.target_table,
                "targetColumn": e.target_column,
                "dependencyType": dep,
                "relation": e.relation,
                "transformExpr": e.transform_expr,
                "maskingApplied": e.masking_applied
            }));
    }
    let statements: Vec<Value> = by_target
        .into_iter()
        .map(|(target, edges)| json!({"targetTable": target, "edges": edges, "warnings": []}))
        .collect();
    let status = if analyzed
        .notes
        .iter()
        .any(|n| n.contains("INCONCLUSIVE") || n.contains("UNSUPPORTED"))
    {
        "INCONCLUSIVE"
    } else {
        "OK"
    };
    let out = json!({
        "status": status,
        "sqlHash": sha256_hex(req.sql.as_bytes()),
        "dialect": norm_dialect,
        "identifierPolicy": identifier_policy(norm_dialect).unwrap_or("unknown"),
        "graphDigest": graph_digest,
        "statements": statements,
        "notes": analyzed.notes,
        "runtime": "sqlward-wasm",
        "version": WASM_VERSION,
        "promoted": true
    });
    serde_json::to_string(&out).map_err(|e| e.to_string())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyEvalWasmReq {
    dialect: String,
    sql: String,
    snapshot: PolicySnapshot,
    #[serde(default)]
    principal: Option<TrustedPrincipal>,
    #[serde(default)]
    default_schema: Option<String>,
    #[serde(default)]
    case_setting_provided: bool,
}

pub fn evaluate_policy_bounded(req_json: &str) -> Result<String, String> {
    if req_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: request exceeds 1 MiB limit".into());
    }
    let req: PolicyEvalWasmReq =
        serde_json::from_str(req_json).map_err(|e| format!("policy request json: {e}"))?;
    let facts = extract_policy_facts(
        &req.sql,
        &req.dialect,
        req.default_schema.as_deref(),
        MAX_WASM_INPUT_BYTES,
        50_000,
        req.case_setting_provided,
    );
    let eval_input = PolicyEvaluationInput {
        dialect: facts.dialect,
        sql_hash: sha256_hex(req.sql.as_bytes()),
        has_dynamic_templates: facts.has_dynamic_templates,
        statements: facts.statements,
        parse_error: facts.parse_error,
        input_bounds_violation: facts.input_bounds_violation,
        ast_limit_violation: facts.ast_limit_violation,
        dialect_setting_required: facts.dialect_setting_required,
    };
    let report = evaluate_policy_v1(&eval_input, &req.snapshot, req.principal.as_ref());
    serde_json::to_string(&report).map_err(|e| e.to_string())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawReceiptKeyEntry {
    key_id: String,
    secret: String,
    #[serde(default = "default_active_state")]
    state: ReceiptKeyState,
}

fn default_active_state() -> ReceiptKeyState {
    ReceiptKeyState::Active
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReceiptVerifyWasmReq {
    receipt: DecisionReceipt,
    keys: Value,
    tenant: String,
}

pub fn verify_receipt_bounded(req_json: &str) -> Result<String, String> {
    if req_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: request exceeds 1 MiB limit".into());
    }
    let req: ReceiptVerifyWasmReq =
        serde_json::from_str(req_json).map_err(|e| format!("receipt request json: {e}"))?;
    let arr = if let Some(a) = req.keys.as_array() {
        a.clone()
    } else if let Some(a) = req.keys.get("keys").and_then(|k| k.as_array()) {
        a.clone()
    } else {
        return Err("keys JSON must be an array or {\"keys\": [...]}".into());
    };
    let mut keys = Vec::with_capacity(arr.len());
    for item in arr {
        let raw: RawReceiptKeyEntry =
            serde_json::from_value(item).map_err(|e| format!("invalid key entry: {e}"))?;
        keys.push(ReceiptKey::new(raw.key_id, raw.secret, raw.state)?);
    }
    let registry = ReceiptKeyRegistry::new(keys)?;
    let ver = verify_decision_receipt_v1(&req.receipt, &registry, &req.tenant);
    serde_json::to_string(&ver).map_err(|e| e.to_string())
}

pub fn verify_workflow_bounded(bundle_json: &str) -> Result<String, String> {
    if bundle_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: bundle exceeds 1 MiB limit".into());
    }
    let bundle: WorkflowEvidenceBundleV1 =
        serde_json::from_str(bundle_json).map_err(|e| format!("workflow bundle json: {e}"))?;
    let val = match bundle.verify() {
        Ok(()) => json!({
            "verified": true,
            "tamperDetected": false,
            "replayedDecision": bundle.decision,
            "reasonCodes": ["VERIFIED"],
        }),
        Err(err) => json!({
            "verified": false,
            "tamperDetected": true,
            "replayedDecision": Value::Null,
            "reasonCodes": [err.to_string()],
        }),
    };
    serde_json::to_string(&val).map_err(|e| e.to_string())
}

pub fn dispatch_adapter_with_limit<Req, Resp, F>(
    req_json: &str,
    max_bytes: usize,
    f: F,
) -> Result<String, String>
where
    Req: for<'de> Deserialize<'de>,
    Resp: serde::Serialize,
    F: FnOnce(&Req) -> Result<Resp, String>,
{
    if req_json.len() > max_bytes {
        return Err(format!(
            "WASM_INPUT_TOO_LARGE: request exceeds {max_bytes} byte limit"
        ));
    }
    let req: Req = serde_json::from_str(req_json).map_err(|e| format!("request json: {e}"))?;
    let resp = f(&req)?;
    serde_json::to_string(&resp).map_err(|e| e.to_string())
}

pub fn dispatch_adapter_bounded<Req, Resp, F>(req_json: &str, f: F) -> Result<String, String>
where
    Req: for<'de> Deserialize<'de>,
    Resp: serde::Serialize,
    F: FnOnce(&Req) -> Result<Resp, String>,
{
    dispatch_adapter_with_limit(req_json, MAX_WASM_INPUT_BYTES, f)
}

#[wasm_bindgen]
pub fn sqlward_wasm_version() -> String {
    format!(
        "{WASM_VERSION};ir={IR_SCHEMA_VERSION};maxBytes={MAX_WASM_INPUT_BYTES};sqlParse=true;promoted=true"
    )
}

#[wasm_bindgen]
pub fn graph_digest_from_edges_json(edges_json: &str) -> Result<String, JsValue> {
    compute_graph_digest_bounded(edges_json).map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen]
pub fn impact_downstream_json(
    edges_json: &str,
    origin_table: &str,
    origin_column: &str,
) -> Result<String, JsValue> {
    compute_impact_downstream_bounded(edges_json, origin_table, origin_column)
        .map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen]
pub fn impact_upstream_json(
    edges_json: &str,
    origin_table: &str,
    origin_column: &str,
) -> Result<String, JsValue> {
    compute_impact_upstream_bounded(edges_json, origin_table, origin_column)
        .map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen]
pub fn parse_column_json(req_json: &str) -> Result<String, JsValue> {
    parse_column_bounded(req_json).map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen]
pub fn evaluate_policy_json(req_json: &str) -> Result<String, JsValue> {
    evaluate_policy_bounded(req_json).map_err(|e| JsValue::from_str(&e))
}

// ---------------------------------------------------------------------------
// Zero-glue C-ABI linear memory exports for raw `WebAssembly.instantiate`
// Return code: 0 = OK (`sw_wasm_last_ptr`/`sw_wasm_last_len` hold UTF-8 output),
//              1 = error (`sw_wasm_last_ptr`/`sw_wasm_last_len` hold UTF-8 error).
// 0.x `lk_wasm_*` forwarding aliases are preserved for compatibility.
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn sw_wasm_max_input_bytes() -> usize {
    MAX_WASM_INPUT_BYTES
}

#[no_mangle]
pub extern "C" fn sw_wasm_max_dbt_input_bytes() -> usize {
    MAX_WASM_DBT_INPUT_BYTES
}

#[no_mangle]
pub extern "C" fn lk_wasm_max_input_bytes() -> usize {
    sw_wasm_max_input_bytes()
}

#[no_mangle]
pub extern "C" fn sw_wasm_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_WASM_DBT_INPUT_BYTES * 2 {
        return std::ptr::null_mut();
    }
    let mut buf = Vec::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

#[no_mangle]
pub extern "C" fn lk_wasm_alloc(len: usize) -> *mut u8 {
    sw_wasm_alloc(len)
}

/// # Safety
/// `ptr` and `cap` must originate from `sw_wasm_alloc(cap)` / `lk_wasm_alloc(cap)`.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_dealloc(ptr: *mut u8, cap: usize) {
    if !ptr.is_null() && cap > 0 {
        drop(Vec::from_raw_parts(ptr, 0, cap));
    }
}

/// # Safety
/// `ptr` and `cap` must originate from `lk_wasm_alloc(cap)`.
#[no_mangle]
pub unsafe extern "C" fn lk_wasm_dealloc(ptr: *mut u8, cap: usize) {
    sw_wasm_dealloc(ptr, cap);
}

#[no_mangle]
pub extern "C" fn sw_wasm_last_ptr() -> *const u8 {
    LAST_RESULT.with(|buf| buf.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn lk_wasm_last_ptr() -> *const u8 {
    sw_wasm_last_ptr()
}

#[no_mangle]
pub extern "C" fn sw_wasm_last_len() -> usize {
    LAST_RESULT.with(|buf| buf.borrow().len())
}

#[no_mangle]
pub extern "C" fn lk_wasm_last_len() -> usize {
    sw_wasm_last_len()
}

#[no_mangle]
pub extern "C" fn sw_wasm_version_info() -> i32 {
    set_last_result(version_info_json().into_bytes());
    0
}

unsafe fn read_utf8<'a>(ptr: *const u8, len: usize) -> Result<&'a str, String> {
    if len == 0 {
        return Ok("");
    }
    if ptr.is_null() {
        return Err("null input pointer".into());
    }
    let bytes = slice::from_raw_parts(ptr, len);
    std::str::from_utf8(bytes).map_err(|e| format!("invalid utf-8: {e}"))
}

unsafe fn run_single_json_with_limit<F>(ptr: *const u8, len: usize, max_bytes: usize, f: F) -> i32
where
    F: FnOnce(&str) -> Result<String, String>,
{
    if len > max_bytes {
        set_last_result(
            format!("WASM_INPUT_TOO_LARGE: payload exceeds {max_bytes} byte limit").into_bytes(),
        );
        return 1;
    }
    match read_utf8(ptr, len).and_then(f) {
        Ok(out) => {
            set_last_result(out.into_bytes());
            0
        }
        Err(err) => {
            set_last_result(err.into_bytes());
            1
        }
    }
}

unsafe fn run_single_json<F>(ptr: *const u8, len: usize, f: F) -> i32
where
    F: FnOnce(&str) -> Result<String, String>,
{
    run_single_json_with_limit(ptr, len, MAX_WASM_INPUT_BYTES, f)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_graph_digest(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, compute_graph_digest_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn lk_wasm_graph_digest(ptr: *const u8, len: usize) -> i32 {
    sw_wasm_graph_digest(ptr, len)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_parse_column(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, parse_column_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_policy_eval(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, evaluate_policy_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_receipt_verify(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, verify_receipt_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_workflow_verify(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, verify_workflow_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_bind(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, |s| {
        dispatch_adapter_bounded::<BindingReportRequest, _, _>(s, build_binding_report)
    })
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_dbt_analyze(ptr: *const u8, len: usize) -> i32 {
    run_single_json_with_limit(ptr, len, MAX_WASM_DBT_INPUT_BYTES, |s| {
        dispatch_adapter_with_limit::<DbtProjectAnalysisRequest, _, _>(
            s,
            MAX_WASM_DBT_INPUT_BYTES,
            analyze_dbt_project,
        )
    })
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_dbt_diff(ptr: *const u8, len: usize) -> i32 {
    run_single_json_with_limit(ptr, len, MAX_WASM_DBT_INPUT_BYTES, |s| {
        dispatch_adapter_with_limit::<DbtDiffRequest, _, _>(s, MAX_WASM_DBT_INPUT_BYTES, |r| {
            Ok(diff_dbt_snapshots(&r.base, &r.head))
        })
    })
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_dbt_impact(ptr: *const u8, len: usize) -> i32 {
    run_single_json_with_limit(ptr, len, MAX_WASM_DBT_INPUT_BYTES, |s| {
        dispatch_adapter_with_limit::<DbtImpactRequest, _, _>(
            s,
            MAX_WASM_DBT_INPUT_BYTES,
            impact_dbt_node,
        )
    })
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_dbt_seal(ptr: *const u8, len: usize) -> i32 {
    run_single_json_with_limit(ptr, len, MAX_WASM_DBT_INPUT_BYTES, |s| {
        dispatch_adapter_with_limit::<DbtProjectSnapshot, _, _>(
            s,
            MAX_WASM_DBT_INPUT_BYTES,
            seal_dbt_snapshot,
        )
    })
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_omop_profile(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, |s| {
        dispatch_adapter_bounded::<OmopProfileRequest, _, _>(s, profile_omop_lineage)
    })
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_mapping_impact(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, |s| {
        dispatch_adapter_bounded::<MappingImpactRequest, _, _>(s, analyze_mapping_impact)
    })
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_robot_impact(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, |s| {
        dispatch_adapter_bounded::<RobotImpactQuery, _, _>(s, query_robot_impact)
    })
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_interop_verify(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, |s| {
        dispatch_adapter_bounded::<EntitlementVerifyRequest, _, _>(s, verify_local_entitlement)
    })
}

/// # Safety
/// Pointers must address valid byte slices in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_impact_downstream(
    edges_ptr: *const u8,
    edges_len: usize,
    tbl_ptr: *const u8,
    tbl_len: usize,
    col_ptr: *const u8,
    col_len: usize,
) -> i32 {
    if edges_len > MAX_WASM_INPUT_BYTES {
        set_last_result(b"WASM_INPUT_TOO_LARGE: edges_json exceeds 1 MiB limit".to_vec());
        return 1;
    }
    let res = (|| {
        let edges = read_utf8(edges_ptr, edges_len)?;
        let tbl = read_utf8(tbl_ptr, tbl_len)?;
        let col = read_utf8(col_ptr, col_len)?;
        compute_impact_downstream_bounded(edges, tbl, col)
    })();
    match res {
        Ok(json) => {
            set_last_result(json.into_bytes());
            0
        }
        Err(err) => {
            set_last_result(err.into_bytes());
            1
        }
    }
}

/// # Safety
/// Pointers must address valid byte slices in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn lk_wasm_impact_downstream(
    edges_ptr: *const u8,
    edges_len: usize,
    tbl_ptr: *const u8,
    tbl_len: usize,
    col_ptr: *const u8,
    col_len: usize,
) -> i32 {
    sw_wasm_impact_downstream(edges_ptr, edges_len, tbl_ptr, tbl_len, col_ptr, col_len)
}

/// # Safety
/// Pointers must address valid byte slices in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_impact_upstream(
    edges_ptr: *const u8,
    edges_len: usize,
    tbl_ptr: *const u8,
    tbl_len: usize,
    col_ptr: *const u8,
    col_len: usize,
) -> i32 {
    if edges_len > MAX_WASM_INPUT_BYTES {
        set_last_result(b"WASM_INPUT_TOO_LARGE: edges_json exceeds 1 MiB limit".to_vec());
        return 1;
    }
    let res = (|| {
        let edges = read_utf8(edges_ptr, edges_len)?;
        let tbl = read_utf8(tbl_ptr, tbl_len)?;
        let col = read_utf8(col_ptr, col_len)?;
        compute_impact_upstream_bounded(edges, tbl, col)
    })();
    match res {
        Ok(json) => {
            set_last_result(json.into_bytes());
            0
        }
        Err(err) => {
            set_last_result(err.into_bytes());
            1
        }
    }
}

/// # Safety
/// Pointers must address valid byte slices in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn lk_wasm_impact_upstream(
    edges_ptr: *const u8,
    edges_len: usize,
    tbl_ptr: *const u8,
    tbl_len: usize,
    col_ptr: *const u8,
    col_len: usize,
) -> i32 {
    sw_wasm_impact_upstream(edges_ptr, edges_len, tbl_ptr, tbl_len, col_ptr, col_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_sql_parse_policy_and_bounds() {
        let edges = vec![ColumnEdge {
            source_table: "a.t".into(),
            source_column: "x".into(),
            target_table: "b.t".into(),
            target_column: "y".into(),
            dependency_type: sqlward_ir::DependencyType::Direct,
            relation: "COPY".into(),
            transform_expr: None,
            masking_applied: false,
            source_table_as_written: None,
            target_table_as_written: None,
        }];
        let json = serde_json::to_string(&edges).unwrap();
        let d = compute_graph_digest_bounded(&json).unwrap();
        assert_eq!(d.len(), 64);

        // Full SQL parse inside WASM crate
        let parsed_raw = parse_column_bounded(
            &json!({
                "dialect": "postgres",
                "sql": "INSERT INTO dws.orders (id) SELECT id FROM ods.orders"
            })
            .to_string(),
        )
        .unwrap();
        let parsed: Value = serde_json::from_str(&parsed_raw).unwrap();
        assert_eq!(parsed["status"], "OK");
        assert_eq!(parsed["promoted"], true);
        assert_eq!(
            parsed["statements"][0]["edges"].as_array().unwrap().len(),
            1
        );

        // Policy eval inside WASM crate
        let pol_raw = evaluate_policy_bounded(
            &json!({
                "dialect": "postgres",
                "sql": "DELETE FROM ods.orders",
                "snapshot": {
                    "policyId": "pol-wasm",
                    "policyVersion": "1.0.0",
                    "profile": "read-only",
                    "relations": {"ods.orders": {"kind": "table", "sensitivityLabels": []}}
                }
            })
            .to_string(),
        )
        .unwrap();
        let pol: Value = serde_json::from_str(&pol_raw).unwrap();
        assert_eq!(pol["decision"], "DENY");

        // Oversized input rejected fail-closed
        let huge = "x".repeat(MAX_WASM_INPUT_BYTES + 16);
        let err = compute_graph_digest_bounded(&huge).unwrap_err();
        assert!(err.contains("WASM_INPUT_TOO_LARGE"));
    }
}
