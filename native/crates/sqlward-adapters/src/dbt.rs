//! `dbt-project-analysis/v1`: offline dbt project DAG, SQL-inferred column lineage,
//! and execution observation with strict three-way separation.
//!
//! Conforms strictly to `contracts/dbt-project-analysis.v1.schema.json`.
//! - Fail-closed on non-object or malformed `manifest` / `catalog` / `run_results` / `sources`
//!   (supports both JSON object values and JSON object strings; never silently emits empty nodes).
//! - Validates dbt artifact schema major versions (`manifest` v10–v12, `catalog` v1,
//!   `run_results` v4–v6, `sources` v3) when `metadata.dbt_schema_version` is present.
//! - Supports `parent_map` fallback, ephemeral model CTE (`__dbt__cte__<name>`) resolution,
//!   explicit `UNSUPPORTED_RESOURCE` recording, and batched SQL inference (`model_ids`).

use crate::{canonical_sha256, hex_lower, ADAPTERS_VERSION};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlward_adapter_polyglot::{analyze_sql_with_options, AnalyzeOptions, CatalogMap};
use sqlward_binding::{fold_ident, identifier_policy, normalize_dialect};
use sqlward_ir::IR_SCHEMA_VERSION;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const DBT_CONTRACT_VERSION: &str = "dbt-project-analysis/v1";
const OBSERVED_DISCLAIMER: &str = "Observation-only execution and freshness metadata. Never promoted into lineage edges or completeness claims.";
const CTE_PREFIX: &str = "__dbt__cte__";

const SUPPORTED_RESOURCE_TYPES: [&str; 6] =
    ["source", "model", "seed", "snapshot", "test", "exposure"];

const KNOWN_MANIFEST_KEYS: [&str; 16] = [
    "metadata",
    "nodes",
    "sources",
    "macros",
    "docs",
    "exposures",
    "metrics",
    "groups",
    "selectors",
    "disabled",
    "parent_map",
    "child_map",
    "group_map",
    "saved_queries",
    "semantic_models",
    "unit_tests",
];

const KNOWN_CATALOG_KEYS: [&str; 4] = ["metadata", "nodes", "sources", "errors"];
const KNOWN_RUN_RESULTS_KEYS: [&str; 4] = ["metadata", "results", "elapsed_time", "args"];
const KNOWN_SOURCES_KEYS: [&str; 3] = ["metadata", "results", "elapsed_time"];

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ArtifactProvenanceOverride {
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default, alias = "sizeBytes")]
    pub size_bytes: Option<usize>,
    #[serde(default, alias = "ignoredAdditiveFields")]
    pub ignored_additive_fields: Option<usize>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DbtArtifactOverrides {
    #[serde(default)]
    pub manifest: Option<ArtifactProvenanceOverride>,
    #[serde(default)]
    pub catalog: Option<ArtifactProvenanceOverride>,
    #[serde(default, alias = "runResults")]
    pub run_results: Option<ArtifactProvenanceOverride>,
    #[serde(default)]
    pub sources: Option<ArtifactProvenanceOverride>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DbtProjectAnalysisRequest {
    pub manifest: Value,
    #[serde(default)]
    pub catalog: Option<Value>,
    #[serde(default, alias = "runResults")]
    pub run_results: Option<Value>,
    #[serde(default)]
    pub sources: Option<Value>,
    #[serde(default)]
    pub dialect: Option<String>,
    #[serde(default = "default_true", alias = "analyzeSql")]
    pub analyze_sql: bool,
    #[serde(default, alias = "projectId")]
    pub project_id: Option<String>,
    #[serde(default)]
    pub revision: Option<String>,
    #[serde(default, alias = "targetId")]
    pub target_id: Option<String>,
    /// Optional subset of model `unique_id`s to run SQL inference for (enables batched inference).
    #[serde(default, alias = "modelIds")]
    pub model_ids: Option<Vec<String>>,
    /// Optional original artifact provenance (used when inputs were losslessly slimmed or batched).
    #[serde(default, alias = "artifactOverrides")]
    pub artifact_overrides: Option<DbtArtifactOverrides>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactProvenance {
    pub artifact_type: String,
    pub present: bool,
    pub schema_uri: Option<String>,
    pub schema_major_version: Option<u32>,
    pub sha256: Option<String>,
    pub size_bytes: usize,
    pub dbt_version: Option<String>,
    pub invocation_id: Option<String>,
    pub generated_at: Option<String>,
    pub project_id: Option<String>,
    pub target_id: Option<String>,
    pub ignored_additive_fields: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotingPolicy {
    pub database: bool,
    pub schema: bool,
    pub identifier: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelationIdentity {
    pub database: Option<String>,
    pub schema: Option<String>,
    pub identifier: Option<String>,
    pub quoting: QuotingPolicy,
    pub case_policy: String,
    pub qualified_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbtNode {
    pub unique_id: String,
    pub resource_type: String,
    pub original_resource_type: String,
    pub supported: bool,
    pub name: Option<String>,
    pub alias: Option<String>,
    pub version: Option<Value>,
    pub latest_version: Option<Value>,
    pub materialization: Option<String>,
    pub relation: Option<RelationIdentity>,
    pub depends_on: Vec<String>,
    pub source_location: Option<String>,
    pub compiled_sql_sha256: Option<String>,
    pub ephemeral_resolution: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DbtDeclaredEdge {
    pub namespace: String,
    pub from_node: String,
    pub to_node: String,
    pub relation: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DbtInferredEdge {
    pub namespace: String,
    pub from_node: Option<String>,
    pub from_relation: Option<String>,
    pub from_column: Option<String>,
    pub to_node: String,
    pub to_relation: Option<String>,
    pub to_column: String,
    pub relation: String,
    pub detail: Option<String>,
    pub reason: Option<String>,
    pub masking_applied: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbtEdgesBlock {
    pub declared: Vec<DbtDeclaredEdge>,
    pub inferred: Vec<DbtInferredEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbtObservedRun {
    pub status: String,
    pub execution_time_seconds: Option<f64>,
    pub observation_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbtObservedFreshness {
    pub status: String,
    pub max_loaded_at: Option<String>,
    pub snapshotted_at: Option<String>,
    pub observation_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbtObservedBlock {
    pub observation_only: bool,
    pub disclaimer: String,
    pub run_results: BTreeMap<String, DbtObservedRun>,
    pub source_freshness: BTreeMap<String, DbtObservedFreshness>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbtScopeCompleteness {
    pub scope_id: String,
    pub level: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbtCompletenessBlock {
    pub overall: String,
    pub declared_catalog_completeness: String,
    pub catalog_present: bool,
    pub catalog_freshness: String,
    pub requires_caller_acceptance: bool,
    pub capability_gaps: Vec<String>,
    pub scopes: Vec<DbtScopeCompleteness>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DbtDiagnostic {
    pub code: String,
    pub severity: String,
    pub message: String,
    pub scope_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbtProjectSnapshot {
    pub contract_version: String,
    pub operation: String,
    pub status: String,
    pub snapshot_id: String,
    pub artifacts: Vec<ArtifactProvenance>,
    pub project_id: String,
    pub revision: String,
    pub target_id: String,
    pub dialect: String,
    pub identifier_policy: String,
    pub nodes: Vec<DbtNode>,
    pub edges: DbtEdgesBlock,
    pub observed: DbtObservedBlock,
    pub completeness: DbtCompletenessBlock,
    pub diagnostics: Vec<DbtDiagnostic>,
    pub evidence_id: String,
    pub adapter_version: String,
    pub ir_version: String,
    pub engine_version: String,
    pub protected_decision_allowed: bool,
    pub unsupported_resource_counts: BTreeMap<String, usize>,
    pub ignored_additive_field_count: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DbtDiffRequest {
    pub base: DbtProjectSnapshot,
    pub head: DbtProjectSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModifiedDbtNode {
    pub unique_id: String,
    pub before_sha256: String,
    pub after_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbtSnapshotDiff {
    #[serde(default)]
    pub modified_nodes: Vec<ModifiedDbtNode>,
    pub contract_version: String,
    pub operation: String,
    pub base_snapshot_id: String,
    pub head_snapshot_id: String,
    pub added_nodes: Vec<String>,
    pub removed_nodes: Vec<String>,
    pub added_declared_edges: Vec<DbtDeclaredEdge>,
    pub removed_declared_edges: Vec<DbtDeclaredEdge>,
    pub added_inferred_edges: Vec<DbtInferredEdge>,
    pub removed_inferred_edges: Vec<DbtInferredEdge>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DbtImpactRequest {
    pub snapshot: DbtProjectSnapshot,
    #[serde(alias = "originNode")]
    pub origin_node: String,
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default, alias = "maxHops")]
    pub max_hops: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbtImpactResult {
    pub contract_version: String,
    pub operation: String,
    pub origin_node: String,
    pub direction: String,
    pub impacted_nodes: Vec<String>,
    pub depth_by_node: BTreeMap<String, usize>,
    pub impacted_inferred_columns: Vec<String>,
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex_lower(&h.finalize())
}

/// Normalize an artifact input that may be a JSON object or a JSON string encoding an object.
/// Fails closed if the value is null, non-object, or malformed JSON.
fn normalize_artifact_object(
    value: &Value,
    field: &str,
) -> Result<(serde_json::Map<String, Value>, usize, String), String> {
    match value {
        Value::Object(map) => {
            let raw = serde_json::to_vec(value).map_err(|e| format!("serialize {field}: {e}"))?;
            let size = raw.len();
            let sha = sha256_bytes(&raw);
            Ok((map.clone(), size, sha))
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err(format!("INVALID_ARTIFACT_JSON: {field} string is empty"));
            }
            let parsed: Value = serde_json::from_str(trimmed).map_err(|e| {
                format!("INVALID_ARTIFACT_JSON: {field} string is not valid JSON object ({e})")
            })?;
            let Some(map) = parsed.as_object() else {
                return Err(format!(
                    "INVALID_ARTIFACT_JSON: {field} JSON string must decode to an object"
                ));
            };
            let raw = s.as_bytes();
            Ok((map.clone(), raw.len(), sha256_bytes(raw)))
        }
        _ => Err(format!(
            "INVALID_ARTIFACT_JSON: {field} must be a JSON object or JSON object string"
        )),
    }
}

fn parse_schema_major(artifact_type: &str, uri: &str) -> Result<u32, String> {
    let expected_prefix = match artifact_type {
        "manifest" => "https://schemas.getdbt.com/dbt/manifest/v",
        "catalog" => "https://schemas.getdbt.com/dbt/catalog/v",
        "run_results" => "https://schemas.getdbt.com/dbt/run-results/v",
        "sources" => "https://schemas.getdbt.com/dbt/sources/v",
        _ => return Err(format!("unknown artifact type: {artifact_type}")),
    };
    let rest = uri
        .strip_prefix(expected_prefix)
        .and_then(|s| s.strip_suffix(".json"));
    let Some(ver_str) = rest else {
        return Err(format!(
            "UNSUPPORTED_ARTIFACT_SCHEMA_VERSION: unrecognized {artifact_type} schema URI"
        ));
    };
    let major: u32 = ver_str.parse().map_err(|_| {
        format!("UNSUPPORTED_ARTIFACT_SCHEMA_VERSION: invalid {artifact_type} schema version")
    })?;
    let allowed = match artifact_type {
        "manifest" => matches!(major, 10..=12),
        "catalog" => major == 1,
        "run_results" => matches!(major, 4..=6),
        "sources" => major == 3,
        _ => false,
    };
    if !allowed {
        return Err(format!(
            "UNSUPPORTED_ARTIFACT_SCHEMA_VERSION: {artifact_type} schema v{major} is not supported"
        ));
    }
    Ok(major)
}

fn build_provenance(
    artifact_type: &str,
    parsed: Option<&(serde_json::Map<String, Value>, usize, String)>,
    known_keys: &[&str],
    override_prov: Option<&ArtifactProvenanceOverride>,
) -> Result<ArtifactProvenance, String> {
    let Some((map, size_bytes, sha)) = parsed else {
        return Ok(ArtifactProvenance {
            artifact_type: artifact_type.into(),
            present: false,
            schema_uri: None,
            schema_major_version: None,
            sha256: None,
            size_bytes: 0,
            dbt_version: None,
            invocation_id: None,
            generated_at: None,
            project_id: None,
            target_id: None,
            ignored_additive_fields: 0,
        });
    };
    let meta = map.get("metadata").and_then(|v| v.as_object());
    let str_meta = |k: &str| -> Option<String> {
        meta.and_then(|m| m.get(k))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let schema_uri = str_meta("dbt_schema_version");
    let schema_major_version = match &schema_uri {
        Some(uri) => Some(parse_schema_major(artifact_type, uri)?),
        None => None,
    };
    let computed_ignored = map
        .keys()
        .filter(|k| !known_keys.contains(&k.as_str()))
        .count();
    let final_sha = match override_prov.and_then(|o| o.sha256.as_deref()) {
        Some(s) => {
            if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err(format!(
                    "INVALID_PROVENANCE_OVERRIDE: {artifact_type}.sha256 must be 64 lowercase hex chars"
                ));
            }
            s.to_string()
        }
        None => sha.clone(),
    };
    let final_size = override_prov
        .and_then(|o| o.size_bytes)
        .unwrap_or(*size_bytes);
    let final_ignored = override_prov
        .and_then(|o| o.ignored_additive_fields)
        .unwrap_or(computed_ignored);
    Ok(ArtifactProvenance {
        artifact_type: artifact_type.into(),
        present: true,
        schema_uri,
        schema_major_version,
        sha256: Some(final_sha),
        size_bytes: final_size,
        dbt_version: str_meta("dbt_version"),
        invocation_id: str_meta("invocation_id"),
        generated_at: str_meta("generated_at"),
        project_id: str_meta("project_id").or_else(|| str_meta("project_name")),
        target_id: str_meta("target_name").or_else(|| str_meta("adapter_type")),
        ignored_additive_fields: final_ignored,
    })
}

fn opt_nonempty_str(v: Option<&Value>) -> Option<String> {
    v.and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn sanitize_path_location(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() || s.starts_with('/') || s.contains("..") || s.contains('\\') {
        return None;
    }
    Some(s.to_string())
}

fn fold(name: &str, dialect: &str, quoted: bool) -> String {
    fold_ident(name, dialect, quoted).unwrap_or_else(|_| name.to_ascii_lowercase())
}

fn build_relation_identity(
    entry: &serde_json::Map<String, Value>,
    group: &str,
    resource_type: &str,
    dialect: &str,
    case_policy: &str,
) -> Option<RelationIdentity> {
    if matches!(resource_type, "exposure" | "test" | "UNSUPPORTED_RESOURCE") {
        return None;
    }
    let database = opt_nonempty_str(entry.get("database"));
    let schema = opt_nonempty_str(entry.get("schema"));
    let identifier = if group == "sources" {
        opt_nonempty_str(entry.get("identifier")).or_else(|| opt_nonempty_str(entry.get("name")))
    } else {
        opt_nonempty_str(entry.get("alias"))
            .or_else(|| opt_nonempty_str(entry.get("identifier")))
            .or_else(|| opt_nonempty_str(entry.get("name")))
    };
    let quoting_obj = entry.get("quoting").and_then(|v| v.as_object());
    let quoting = QuotingPolicy {
        database: quoting_obj
            .and_then(|q| q.get("database"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        schema: quoting_obj
            .and_then(|q| q.get("schema"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        identifier: quoting_obj
            .and_then(|q| q.get("identifier"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    };
    let ident_name = identifier.as_deref()?;
    let fold_part = |part: &str, is_quoted: bool| fold(part, dialect, is_quoted);
    let mut parts = Vec::new();
    if let Some(db) = database.as_deref() {
        parts.push(fold_part(db, quoting.database));
    }
    if let Some(sc) = schema.as_deref() {
        parts.push(fold_part(sc, quoting.schema));
    }
    parts.push(fold_part(ident_name, quoting.identifier));
    let qualified_name = Some(parts.join("."));
    Some(RelationIdentity {
        database,
        schema,
        identifier,
        quoting,
        case_policy: case_policy.into(),
        qualified_name,
    })
}

fn short_relation_key(rel: &RelationIdentity, dialect: &str) -> Option<String> {
    let ident = rel.identifier.as_deref()?;
    let ident_f = fold(ident, dialect, rel.quoting.identifier);
    match rel.schema.as_deref() {
        Some(sc) => Some(format!(
            "{}.{}",
            fold(sc, dialect, rel.quoting.schema),
            ident_f
        )),
        None => Some(ident_f),
    }
}

fn extract_catalog_map(
    catalog: Option<&serde_json::Map<String, Value>>,
    dialect: &str,
) -> CatalogMap {
    let mut out = CatalogMap::new();
    let Some(cat) = catalog else {
        return out;
    };
    for group in ["nodes", "sources"] {
        if let Some(obj) = cat.get(group).and_then(|v| v.as_object()) {
            for (_uid, entry) in obj {
                let Some(meta) = entry.get("metadata").and_then(|v| v.as_object()) else {
                    continue;
                };
                let db = opt_nonempty_str(meta.get("database"));
                let schema = opt_nonempty_str(meta.get("schema"));
                let name = opt_nonempty_str(meta.get("name"));
                let Some(name) = name else {
                    continue;
                };
                let Some(cols_obj) = entry.get("columns").and_then(|v| v.as_object()) else {
                    continue;
                };
                let mut cols: Vec<String> =
                    cols_obj.keys().map(|c| fold(c, dialect, false)).collect();
                cols.sort();
                cols.dedup();
                let short_key = match &schema {
                    Some(sc) => format!(
                        "{}.{}",
                        fold(sc, dialect, false),
                        fold(&name, dialect, false)
                    ),
                    None => fold(&name, dialect, false),
                };
                out.insert(short_key.clone(), cols.clone());
                if let (Some(d), Some(sc)) = (&db, &schema) {
                    let full_key = format!(
                        "{}.{}.{}",
                        fold(d, dialect, false),
                        fold(sc, dialect, false),
                        fold(&name, dialect, false)
                    );
                    out.insert(full_key, cols);
                }
            }
        }
    }
    out
}

pub fn analyze_dbt_project(req: &DbtProjectAnalysisRequest) -> Result<DbtProjectSnapshot, String> {
    let manifest_parsed = normalize_artifact_object(&req.manifest, "manifest")?;
    let catalog_parsed = match req.catalog.as_ref() {
        Some(v) if !v.is_null() => Some(normalize_artifact_object(v, "catalog")?),
        _ => None,
    };
    let run_results_parsed = match req.run_results.as_ref() {
        Some(v) if !v.is_null() => Some(normalize_artifact_object(v, "run_results")?),
        _ => None,
    };
    let sources_parsed = match req.sources.as_ref() {
        Some(v) if !v.is_null() => Some(normalize_artifact_object(v, "sources")?),
        _ => None,
    };

    // Build ordered provenance records (catalog, manifest, run_results, sources)
    let ov = req.artifact_overrides.as_ref();
    let prov_catalog = build_provenance(
        "catalog",
        catalog_parsed.as_ref(),
        &KNOWN_CATALOG_KEYS,
        ov.and_then(|o| o.catalog.as_ref()),
    )?;
    let prov_manifest = build_provenance(
        "manifest",
        Some(&manifest_parsed),
        &KNOWN_MANIFEST_KEYS,
        ov.and_then(|o| o.manifest.as_ref()),
    )?;
    let prov_run_results = build_provenance(
        "run_results",
        run_results_parsed.as_ref(),
        &KNOWN_RUN_RESULTS_KEYS,
        ov.and_then(|o| o.run_results.as_ref()),
    )?;
    let prov_sources = build_provenance(
        "sources",
        sources_parsed.as_ref(),
        &KNOWN_SOURCES_KEYS,
        ov.and_then(|o| o.sources.as_ref()),
    )?;

    let ignored_additive_field_count = prov_catalog.ignored_additive_fields
        + prov_manifest.ignored_additive_fields
        + prov_run_results.ignored_additive_fields
        + prov_sources.ignored_additive_fields;

    let manifest_map = &manifest_parsed.0;
    let adapter_type = req
        .dialect
        .as_deref()
        .or_else(|| {
            manifest_map
                .get("metadata")
                .and_then(|m| m.get("adapter_type"))
                .and_then(|v| v.as_str())
        })
        .unwrap_or("postgres");
    let norm_dialect = normalize_dialect(adapter_type).unwrap_or("postgres");
    let id_policy = identifier_policy(norm_dialect).unwrap_or("unknown");

    let project_id = req
        .project_id
        .clone()
        .or_else(|| prov_manifest.project_id.clone())
        .unwrap_or_else(|| "unknown".into());
    let revision = req
        .revision
        .clone()
        .or_else(|| prov_manifest.invocation_id.clone())
        .unwrap_or_else(|| "local".into());
    let target_id = req
        .target_id
        .clone()
        .or_else(|| prov_manifest.target_id.clone())
        .unwrap_or_else(|| norm_dialect.into());

    let mut nodes_by_id: BTreeMap<String, DbtNode> = BTreeMap::new();
    let mut blocked_ids: BTreeSet<String> = BTreeSet::new();
    let mut diagnostics: Vec<DbtDiagnostic> = Vec::new();
    let mut unsupported_resource_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut model_sql: Vec<(String, String, String, Vec<String>)> = Vec::new();
    let mut ephemeral_by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut physical_rel_index: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for group in [
        "nodes",
        "sources",
        "exposures",
        "metrics",
        "seeds",
        "snapshots",
        "semantic_models",
        "saved_queries",
        "unit_tests",
    ] {
        let Some(raw_group) = manifest_map.get(group) else {
            continue;
        };
        if raw_group.is_null() {
            continue;
        }
        let Some(entries) = raw_group.as_object() else {
            diagnostics.push(DbtDiagnostic {
                code: "MALFORMED_MANIFEST_GROUP".into(),
                severity: "ERROR".into(),
                message: format!("manifest group {group} is not a JSON object"),
                scope_id: Some(group.into()),
            });
            continue;
        };
        for (uid, val) in entries {
            let Some(entry) = val.as_object() else {
                diagnostics.push(DbtDiagnostic {
                    code: "MALFORMED_MANIFEST_NODE".into(),
                    severity: "ERROR".into(),
                    message: "manifest node entry is not a JSON object".into(),
                    scope_id: Some(uid.clone()),
                });
                continue;
            };
            if nodes_by_id.contains_key(uid) || blocked_ids.contains(uid) {
                nodes_by_id.remove(uid);
                blocked_ids.insert(uid.clone());
                diagnostics.push(DbtDiagnostic {
                    code: "DUPLICATE_UNIQUE_ID".into(),
                    severity: "ERROR".into(),
                    message: "duplicate unique_id across manifest groups".into(),
                    scope_id: Some(uid.clone()),
                });
                continue;
            }
            let raw_rtype = opt_nonempty_str(entry.get("resource_type")).unwrap_or_else(|| {
                match group {
                    "sources" => "source",
                    "exposures" => "exposure",
                    "metrics" => "metric",
                    "seeds" => "seed",
                    "snapshots" => "snapshot",
                    "semantic_models" => "semantic_model",
                    "saved_queries" => "saved_query",
                    "unit_tests" => "unit_test",
                    _ => "unknown",
                }
                .into()
            });
            let supported = SUPPORTED_RESOURCE_TYPES.contains(&raw_rtype.as_str());
            let resource_type = if supported {
                raw_rtype.clone()
            } else {
                *unsupported_resource_counts
                    .entry(raw_rtype.clone())
                    .or_insert(0) += 1;
                diagnostics.push(DbtDiagnostic {
                    code: "UNSUPPORTED_RESOURCE".into(),
                    severity: "INFO".into(),
                    message: format!("unsupported dbt resource type: {raw_rtype}"),
                    scope_id: Some(uid.clone()),
                });
                "UNSUPPORTED_RESOURCE".into()
            };

            let name = opt_nonempty_str(entry.get("name"));
            let alias = opt_nonempty_str(entry.get("alias"));
            let materialization = entry
                .get("config")
                .and_then(|c| c.get("materialized"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let is_ephemeral =
                resource_type == "model" && materialization.as_deref() == Some("ephemeral");
            let relation = if is_ephemeral {
                None
            } else {
                build_relation_identity(entry, group, &resource_type, norm_dialect, id_policy)
            };

            let mut depends_on: Vec<String> = entry
                .get("depends_on")
                .and_then(|d| d.get("nodes"))
                .and_then(|n| n.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|d| d.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            depends_on.sort();
            depends_on.dedup();

            let raw_sql = opt_nonempty_str(entry.get("compiled_code"))
                .or_else(|| opt_nonempty_str(entry.get("compiled_sql")));
            let compiled_sql_sha256 = raw_sql.as_deref().map(|s| sha256_bytes(s.as_bytes()));

            let ephemeral_resolution = if is_ephemeral {
                Some("EPHEMERAL_NODE".into())
            } else {
                Some("NOT_APPLICABLE".into())
            };

            if is_ephemeral {
                if let Some(n) = &name {
                    ephemeral_by_name
                        .entry(fold(n, norm_dialect, false))
                        .or_default()
                        .push(uid.clone());
                }
            } else if supported {
                if let Some(rel) = &relation {
                    if let Some(qn) = &rel.qualified_name {
                        physical_rel_index
                            .entry(qn.clone())
                            .or_default()
                            .push(uid.clone());
                    }
                    if let Some(sk) = short_relation_key(rel, norm_dialect) {
                        physical_rel_index.entry(sk).or_default().push(uid.clone());
                    }
                }
            }

            if req.analyze_sql && resource_type == "model" && !is_ephemeral {
                if let Some(sql) = raw_sql {
                    let target_rel = relation
                        .as_ref()
                        .and_then(|r| short_relation_key(r, norm_dialect))
                        .or_else(|| relation.as_ref().and_then(|r| r.qualified_name.clone()))
                        .unwrap_or_else(|| uid.clone());
                    model_sql.push((uid.clone(), target_rel, sql, depends_on.clone()));
                }
            }

            nodes_by_id.insert(
                uid.clone(),
                DbtNode {
                    unique_id: uid.clone(),
                    resource_type,
                    original_resource_type: raw_rtype,
                    supported,
                    name,
                    alias,
                    version: entry.get("version").cloned().filter(|v| !v.is_null()),
                    latest_version: entry
                        .get("latest_version")
                        .cloned()
                        .filter(|v| !v.is_null()),
                    materialization,
                    relation,
                    depends_on,
                    source_location: sanitize_path_location(
                        entry.get("original_file_path").and_then(|v| v.as_str()),
                    ),
                    compiled_sql_sha256,
                    ephemeral_resolution,
                },
            );
        }
    }

    // 1. Declared DAG edges (`depends_on` + `parent_map` fallback; strict validation)
    let mut declared_map: BTreeMap<(String, String), DbtDeclaredEdge> = BTreeMap::new();
    for (uid, node) in &nodes_by_id {
        if !node.supported {
            continue;
        }
        for dep in &node.depends_on {
            if dep == uid {
                diagnostics.push(DbtDiagnostic {
                    code: "SELF_DEPENDENCY".into(),
                    severity: "INCONCLUSIVE".into(),
                    message: "self-dependency ignored; not emitted as declared edge".into(),
                    scope_id: Some(uid.clone()),
                });
                continue;
            }
            if !nodes_by_id.contains_key(dep) {
                diagnostics.push(DbtDiagnostic {
                    code: "UNDEFINED_DEPENDENCY".into(),
                    severity: "INCONCLUSIVE".into(),
                    message: format!("upstream dependency {dep} absent from manifest"),
                    scope_id: Some(uid.clone()),
                });
                continue;
            }
            declared_map
                .entry((dep.clone(), uid.clone()))
                .or_insert_with(|| DbtDeclaredEdge {
                    namespace: "declared".into(),
                    from_node: dep.clone(),
                    to_node: uid.clone(),
                    relation: "DIRECT".into(),
                    reason: "MANIFEST_DEPENDS_ON".into(),
                });
        }
    }
    if let Some(parent_map) = manifest_map.get("parent_map").and_then(|v| v.as_object()) {
        for (target_uid, parents_val) in parent_map {
            let Some(target_node) = nodes_by_id.get(target_uid) else {
                continue;
            };
            if !target_node.supported {
                continue;
            }
            let Some(parents) = parents_val.as_array() else {
                continue;
            };
            for p in parents.iter().filter_map(|v| v.as_str()) {
                if p == target_uid || !nodes_by_id.contains_key(p) {
                    continue;
                }
                if !nodes_by_id.get(p).is_some_and(|n| n.supported) {
                    continue;
                }
                declared_map
                    .entry((p.to_string(), target_uid.clone()))
                    .or_insert_with(|| DbtDeclaredEdge {
                        namespace: "declared".into(),
                        from_node: p.to_string(),
                        to_node: target_uid.clone(),
                        relation: "DIRECT".into(),
                        reason: "MANIFEST_PARENT_MAP".into(),
                    });
            }
        }
    }

    // 2. Inferred SQL column lineage (pure Rust polyglot-sql; optional batch filter via model_ids)
    let catalog_map = extract_catalog_map(catalog_parsed.as_ref().map(|c| &c.0), norm_dialect);
    let batch_filter: Option<BTreeSet<String>> = req
        .model_ids
        .as_ref()
        .map(|ids| ids.iter().cloned().collect());
    let mut inferred_set: BTreeSet<DbtInferredEdge> = BTreeSet::new();
    let mut scopes: Vec<DbtScopeCompleteness> = Vec::new();
    let mut any_sql_inconclusive = false;
    let mut resolved_cte_models: BTreeSet<String> = BTreeSet::new();

    for (uid, target_rel, sql, model_deps) in model_sql {
        if let Some(filter) = &batch_filter {
            if !filter.contains(&uid) {
                continue;
            }
        }
        let dep_set: BTreeSet<&str> = model_deps.iter().map(String::as_str).collect();
        let trimmed_upper = sql.trim_start().to_ascii_uppercase();
        let wrapped = if trimmed_upper.starts_with("SELECT") || trimmed_upper.starts_with("WITH") {
            format!("CREATE VIEW {target_rel} AS {sql}")
        } else {
            sql
        };
        let opts = AnalyzeOptions {
            catalog: if catalog_map.is_empty() {
                None
            } else {
                Some(&catalog_map)
            },
            default_schema: None,
            case_sensitive_relations: None,
        };
        match analyze_sql_with_options(&wrapped, norm_dialect, opts) {
            Ok(res) => {
                let has_inconclusive_note = res.notes.iter().any(|n| {
                    n.contains("INCONCLUSIVE")
                        || n.contains("UNSUPPORTED")
                        || n.contains("UNRESOLVED_COLUMN")
                        || n.contains("TARGET_COLUMNS_UNKNOWN")
                        || n.contains("star_without_")
                });
                if has_inconclusive_note {
                    any_sql_inconclusive = true;
                    scopes.push(DbtScopeCompleteness {
                        scope_id: uid.clone(),
                        level: "inconclusive".into(),
                        reason: res.notes.first().cloned(),
                    });
                } else {
                    scopes.push(DbtScopeCompleteness {
                        scope_id: uid.clone(),
                        level: if catalog_parsed.is_some() {
                            "complete".into()
                        } else {
                            "partial".into()
                        },
                        reason: if catalog_parsed.is_some() {
                            None
                        } else {
                            Some("CATALOG_ABSENT".into())
                        },
                    });
                }
                for edge in res.edges {
                    let dep_kind = match edge.dependency_type {
                        sqlward_ir::DependencyType::Direct => "DIRECT",
                        sqlward_ir::DependencyType::Indirect => "INDIRECT",
                        sqlward_ir::DependencyType::Unknown => "UNKNOWN",
                    };
                    let (from_node, reason) = resolve_source_node(
                        &edge.source_table,
                        norm_dialect,
                        &dep_set,
                        &ephemeral_by_name,
                        &physical_rel_index,
                    );
                    if reason.as_deref() == Some("RESOLVED_VIA_EPHEMERAL_CTE") {
                        resolved_cte_models.insert(uid.clone());
                    }
                    inferred_set.insert(DbtInferredEdge {
                        namespace: "inferred".into(),
                        from_node,
                        from_relation: if edge.source_table.is_empty() {
                            None
                        } else {
                            Some(edge.source_table)
                        },
                        from_column: if edge.source_column.is_empty() {
                            None
                        } else {
                            Some(edge.source_column)
                        },
                        to_node: uid.clone(),
                        to_relation: if edge.target_table.is_empty() {
                            None
                        } else {
                            Some(edge.target_table)
                        },
                        to_column: edge.target_column,
                        relation: dep_kind.into(),
                        detail: Some(edge.relation),
                        reason,
                        masking_applied: edge.masking_applied,
                    });
                }
            }
            Err(_) => {
                any_sql_inconclusive = true;
                diagnostics.push(DbtDiagnostic {
                    code: "MODEL_SQL_INCONCLUSIVE".into(),
                    severity: "INCONCLUSIVE".into(),
                    message: "model SQL could not be statically resolved".into(),
                    scope_id: Some(uid.clone()),
                });
                scopes.push(DbtScopeCompleteness {
                    scope_id: uid,
                    level: "inconclusive".into(),
                    reason: Some("MODEL_SQL_INCONCLUSIVE".into()),
                });
            }
        }
    }

    for uid in resolved_cte_models {
        if let Some(n) = nodes_by_id.get_mut(&uid) {
            n.ephemeral_resolution = Some("RESOLVED_VIA_CTE".into());
        }
    }

    // 3. Observed execution & freshness (strictly separated; never leaks messages/logs)
    let mut observed_runs: BTreeMap<String, DbtObservedRun> = BTreeMap::new();
    if let Some((rr_map, _, _)) = &run_results_parsed {
        if let Some(results) = rr_map.get("results").and_then(|v| v.as_array()) {
            for r in results {
                let Some(uid) = r.get("unique_id").and_then(|v| v.as_str()) else {
                    continue;
                };
                if !nodes_by_id.contains_key(uid) {
                    diagnostics.push(DbtDiagnostic {
                        code: "UNKNOWN_OBSERVED_NODE".into(),
                        severity: "INFO".into(),
                        message: "run_results node absent from manifest".into(),
                        scope_id: Some(uid.into()),
                    });
                    continue;
                }
                observed_runs.insert(
                    uid.into(),
                    DbtObservedRun {
                        status: r
                            .get("status")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown")
                            .into(),
                        execution_time_seconds: r.get("execution_time").and_then(|v| v.as_f64()),
                        observation_only: true,
                    },
                );
            }
        }
    }

    let mut observed_freshness: BTreeMap<String, DbtObservedFreshness> = BTreeMap::new();
    if let Some((src_map, _, _)) = &sources_parsed {
        if let Some(results) = src_map.get("results").and_then(|v| v.as_array()) {
            for r in results {
                let Some(uid) = r.get("unique_id").and_then(|v| v.as_str()) else {
                    continue;
                };
                observed_freshness.insert(
                    uid.into(),
                    DbtObservedFreshness {
                        status: r
                            .get("status")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown")
                            .into(),
                        max_loaded_at: opt_nonempty_str(r.get("max_loaded_at")),
                        snapshotted_at: opt_nonempty_str(r.get("snapshotted_at")),
                        observation_only: true,
                    },
                );
            }
        }
    }

    let catalog_freshness = if !prov_catalog.present {
        "ABSENT".to_string()
    } else if prov_catalog.invocation_id.is_some()
        && prov_catalog.invocation_id == prov_manifest.invocation_id
    {
        "SAME_INVOCATION".to_string()
    } else if prov_catalog.invocation_id.is_some() && prov_manifest.invocation_id.is_some() {
        "DIFFERENT_INVOCATION".to_string()
    } else {
        "UNKNOWN".to_string()
    };

    let has_errors = diagnostics.iter().any(|d| d.severity == "ERROR");
    let has_inconclusive =
        any_sql_inconclusive || diagnostics.iter().any(|d| d.severity == "INCONCLUSIVE");
    let status = if has_errors {
        "ERROR"
    } else if has_inconclusive {
        "INCONCLUSIVE"
    } else {
        "OK"
    };

    let mut capability_gaps = Vec::new();
    if !prov_catalog.present {
        capability_gaps.push("CATALOG_ABSENT".into());
    }
    if !req.analyze_sql {
        capability_gaps.push("SQL_ANALYSIS_DISABLED".into());
    }
    if batch_filter.is_some() {
        capability_gaps.push("BATCHED_MODEL_SUBSET".into());
    }
    let overall = if has_inconclusive {
        "inconclusive"
    } else if prov_catalog.present && req.analyze_sql && batch_filter.is_none() {
        "complete"
    } else {
        "partial"
    };

    scopes.sort_by(|a, b| a.scope_id.cmp(&b.scope_id));
    diagnostics.sort();
    diagnostics.dedup();

    let artifacts = vec![prov_catalog, prov_manifest, prov_run_results, prov_sources];
    let nodes: Vec<DbtNode> = nodes_by_id.into_values().collect();
    let edges = DbtEdgesBlock {
        declared: declared_map.into_values().collect(),
        inferred: inferred_set.into_iter().collect(),
    };
    let observed = DbtObservedBlock {
        observation_only: true,
        disclaimer: OBSERVED_DISCLAIMER.into(),
        run_results: observed_runs,
        source_freshness: observed_freshness,
    };
    let completeness = DbtCompletenessBlock {
        overall: overall.into(),
        declared_catalog_completeness: if artifacts[0].present {
            "complete".into()
        } else {
            "unknown".into()
        },
        catalog_present: artifacts[0].present,
        catalog_freshness,
        requires_caller_acceptance: has_inconclusive || !artifacts[0].present,
        capability_gaps,
        scopes,
    };

    let snapshot_hash = canonical_sha256(&(&nodes, &edges, &observed))?;
    let evidence_hash = canonical_sha256(&(
        &artifacts,
        &snapshot_hash,
        &completeness,
        &diagnostics,
        ADAPTERS_VERSION,
    ))?;
    let protected_decision_allowed = !has_errors && !has_inconclusive && artifacts[0].present;

    Ok(DbtProjectSnapshot {
        contract_version: DBT_CONTRACT_VERSION.into(),
        operation: "analyze".into(),
        status: status.into(),
        snapshot_id: format!("sha256:{snapshot_hash}"),
        artifacts,
        project_id,
        revision,
        target_id,
        dialect: norm_dialect.into(),
        identifier_policy: id_policy.into(),
        nodes,
        edges,
        observed,
        completeness,
        diagnostics,
        evidence_id: format!("sha256:{evidence_hash}"),
        adapter_version: ADAPTERS_VERSION.into(),
        ir_version: IR_SCHEMA_VERSION.into(),
        engine_version: ADAPTERS_VERSION.into(),
        protected_decision_allowed,
        unsupported_resource_counts,
        ignored_additive_field_count,
    })
}

fn resolve_source_node(
    source_table: &str,
    dialect: &str,
    dep_set: &BTreeSet<&str>,
    ephemeral_by_name: &BTreeMap<String, Vec<String>>,
    physical_rel_index: &BTreeMap<String, Vec<String>>,
) -> (Option<String>, Option<String>) {
    if source_table.is_empty() {
        return (None, Some("UNKNOWN_SOURCE_RELATION".into()));
    }
    let folded = source_table
        .split('.')
        .map(|p| fold(p, dialect, false))
        .collect::<Vec<_>>()
        .join(".");
    let last_seg = folded.rsplit('.').next().unwrap_or(&folded);
    if let Some(eph_name) = last_seg.strip_prefix(CTE_PREFIX) {
        if let Some(cands) = ephemeral_by_name.get(eph_name) {
            let matching: Vec<&String> = cands
                .iter()
                .filter(|uid| dep_set.contains(uid.as_str()))
                .collect();
            if matching.len() == 1 {
                return (
                    Some(matching[0].clone()),
                    Some("RESOLVED_VIA_EPHEMERAL_CTE".into()),
                );
            }
        }
        return (None, Some("UNMAPPED_EPHEMERAL_CTE".into()));
    }
    if let Some(cands) = physical_rel_index.get(&folded) {
        if cands.len() == 1 {
            return (
                Some(cands[0].clone()),
                Some("CATALOG_RELATION_MATCH".into()),
            );
        }
        // Prefer candidate explicitly declared in depends_on when multiple share a short name
        let dep_matches: Vec<&String> = cands
            .iter()
            .filter(|uid| dep_set.contains(uid.as_str()))
            .collect();
        if dep_matches.len() == 1 {
            return (
                Some(dep_matches[0].clone()),
                Some("DEPENDS_ON_RELATION_MATCH".into()),
            );
        }
        return (None, Some("AMBIGUOUS_RELATION_MATCH".into()));
    }
    (None, Some("UNMAPPED_PHYSICAL_RELATION".into()))
}

/// Canonically sort and seal a merged `DbtProjectSnapshot` using the exact same
/// Rust serialization and SHA-256 rules as single-shot `analyze_dbt_project`.
pub fn seal_dbt_snapshot(snapshot: &DbtProjectSnapshot) -> Result<DbtProjectSnapshot, String> {
    let mut out = snapshot.clone();
    out.nodes.sort_by(|a, b| a.unique_id.cmp(&b.unique_id));
    out.edges.declared.sort();
    out.edges.declared.dedup();
    out.edges.inferred.sort();
    out.edges.inferred.dedup();
    out.diagnostics.sort();
    out.diagnostics.dedup();
    out.completeness
        .scopes
        .sort_by(|a, b| a.scope_id.cmp(&b.scope_id));

    let has_errors = out.diagnostics.iter().any(|d| d.severity == "ERROR");
    let has_inconclusive = out
        .completeness
        .scopes
        .iter()
        .any(|s| s.level == "inconclusive")
        || out.diagnostics.iter().any(|d| d.severity == "INCONCLUSIVE");
    out.status = if has_errors {
        "ERROR".into()
    } else if has_inconclusive {
        "INCONCLUSIVE".into()
    } else {
        "OK".into()
    };

    let catalog_present = out
        .artifacts
        .first()
        .map(|a| a.present)
        .unwrap_or(out.completeness.catalog_present);
    out.completeness.catalog_present = catalog_present;
    out.completeness.overall = if has_inconclusive {
        "inconclusive".into()
    } else if catalog_present && out.completeness.capability_gaps.is_empty() {
        "complete".into()
    } else {
        "partial".into()
    };
    out.completeness.requires_caller_acceptance = has_inconclusive || !catalog_present;
    out.protected_decision_allowed = !has_errors && !has_inconclusive && catalog_present;
    out.ignored_additive_field_count = out
        .artifacts
        .iter()
        .map(|a| a.ignored_additive_fields)
        .sum();

    let snapshot_hash = canonical_sha256(&(&out.nodes, &out.edges, &out.observed))?;
    let evidence_hash = canonical_sha256(&(
        &out.artifacts,
        &snapshot_hash,
        &out.completeness,
        &out.diagnostics,
        &out.adapter_version,
    ))?;
    out.snapshot_id = format!("sha256:{snapshot_hash}");
    out.evidence_id = format!("sha256:{evidence_hash}");
    Ok(out)
}

pub fn diff_dbt_snapshots(base: &DbtProjectSnapshot, head: &DbtProjectSnapshot) -> DbtSnapshotDiff {
    let base_nodes: BTreeSet<String> = base.nodes.iter().map(|n| n.unique_id.clone()).collect();
    let head_nodes: BTreeSet<String> = head.nodes.iter().map(|n| n.unique_id.clone()).collect();
    let base_decl: BTreeSet<DbtDeclaredEdge> = base.edges.declared.iter().cloned().collect();
    let head_decl: BTreeSet<DbtDeclaredEdge> = head.edges.declared.iter().cloned().collect();
    let base_inf: BTreeSet<DbtInferredEdge> = base.edges.inferred.iter().cloned().collect();
    let head_inf: BTreeSet<DbtInferredEdge> = head.edges.inferred.iter().cloned().collect();

    let previous: BTreeMap<_, _> = base
        .nodes
        .iter()
        .filter_map(|node| Some((&node.unique_id, node.compiled_sql_sha256.as_ref()?)))
        .collect();
    let mut modified_nodes = Vec::new();
    for node in &head.nodes {
        if let (Some(&before), Some(after)) =
            (previous.get(&node.unique_id), &node.compiled_sql_sha256)
        {
            if before != after {
                modified_nodes.push(ModifiedDbtNode {
                    unique_id: node.unique_id.clone(),
                    before_sha256: before.clone(),
                    after_sha256: after.clone(),
                });
            }
        }
    }
    modified_nodes.sort_by(|a, b| a.unique_id.cmp(&b.unique_id));

    DbtSnapshotDiff {
        modified_nodes,
        contract_version: DBT_CONTRACT_VERSION.into(),
        operation: "diff".into(),
        base_snapshot_id: base.snapshot_id.clone(),
        head_snapshot_id: head.snapshot_id.clone(),
        added_nodes: head_nodes.difference(&base_nodes).cloned().collect(),
        removed_nodes: base_nodes.difference(&head_nodes).cloned().collect(),
        added_declared_edges: head_decl.difference(&base_decl).cloned().collect(),
        removed_declared_edges: base_decl.difference(&head_decl).cloned().collect(),
        added_inferred_edges: head_inf.difference(&base_inf).cloned().collect(),
        removed_inferred_edges: base_inf.difference(&head_inf).cloned().collect(),
    }
}

pub fn impact_dbt_node(req: &DbtImpactRequest) -> Result<DbtImpactResult, String> {
    let direction = req
        .direction
        .as_deref()
        .unwrap_or("downstream")
        .to_ascii_lowercase();
    if direction != "downstream" && direction != "upstream" {
        return Err(format!(
            "INVALID_DIRECTION: expected 'downstream' or 'upstream', got '{direction}'"
        ));
    }
    let max_hops = req.max_hops.unwrap_or(64);
    let mut adj: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for e in &req.snapshot.edges.declared {
        if direction == "downstream" {
            adj.entry(e.from_node.as_str())
                .or_default()
                .insert(e.to_node.as_str());
        } else {
            adj.entry(e.to_node.as_str())
                .or_default()
                .insert(e.from_node.as_str());
        }
    }
    for e in &req.snapshot.edges.inferred {
        if let Some(from) = e.from_node.as_deref() {
            if direction == "downstream" {
                adj.entry(from).or_default().insert(e.to_node.as_str());
            } else {
                adj.entry(e.to_node.as_str()).or_default().insert(from);
            }
        }
    }
    let mut depth_by_node: BTreeMap<String, usize> = BTreeMap::new();
    let mut q: VecDeque<(&str, usize)> = VecDeque::new();
    q.push_back((req.origin_node.as_str(), 0));
    while let Some((cur, d)) = q.pop_front() {
        if d >= max_hops {
            continue;
        }
        if let Some(nexts) = adj.get(cur) {
            for &nxt in nexts {
                if !depth_by_node.contains_key(nxt) && nxt != req.origin_node.as_str() {
                    depth_by_node.insert(nxt.to_string(), d + 1);
                    q.push_back((nxt, d + 1));
                }
            }
        }
    }
    let impacted_nodes: Vec<String> = depth_by_node.keys().cloned().collect();
    let impacted_set: BTreeSet<&str> = impacted_nodes.iter().map(String::as_str).collect();
    let mut impacted_cols: BTreeSet<String> = BTreeSet::new();
    for e in &req.snapshot.edges.inferred {
        if impacted_set.contains(e.to_node.as_str())
            || e.from_node.as_deref() == Some(req.origin_node.as_str())
        {
            impacted_cols.insert(format!("{}.{}", e.to_node, e.to_column));
        }
    }
    Ok(DbtImpactResult {
        contract_version: DBT_CONTRACT_VERSION.into(),
        operation: "impact".into(),
        origin_node: req.origin_node.clone(),
        direction,
        impacted_nodes,
        depth_by_node,
        impacted_inferred_columns: impacted_cols.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_manifest() -> Value {
        json!({
            "metadata": {
                "dbt_schema_version": "https://schemas.getdbt.com/dbt/manifest/v12.json",
                "dbt_version": "1.8.0",
                "adapter_type": "postgres",
                "project_id": "proj-alpha",
                "invocation_id": "inv-1"
            },
            "sources": {
                "source.proj.raw.orders": {
                    "unique_id": "source.proj.raw.orders",
                    "resource_type": "source",
                    "name": "orders",
                    "database": "dw",
                    "schema": "raw"
                }
            },
            "nodes": {
                "model.proj.eph_clean": {
                    "unique_id": "model.proj.eph_clean",
                    "resource_type": "model",
                    "name": "eph_clean",
                    "database": "dw",
                    "schema": "stg",
                    "config": {"materialized": "ephemeral"},
                    "depends_on": {"nodes": ["source.proj.raw.orders"]},
                    "compiled_code": "SELECT id, amount FROM raw.orders"
                },
                "model.proj.stg_orders": {
                    "unique_id": "model.proj.stg_orders",
                    "resource_type": "model",
                    "name": "stg_orders",
                    "database": "dw",
                    "schema": "stg",
                    "config": {"materialized": "view"},
                    "depends_on": {"nodes": ["model.proj.eph_clean"]},
                    "compiled_code": "SELECT id, amount FROM __dbt__cte__eph_clean"
                },
                "model.proj.fct_orders": {
                    "unique_id": "model.proj.fct_orders",
                    "resource_type": "model",
                    "name": "fct_orders",
                    "database": "dw",
                    "schema": "dws",
                    "config": {"materialized": "table"},
                    "depends_on": {"nodes": []},
                    "compiled_code": "SELECT id, SUM(amount) AS total_amount FROM stg.stg_orders GROUP BY id"
                }
            },
            "parent_map": {
                "model.proj.fct_orders": ["model.proj.stg_orders"]
            },
            "semantic_models": {
                "semantic_model.proj.orders_sm": {
                    "unique_id": "semantic_model.proj.orders_sm",
                    "resource_type": "semantic_model",
                    "name": "orders_sm"
                }
            }
        })
    }

    #[test]
    fn analyzes_dbt_dag_ephemeral_cte_parent_map_and_string_manifest() {
        let manifest_str = serde_json::to_string(&sample_manifest()).unwrap();
        let req = DbtProjectAnalysisRequest {
            manifest: Value::String(manifest_str),
            catalog: None,
            run_results: Some(json!({
                "results": [{"unique_id": "model.proj.fct_orders", "status": "success", "execution_time": 1.2}]
            })),
            sources: None,
            dialect: None,
            analyze_sql: true,
            project_id: None,
            revision: None,
            target_id: None,
            model_ids: None,
            artifact_overrides: None,
        };
        let snap = analyze_dbt_project(&req).unwrap();
        assert_eq!(snap.contract_version, "dbt-project-analysis/v1");
        assert_eq!(snap.nodes.len(), 5);
        // 2 depends_on edges + 1 parent_map fallback edge
        assert_eq!(snap.edges.declared.len(), 3);
        assert!(snap
            .edges
            .declared
            .iter()
            .any(|e| e.reason == "MANIFEST_PARENT_MAP" && e.to_node == "model.proj.fct_orders"));
        // Ephemeral CTE resolved cleanly to model.proj.eph_clean
        assert!(snap.edges.inferred.iter().any(|e| {
            e.to_node == "model.proj.stg_orders"
                && e.from_node.as_deref() == Some("model.proj.eph_clean")
                && e.reason.as_deref() == Some("RESOLVED_VIA_EPHEMERAL_CTE")
        }));
        assert_eq!(
            snap.unsupported_resource_counts.get("semantic_model"),
            Some(&1)
        );
        assert_eq!(snap.observed.run_results.len(), 1);
        assert!(snap.snapshot_id.starts_with("sha256:"));
        assert!(snap.evidence_id.starts_with("sha256:"));

        let imp = impact_dbt_node(&DbtImpactRequest {
            snapshot: snap.clone(),
            origin_node: "source.proj.raw.orders".into(),
            direction: Some("downstream".into()),
            max_hops: None,
        })
        .unwrap();
        assert_eq!(imp.impacted_nodes.len(), 3);

        // Seal produces exact same snapshot_id & evidence_id even after edge/node permutation
        let mut permuted = snap.clone();
        permuted.nodes.reverse();
        permuted.edges.inferred.reverse();
        permuted.diagnostics.reverse();
        let sealed = seal_dbt_snapshot(&permuted).unwrap();
        assert_eq!(sealed.snapshot_id, snap.snapshot_id);
        assert_eq!(sealed.evidence_id, snap.evidence_id);

        // Batched model subset works
        let mut batched_req = req;
        batched_req.model_ids = Some(vec!["model.proj.fct_orders".into()]);
        let batched = analyze_dbt_project(&batched_req).unwrap();
        assert!(batched
            .edges
            .inferred
            .iter()
            .all(|e| e.to_node == "model.proj.fct_orders"));
    }

    #[test]
    fn rejects_null_non_object_and_unsupported_schema_version_fail_closed() {
        for bad in [
            Value::Null,
            json!([]),
            Value::String("/path/to/manifest.json".into()),
            Value::String("not-json".into()),
        ] {
            let req = DbtProjectAnalysisRequest {
                manifest: bad,
                catalog: None,
                run_results: None,
                sources: None,
                dialect: None,
                analyze_sql: true,
                project_id: None,
                revision: None,
                target_id: None,
                model_ids: None,
                artifact_overrides: None,
            };
            assert!(analyze_dbt_project(&req).is_err());
        }

        let bad_ver = DbtProjectAnalysisRequest {
            manifest: json!({
                "metadata": {
                    "dbt_schema_version": "https://schemas.getdbt.com/dbt/manifest/v99.json"
                },
                "nodes": {}
            }),
            catalog: None,
            run_results: None,
            sources: None,
            dialect: None,
            analyze_sql: false,
            project_id: None,
            revision: None,
            target_id: None,
            model_ids: None,
            artifact_overrides: None,
        };
        let err = analyze_dbt_project(&bad_ver).unwrap_err();
        assert!(err.contains("UNSUPPORTED_ARTIFACT_SCHEMA_VERSION"));
    }
}
