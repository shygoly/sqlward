//! `dbt-project-analysis/v1`: offline dbt project DAG, SQL-inferred column lineage,
//! and execution observation with strict three-way separation.

use crate::canonical_sha256;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlward_adapter_polyglot::{analyze_sql_with_options, AnalyzeOptions, CatalogMap};
use sqlward_binding::normalize_dialect;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const DBT_CONTRACT_VERSION: &str = "dbt-project-analysis/v1";

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DbtProjectAnalysisRequest {
    pub manifest: Value,
    #[serde(default)]
    pub catalog: Option<Value>,
    #[serde(default)]
    pub run_results: Option<Value>,
    #[serde(default)]
    pub sources: Option<Value>,
    #[serde(default)]
    pub dialect: Option<String>,
    #[serde(default = "default_true")]
    pub analyze_sql: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DbtNode {
    pub unique_id: String,
    pub resource_type: String,
    pub name: String,
    pub relation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DbtDeclaredEdge {
    pub source_node: String,
    pub target_node: String,
    pub edge_kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DbtInferredEdge {
    pub source_table: String,
    pub source_column: String,
    pub target_node: String,
    pub target_table: String,
    pub target_column: String,
    pub dependency_type: String,
    pub relation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DbtObservedRun {
    pub unique_id: String,
    pub status: String,
    pub execution_time: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DbtObservedFreshness {
    pub unique_id: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DbtObservedBlock {
    pub run_results: Vec<DbtObservedRun>,
    pub source_freshness: Vec<DbtObservedFreshness>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DbtDiagnostic {
    pub code: String,
    pub severity: String,
    pub node_id: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DbtProjectSnapshot {
    pub contract_version: String,
    pub dialect: String,
    pub nodes: Vec<DbtNode>,
    pub declared_edges: Vec<DbtDeclaredEdge>,
    pub inferred_edges: Vec<DbtInferredEdge>,
    pub observed: DbtObservedBlock,
    pub diagnostics: Vec<DbtDiagnostic>,
    pub snapshot_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DbtSnapshotDiff {
    pub contract_version: String,
    pub base_digest: String,
    pub head_digest: String,
    pub added_nodes: Vec<String>,
    pub removed_nodes: Vec<String>,
    pub added_declared_edges: Vec<DbtDeclaredEdge>,
    pub removed_declared_edges: Vec<DbtDeclaredEdge>,
    pub added_inferred_edges: Vec<DbtInferredEdge>,
    pub removed_inferred_edges: Vec<DbtInferredEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DbtImpactResult {
    pub contract_version: String,
    pub origin_node: String,
    pub impacted_nodes: Vec<String>,
    pub depth_by_node: BTreeMap<String, usize>,
}

fn build_relation_name(node: &Value) -> Option<String> {
    let schema = node.get("schema").and_then(|v| v.as_str()).unwrap_or("");
    let name = node
        .get("alias")
        .or_else(|| node.get("identifier"))
        .or_else(|| node.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if name.is_empty() {
        return None;
    }
    if schema.is_empty() {
        Some(name.to_ascii_lowercase())
    } else {
        Some(format!(
            "{}.{}",
            schema.to_ascii_lowercase(),
            name.to_ascii_lowercase()
        ))
    }
}

fn extract_catalog_map(catalog: Option<&Value>) -> CatalogMap {
    let mut out = CatalogMap::new();
    let Some(cat) = catalog else {
        return out;
    };
    for group in ["nodes", "sources"] {
        if let Some(obj) = cat.get(group).and_then(|v| v.as_object()) {
            for (_uid, entry) in obj {
                let Some(meta) = entry.get("metadata") else {
                    continue;
                };
                let schema = meta.get("schema").and_then(|v| v.as_str()).unwrap_or("");
                let name = meta.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if name.is_empty() {
                    continue;
                }
                let rel = if schema.is_empty() {
                    name.to_ascii_lowercase()
                } else {
                    format!(
                        "{}.{}",
                        schema.to_ascii_lowercase(),
                        name.to_ascii_lowercase()
                    )
                };
                if let Some(cols_obj) = entry.get("columns").and_then(|v| v.as_object()) {
                    let mut cols: Vec<String> =
                        cols_obj.keys().map(|c| c.to_ascii_lowercase()).collect();
                    cols.sort();
                    out.insert(rel, cols);
                }
            }
        }
    }
    out
}

pub fn analyze_dbt_project(req: &DbtProjectAnalysisRequest) -> Result<DbtProjectSnapshot, String> {
    let adapter_type = req
        .dialect
        .as_deref()
        .or_else(|| {
            req.manifest
                .pointer("/metadata/adapter_type")
                .and_then(|v| v.as_str())
        })
        .unwrap_or("postgres");
    let norm_dialect = normalize_dialect(adapter_type).unwrap_or("postgres");

    let mut nodes_by_id: BTreeMap<String, DbtNode> = BTreeMap::new();
    let mut diagnostics = Vec::new();
    let mut raw_deps: Vec<(String, Vec<String>)> = Vec::new();
    let mut model_sql: Vec<(String, String, String)> = Vec::new();

    for group in [
        "nodes",
        "sources",
        "exposures",
        "metrics",
        "seeds",
        "snapshots",
    ] {
        let Some(map) = req.manifest.get(group).and_then(|v| v.as_object()) else {
            continue;
        };
        for (uid, val) in map {
            let rtype = val
                .get("resource_type")
                .and_then(|v| v.as_str())
                .unwrap_or(group)
                .to_string();
            let name = val
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or(uid)
                .to_string();
            let relation = build_relation_name(val);
            if nodes_by_id.contains_key(uid) {
                diagnostics.push(DbtDiagnostic {
                    code: "DUPLICATE_UNIQUE_ID".into(),
                    severity: "ERROR".into(),
                    node_id: Some(uid.clone()),
                    message: "duplicate unique_id across manifest groups".into(),
                });
                continue;
            }
            nodes_by_id.insert(
                uid.clone(),
                DbtNode {
                    unique_id: uid.clone(),
                    resource_type: rtype.clone(),
                    name,
                    relation: relation.clone(),
                },
            );
            if let Some(deps) = val.pointer("/depends_on/nodes").and_then(|v| v.as_array()) {
                let dep_ids: Vec<String> = deps
                    .iter()
                    .filter_map(|d| d.as_str().map(str::to_string))
                    .collect();
                raw_deps.push((uid.clone(), dep_ids));
            }
            if req.analyze_sql && rtype == "model" {
                let sql = val
                    .get("compiled_code")
                    .or_else(|| val.get("compiled_sql"))
                    .or_else(|| val.get("raw_code"))
                    .or_else(|| val.get("raw_sql"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !sql.trim().is_empty() {
                    let target = relation.unwrap_or_else(|| uid.clone());
                    model_sql.push((uid.clone(), target, sql.to_string()));
                }
            }
        }
    }

    // 1. Declared DAG edges (strict validation: no self-edges, no undefined nodes)
    let mut declared_set = BTreeSet::new();
    for (target, deps) in raw_deps {
        for src in deps {
            if src == target {
                diagnostics.push(DbtDiagnostic {
                    code: "SELF_DEPENDENCY".into(),
                    severity: "WARNING".into(),
                    node_id: Some(target.clone()),
                    message: "self-dependency ignored; not emitted as declared edge".into(),
                });
                continue;
            }
            if !nodes_by_id.contains_key(&src) {
                diagnostics.push(DbtDiagnostic {
                    code: "UNDEFINED_DEPENDENCY".into(),
                    severity: "INCONCLUSIVE".into(),
                    node_id: Some(target.clone()),
                    message: format!("upstream dependency {src} absent from manifest"),
                });
                continue;
            }
            declared_set.insert(DbtDeclaredEdge {
                source_node: src,
                target_node: target.clone(),
                edge_kind: "DEPENDS_ON".into(),
            });
        }
    }

    // 2. Inferred SQL column lineage (via pure-Rust sqlward-adapter-polyglot; never echoes raw SQL)
    let catalog_map = extract_catalog_map(req.catalog.as_ref());
    let mut inferred_set = BTreeSet::new();
    for (uid, target_rel, sql) in model_sql {
        let wrapped = if sql.trim_start().to_ascii_uppercase().starts_with("SELECT")
            || sql.trim_start().to_ascii_uppercase().starts_with("WITH")
        {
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
                for edge in res.edges {
                    let dep = format!("{:?}", edge.dependency_type).to_ascii_uppercase();
                    inferred_set.insert(DbtInferredEdge {
                        source_table: edge.source_table,
                        source_column: edge.source_column,
                        target_node: uid.clone(),
                        target_table: edge.target_table,
                        target_column: edge.target_column,
                        dependency_type: dep,
                        relation: edge.relation,
                    });
                }
            }
            Err(_) => {
                diagnostics.push(DbtDiagnostic {
                    code: "MODEL_SQL_INCONCLUSIVE".into(),
                    severity: "INCONCLUSIVE".into(),
                    node_id: Some(uid),
                    message: "model SQL could not be statically resolved".into(),
                });
            }
        }
    }

    // 3. Observed execution & freshness (strictly separated; no messages/raw logs echoed)
    let mut observed_runs = Vec::new();
    if let Some(results) = req
        .run_results
        .as_ref()
        .and_then(|v| v.get("results"))
        .and_then(|v| v.as_array())
    {
        for r in results {
            let Some(uid) = r.get("unique_id").and_then(|v| v.as_str()) else {
                continue;
            };
            if !nodes_by_id.contains_key(uid) {
                diagnostics.push(DbtDiagnostic {
                    code: "UNKNOWN_OBSERVED_NODE".into(),
                    severity: "WARNING".into(),
                    node_id: Some(uid.into()),
                    message: "run_results node absent from manifest".into(),
                });
                continue;
            }
            observed_runs.push(DbtObservedRun {
                unique_id: uid.into(),
                status: r
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .into(),
                execution_time: r.get("execution_time").and_then(|v| v.as_f64()),
            });
        }
    }
    observed_runs.sort_by(|a, b| a.unique_id.cmp(&b.unique_id));

    let mut observed_freshness = Vec::new();
    if let Some(results) = req
        .sources
        .as_ref()
        .and_then(|v| v.get("results"))
        .and_then(|v| v.as_array())
    {
        for r in results {
            let Some(uid) = r.get("unique_id").and_then(|v| v.as_str()) else {
                continue;
            };
            observed_freshness.push(DbtObservedFreshness {
                unique_id: uid.into(),
                status: r
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .into(),
            });
        }
    }
    observed_freshness.sort_by(|a, b| a.unique_id.cmp(&b.unique_id));

    let nodes: Vec<DbtNode> = nodes_by_id.into_values().collect();
    let declared_edges: Vec<DbtDeclaredEdge> = declared_set.into_iter().collect();
    let inferred_edges: Vec<DbtInferredEdge> = inferred_set.into_iter().collect();
    let observed = DbtObservedBlock {
        run_results: observed_runs,
        source_freshness: observed_freshness,
    };

    let digest = canonical_sha256(&(&nodes, &declared_edges, &inferred_edges, &observed))?;
    Ok(DbtProjectSnapshot {
        contract_version: DBT_CONTRACT_VERSION.into(),
        dialect: norm_dialect.into(),
        nodes,
        declared_edges,
        inferred_edges,
        observed,
        diagnostics,
        snapshot_digest: digest,
    })
}

pub fn diff_dbt_snapshots(base: &DbtProjectSnapshot, head: &DbtProjectSnapshot) -> DbtSnapshotDiff {
    let base_nodes: BTreeSet<String> = base.nodes.iter().map(|n| n.unique_id.clone()).collect();
    let head_nodes: BTreeSet<String> = head.nodes.iter().map(|n| n.unique_id.clone()).collect();
    let base_decl: BTreeSet<DbtDeclaredEdge> = base.declared_edges.iter().cloned().collect();
    let head_decl: BTreeSet<DbtDeclaredEdge> = head.declared_edges.iter().cloned().collect();
    let base_inf: BTreeSet<DbtInferredEdge> = base.inferred_edges.iter().cloned().collect();
    let head_inf: BTreeSet<DbtInferredEdge> = head.inferred_edges.iter().cloned().collect();

    DbtSnapshotDiff {
        contract_version: DBT_CONTRACT_VERSION.into(),
        base_digest: base.snapshot_digest.clone(),
        head_digest: head.snapshot_digest.clone(),
        added_nodes: head_nodes.difference(&base_nodes).cloned().collect(),
        removed_nodes: base_nodes.difference(&head_nodes).cloned().collect(),
        added_declared_edges: head_decl.difference(&base_decl).cloned().collect(),
        removed_declared_edges: base_decl.difference(&head_decl).cloned().collect(),
        added_inferred_edges: head_inf.difference(&base_inf).cloned().collect(),
        removed_inferred_edges: base_inf.difference(&head_inf).cloned().collect(),
    }
}

pub fn impact_dbt_node(snapshot: &DbtProjectSnapshot, origin_node: &str) -> DbtImpactResult {
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for e in &snapshot.declared_edges {
        adj.entry(e.source_node.as_str())
            .or_default()
            .push(e.target_node.as_str());
    }
    let mut depth_by_node: BTreeMap<String, usize> = BTreeMap::new();
    let mut q: VecDeque<(&str, usize)> = VecDeque::new();
    q.push_back((origin_node, 0));
    while let Some((cur, d)) = q.pop_front() {
        if let Some(nexts) = adj.get(cur) {
            for &nxt in nexts {
                if !depth_by_node.contains_key(nxt) && nxt != origin_node {
                    depth_by_node.insert(nxt.to_string(), d + 1);
                    q.push_back((nxt, d + 1));
                }
            }
        }
    }
    let impacted_nodes = depth_by_node.keys().cloned().collect();
    DbtImpactResult {
        contract_version: DBT_CONTRACT_VERSION.into(),
        origin_node: origin_node.into(),
        impacted_nodes,
        depth_by_node,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn analyzes_dbt_dag_inferred_columns_and_observed_separately() {
        let req = DbtProjectAnalysisRequest {
            manifest: json!({
                "metadata": {"adapter_type": "postgres"},
                "sources": {
                    "source.proj.raw.orders": {
                        "resource_type": "source",
                        "name": "orders",
                        "schema": "raw"
                    }
                },
                "nodes": {
                    "model.proj.stg_orders": {
                        "resource_type": "model",
                        "name": "stg_orders",
                        "schema": "stg",
                        "depends_on": {"nodes": ["source.proj.raw.orders"]},
                        "compiled_code": "SELECT id, amount FROM raw.orders"
                    },
                    "model.proj.fct_orders": {
                        "resource_type": "model",
                        "name": "fct_orders",
                        "schema": "dws",
                        "depends_on": {"nodes": ["model.proj.stg_orders"]},
                        "compiled_code": "SELECT id, SUM(amount) AS total_amount FROM stg.stg_orders GROUP BY id"
                    }
                }
            }),
            catalog: None,
            run_results: Some(json!({
                "results": [{"unique_id": "model.proj.fct_orders", "status": "success", "execution_time": 1.2}]
            })),
            sources: None,
            dialect: None,
            analyze_sql: true,
        };
        let snap = analyze_dbt_project(&req).unwrap();
        assert_eq!(snap.declared_edges.len(), 2);
        assert!(!snap.inferred_edges.is_empty());
        assert_eq!(snap.observed.run_results.len(), 1);
        let imp = impact_dbt_node(&snap, "source.proj.raw.orders");
        assert_eq!(imp.impacted_nodes.len(), 2);
    }
}
