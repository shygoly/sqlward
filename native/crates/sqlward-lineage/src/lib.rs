//! Canonical lineage graph helpers, impact primitives, and phase-1 differential comparison.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlward_ir::{BoundGraph, CatalogCompleteness, ColumnEdge, DependencyType, IR_SCHEMA_VERSION};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use thiserror::Error;

pub const LINEAGE_VERSION: &str = "0.1.0";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LineageError {
    #[error("graph mismatch: {0}")]
    Mismatch(String),
}

/// Column node key: `table|column`.
pub type ColumnKey = String;

pub fn column_key(table: &str, column: &str) -> ColumnKey {
    format!("{table}|{column}")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactHit {
    pub table: String,
    pub column: String,
    pub depth: usize,
    pub via_relation: String,
    pub dependency_type: DependencyType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactReport {
    pub origin: ColumnKey,
    pub direction: String,
    pub hits: Vec<ImpactHit>,
    pub incomplete: bool,
    pub reason_codes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpectedEdge {
    pub source_table: String,
    pub source_column: String,
    pub target_table: String,
    pub target_column: String,
    pub relation: String,
    #[serde(default)]
    pub masking_applied: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffReport {
    pub match_count: usize,
    pub missing_in_actual: Vec<String>,
    pub unexpected_in_actual: Vec<String>,
}

impl DiffReport {
    pub fn is_match(&self) -> bool {
        self.missing_in_actual.is_empty() && self.unexpected_in_actual.is_empty()
    }
}

fn edge_key(e: &ColumnEdge) -> String {
    format!(
        "{}|{}|{}|{}|{:?}|{}|{}",
        e.source_table,
        e.source_column,
        e.target_table,
        e.target_column,
        e.dependency_type,
        e.relation,
        e.masking_applied
    )
}

fn expected_to_edge(e: &ExpectedEdge, dep: DependencyType) -> ColumnEdge {
    ColumnEdge {
        source_table: e.source_table.clone(),
        source_column: e.source_column.clone(),
        target_table: e.target_table.clone(),
        target_column: e.target_column.clone(),
        dependency_type: dep,
        relation: e.relation.clone(),
        transform_expr: None,
        masking_applied: e.masking_applied,
        source_table_as_written: None,
        target_table_as_written: None,
    }
}

pub fn bound_graph_from_edges(
    edges: Vec<ColumnEdge>,
    completeness: CatalogCompleteness,
) -> BoundGraph {
    let mut edges = edges;
    edges.sort_by_key(edge_key);
    BoundGraph {
        schema_version: IR_SCHEMA_VERSION.to_string(),
        completeness,
        edges,
        unknowns: vec![],
    }
}

pub fn canonical_graph_digest(graph: &BoundGraph) -> Result<String, serde_json::Error> {
    let mut edges = graph.edges.clone();
    edges.sort_by_key(edge_key);
    let payload = serde_json::json!({
        "schemaVersion": graph.schema_version,
        "completeness": graph.completeness,
        "edges": edges,
        "unknowns": graph.unknowns,
    });
    let bytes = serde_json::to_vec(&payload)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(format!("{:x}", hasher.finalize()))
}

/// Forward (downstream) transitive impact from an origin column.
pub fn impact_downstream(
    edges: &[ColumnEdge],
    origin_table: &str,
    origin_column: &str,
) -> ImpactReport {
    walk_impact(edges, origin_table, origin_column, true)
}

/// Backward (upstream) transitive impact from an origin column.
pub fn impact_upstream(
    edges: &[ColumnEdge],
    origin_table: &str,
    origin_column: &str,
) -> ImpactReport {
    walk_impact(edges, origin_table, origin_column, false)
}

fn walk_impact(
    edges: &[ColumnEdge],
    origin_table: &str,
    origin_column: &str,
    forward: bool,
) -> ImpactReport {
    let mut adj: BTreeMap<ColumnKey, Vec<(ColumnKey, String, DependencyType)>> = BTreeMap::new();
    for e in edges {
        let src = column_key(&e.source_table, &e.source_column);
        let tgt = column_key(&e.target_table, &e.target_column);
        if forward {
            adj.entry(src)
                .or_default()
                .push((tgt, e.relation.clone(), e.dependency_type));
        } else {
            adj.entry(tgt)
                .or_default()
                .push((src, e.relation.clone(), e.dependency_type));
        }
    }
    let origin = column_key(origin_table, origin_column);
    let mut seen = BTreeSet::new();
    let mut hits = Vec::new();
    let mut q: VecDeque<(ColumnKey, usize)> = VecDeque::new();
    q.push_back((origin.clone(), 0));
    seen.insert(origin.clone());
    while let Some((node, depth)) = q.pop_front() {
        if let Some(neighbors) = adj.get(&node) {
            for (nxt, rel, dep) in neighbors {
                if seen.insert(nxt.clone()) {
                    if let Some((t, c)) = nxt.split_once('|') {
                        hits.push(ImpactHit {
                            table: t.into(),
                            column: c.into(),
                            depth: depth + 1,
                            via_relation: rel.clone(),
                            dependency_type: *dep,
                        });
                    }
                    q.push_back((nxt.clone(), depth + 1));
                }
            }
        }
    }
    hits.sort_by(|a, b| {
        a.depth
            .cmp(&b.depth)
            .then(a.table.cmp(&b.table))
            .then(a.column.cmp(&b.column))
    });
    ImpactReport {
        origin,
        direction: if forward {
            "downstream".into()
        } else {
            "upstream".into()
        },
        hits,
        incomplete: false,
        reason_codes: vec![],
    }
}

pub fn compare_edges(
    actual: &[ColumnEdge],
    expected_direct: &[ExpectedEdge],
    expected_indirect: &[ExpectedEdge],
) -> DiffReport {
    let mut expected: BTreeSet<String> = BTreeSet::new();
    for e in expected_direct {
        expected.insert(edge_key(&expected_to_edge(e, DependencyType::Direct)));
    }
    for e in expected_indirect {
        expected.insert(edge_key(&expected_to_edge(e, DependencyType::Indirect)));
    }
    let actual_keys: BTreeSet<String> = actual.iter().map(edge_key).collect();
    DiffReport {
        match_count: expected.intersection(&actual_keys).count(),
        missing_in_actual: expected.difference(&actual_keys).cloned().collect(),
        unexpected_in_actual: actual_keys.difference(&expected).cloned().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_stable_under_edge_reorder() {
        let a = ColumnEdge {
            source_table: "s.t".into(),
            source_column: "a".into(),
            target_table: "d.t".into(),
            target_column: "a".into(),
            dependency_type: DependencyType::Direct,
            relation: "COPY".into(),
            transform_expr: None,
            masking_applied: false,
            source_table_as_written: None,
            target_table_as_written: None,
        };
        let mut b = a.clone();
        b.source_column = "b".into();
        b.target_column = "b".into();
        let g1 = bound_graph_from_edges(vec![a.clone(), b.clone()], CatalogCompleteness::Absent);
        let g2 = bound_graph_from_edges(vec![b, a], CatalogCompleteness::Absent);
        assert_eq!(
            canonical_graph_digest(&g1).unwrap(),
            canonical_graph_digest(&g2).unwrap()
        );
    }

    #[test]
    fn impact_downstream_transitive() {
        let edges = vec![
            ColumnEdge {
                source_table: "a.t".into(),
                source_column: "x".into(),
                target_table: "b.t".into(),
                target_column: "y".into(),
                dependency_type: DependencyType::Direct,
                relation: "COPY".into(),
                transform_expr: None,
                masking_applied: false,
                source_table_as_written: None,
                target_table_as_written: None,
            },
            ColumnEdge {
                source_table: "b.t".into(),
                source_column: "y".into(),
                target_table: "c.t".into(),
                target_column: "z".into(),
                dependency_type: DependencyType::Direct,
                relation: "TRANSFORM".into(),
                transform_expr: None,
                masking_applied: false,
                source_table_as_written: None,
                target_table_as_written: None,
            },
        ];
        let report = impact_downstream(&edges, "a.t", "x");
        assert_eq!(report.hits.len(), 2);
        assert_eq!(report.hits[0].table, "b.t");
        assert_eq!(report.hits[1].table, "c.t");
        assert_eq!(report.hits[1].depth, 2);
        let up = impact_upstream(&edges, "c.t", "z");
        assert_eq!(up.hits.len(), 2);
    }

    #[test]
    fn compare_detects_missing_indirect() {
        let actual = vec![ColumnEdge {
            source_table: "ods.orders".into(),
            source_column: "user_id".into(),
            target_table: "dws.order_summary".into(),
            target_column: "user_id".into(),
            dependency_type: DependencyType::Direct,
            relation: "COPY".into(),
            transform_expr: None,
            masking_applied: false,
            source_table_as_written: None,
            target_table_as_written: None,
        }];
        let expected_direct = vec![ExpectedEdge {
            source_table: "ods.orders".into(),
            source_column: "user_id".into(),
            target_table: "dws.order_summary".into(),
            target_column: "user_id".into(),
            relation: "COPY".into(),
            masking_applied: false,
        }];
        let expected_indirect = vec![ExpectedEdge {
            source_table: "ods.orders".into(),
            source_column: "status".into(),
            target_table: "dws.order_summary".into(),
            target_column: "user_id".into(),
            relation: "FILTER".into(),
            masking_applied: false,
        }];
        let report = compare_edges(&actual, &expected_direct, &expected_indirect);
        assert!(!report.is_match());
        assert_eq!(report.missing_in_actual.len(), 1);
    }

    /// Property: digest is invariant under permutation of identical edge multisets.
    #[test]
    fn property_digest_permutation_invariant() {
        let base = |i: usize| ColumnEdge {
            source_table: format!("s{i}.t"),
            source_column: format!("c{i}"),
            target_table: format!("d{i}.t"),
            target_column: format!("c{i}"),
            dependency_type: if i % 2 == 0 {
                DependencyType::Direct
            } else {
                DependencyType::Indirect
            },
            relation: "COPY".into(),
            transform_expr: None,
            masking_applied: i % 3 == 0,
            source_table_as_written: None,
            target_table_as_written: None,
        };
        let mut edges: Vec<_> = (0..12).map(base).collect();
        let g0 = bound_graph_from_edges(edges.clone(), CatalogCompleteness::Partial);
        let d0 = canonical_graph_digest(&g0).unwrap();
        for rot in 1..edges.len() {
            edges.rotate_left(1);
            let g = bound_graph_from_edges(edges.clone(), CatalogCompleteness::Partial);
            assert_eq!(canonical_graph_digest(&g).unwrap(), d0, "rot={rot}");
        }
    }

    /// Property: upstream/downstream of a chain invert length; origin excluded from hits.
    #[test]
    fn property_impact_chain_inverse_lengths() {
        let n = 8usize;
        let mut edges = Vec::new();
        for i in 0..n {
            edges.push(ColumnEdge {
                source_table: format!("t{i}"),
                source_column: "c".into(),
                target_table: format!("t{}", i + 1),
                target_column: "c".into(),
                dependency_type: DependencyType::Direct,
                relation: "COPY".into(),
                transform_expr: None,
                masking_applied: false,
                source_table_as_written: None,
                target_table_as_written: None,
            });
        }
        let origin_end = format!("t{n}");
        let down = impact_downstream(&edges, "t0", "c");
        let up = impact_upstream(&edges, &origin_end, "c");
        assert_eq!(down.hits.len(), n);
        assert_eq!(up.hits.len(), n);
        assert_eq!(down.hits.last().unwrap().depth, n);
        assert_eq!(up.hits.last().unwrap().depth, n);
        assert!(!down.hits.iter().any(|h| h.table == "t0"));
        assert!(!up.hits.iter().any(|h| h.table == origin_end));
    }

    /// Property: empty graph always digests stably and impact is empty.
    #[test]
    fn property_empty_graph_stable() {
        let g = bound_graph_from_edges(vec![], CatalogCompleteness::Absent);
        let d1 = canonical_graph_digest(&g).unwrap();
        let d2 = canonical_graph_digest(&g).unwrap();
        assert_eq!(d1, d2);
        assert_eq!(d1.len(), 64);
        let r = impact_downstream(&[], "a", "b");
        assert!(r.hits.is_empty());
    }
}
