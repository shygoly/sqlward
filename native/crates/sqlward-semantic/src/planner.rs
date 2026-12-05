//! `JoinPlanner` extension trait and default OSS `StarJoinPlanner`.
//!
//! Solves multi-hop, composite-key join paths for safe `1:1` and `N:1` star joins and
//! refuses `1:N` / `N:M` fan-out joins (`FANOUT_RISK_UNRESOLVED`) and cross-fact queries
//! (`MULTI_FACT_UNSUPPORTED`) by default.

use crate::compiler::PreparedSemanticSnapshot;
use crate::types::{Cardinality, JoinType, SemanticDiagnostic};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CteDefinition {
    pub cte_name: String,
    pub sql: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinStep {
    pub from_logical_table_id: String,
    pub from_alias: String,
    pub to_logical_table_id: String,
    pub to_alias: String,
    /// Target relation reference in SQL (physical table or CTE name).
    pub target_sql_relation: String,
    pub join_type: JoinType,
    /// Composite join key pairs: `(left_col_on_from_alias, right_col_on_to_alias)`.
    pub on_conditions: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinPlan {
    pub strategy: String,
    pub base_logical_table_id: String,
    pub base_alias: String,
    pub base_sql_relation: String,
    pub joins: Vec<JoinStep>,
    pub table_aliases: BTreeMap<String, String>,
    pub ctes: Vec<CteDefinition>,
    pub tables_used: Vec<String>,
}

/// Extension trait for plugging custom join planners (e.g. multi-fact Chasm-Trap CTE planners
/// or federated planners) into `compile_semantic_query_with` without modifying OSS core.
pub trait JoinPlanner: Send + Sync {
    fn plan(
        &self,
        snapshot: &PreparedSemanticSnapshot,
        required_fact_tables: &[String],
        required_tables: &[String],
    ) -> Result<JoinPlan, Vec<SemanticDiagnostic>>;
}

/// Default OSS single-warehouse star-join planner.
///
/// - Allows at most 1 distinct `FACT` table (`MULTI_FACT_UNSUPPORTED` otherwise).
/// - Traverses only safe `1:1` and `N:1` edges (including reverse `1:N` edges which are `N:1`).
/// - Rejects paths that require traversing `1:N` or `N:M` fan-out edges with `FANOUT_RISK_UNRESOLVED`.
#[derive(Debug, Default, Clone, Copy)]
pub struct StarJoinPlanner;

#[derive(Debug, Clone)]
pub(crate) struct GraphEdge {
    pub from: String,
    pub to: String,
    pub effective_cardinality: Cardinality,
    pub original_from: String,
    pub original_to: String,
    pub original_cardinality: Cardinality,
    pub join_type: JoinType,
    pub on_conditions: Vec<(String, String)>,
}

pub(crate) fn cte_name_for_logical_table(logical_table_id: &str) -> String {
    if logical_table_id.starts_with("lt_") {
        logical_table_id.to_string()
    } else {
        format!("lt_{logical_table_id}")
    }
}

impl JoinPlanner for StarJoinPlanner {
    fn plan(
        &self,
        snapshot: &PreparedSemanticSnapshot,
        required_fact_tables: &[String],
        required_tables: &[String],
    ) -> Result<JoinPlan, Vec<SemanticDiagnostic>> {
        let mut unique_facts: Vec<String> = required_fact_tables.to_vec();
        unique_facts.sort();
        unique_facts.dedup();

        if unique_facts.len() > 1 {
            return Err(vec![SemanticDiagnostic::error(
                "MULTI_FACT_UNSUPPORTED",
                format!(
                    "OSS StarJoinPlanner supports at most one FACT table per query; requested fact tables: {}",
                    unique_facts.join(", ")
                ),
            )
            .with_details(json!({
                "factTables": unique_facts,
            }))]);
        }

        let base_id = if let Some(fact) = unique_facts.first() {
            fact.clone()
        } else if let Some(first) = required_tables.first() {
            first.clone()
        } else {
            return Err(vec![SemanticDiagnostic::error(
                "EMPTY_JOIN_PLAN",
                "No logical tables required by query",
            )]);
        };

        let mut table_aliases: BTreeMap<String, String> = BTreeMap::new();
        let mut next_alias_idx: usize = 0;
        let base_alias = format!("t{next_alias_idx}");
        next_alias_idx += 1;
        table_aliases.insert(base_id.clone(), base_alias.clone());

        let mut joins: Vec<JoinStep> = Vec::new();
        let mut ctes: Vec<CteDefinition> = Vec::new();
        let mut cte_seen: BTreeSet<String> = BTreeSet::new();
        let mut tables_used: BTreeSet<String> = BTreeSet::new();

        let register_table = |lt_id: &str,
                              ctes: &mut Vec<CteDefinition>,
                              cte_seen: &mut BTreeSet<String>,
                              tables_used: &mut BTreeSet<String>|
         -> Result<String, Box<SemanticDiagnostic>> {
            let lt = snapshot.logical_tables.get(lt_id).ok_or_else(|| {
                Box::new(SemanticDiagnostic::error(
                    "UNKNOWN_LOGICAL_TABLE",
                    format!("Logical table `{lt_id}` not found in snapshot"),
                ))
            })?;
            if let Some(view_sql) = &lt.custom_view_sql {
                let cname = cte_name_for_logical_table(lt_id);
                if cte_seen.insert(cname.clone()) {
                    ctes.push(CteDefinition {
                        cte_name: cname.clone(),
                        sql: view_sql.clone(),
                    });
                }
                if let Some(parsed) = snapshot.custom_views.get(lt_id) {
                    for pt in &parsed.physical_tables {
                        tables_used.insert(pt.clone());
                    }
                }
                Ok(cname)
            } else if let Some(rel) = &lt.physical_relation {
                tables_used.insert(rel.clone());
                Ok(rel.clone())
            } else {
                Err(Box::new(SemanticDiagnostic::error(
                    "INVALID_LOGICAL_TABLE",
                    format!(
                        "Logical table `{lt_id}` has neither physicalRelation nor customViewSql"
                    ),
                )))
            }
        };

        let base_sql_relation =
            register_table(&base_id, &mut ctes, &mut cte_seen, &mut tables_used)
                .map_err(|d| vec![*d])?;

        // Sort required tables deterministically so join order & aliases are 100% deterministic.
        let mut targets: Vec<String> = required_tables.to_vec();
        targets.sort();
        targets.dedup();

        for target_id in targets {
            if table_aliases.contains_key(&target_id) {
                continue;
            }
            match find_safe_path(&snapshot.join_graph, &table_aliases, &target_id) {
                PathSearch::Safe(path) => {
                    for edge in path {
                        if table_aliases.contains_key(&edge.to) {
                            continue;
                        }
                        let from_alias = table_aliases
                            .get(&edge.from)
                            .cloned()
                            .expect("from table already aliased");
                        let to_alias = format!("t{next_alias_idx}");
                        next_alias_idx += 1;
                        table_aliases.insert(edge.to.clone(), to_alias.clone());

                        let target_sql_relation =
                            register_table(&edge.to, &mut ctes, &mut cte_seen, &mut tables_used)
                                .map_err(|d| vec![*d])?;

                        joins.push(JoinStep {
                            from_logical_table_id: edge.from,
                            from_alias,
                            to_logical_table_id: edge.to,
                            to_alias,
                            target_sql_relation,
                            join_type: edge.join_type,
                            on_conditions: edge.on_conditions,
                        });
                    }
                }
                PathSearch::FanoutBlocked(offending_edge) => {
                    return Err(vec![SemanticDiagnostic::error(
                        "FANOUT_RISK_UNRESOLVED",
                        format!(
                            "Cannot join `{}` to `{}` via {} edge (`{}` -> `{}`): fan-out risk is blocked by default StarJoinPlanner",
                            offending_edge.from,
                            offending_edge.to,
                            offending_edge.effective_cardinality.as_str(),
                            offending_edge.original_from,
                            offending_edge.original_to,
                        ),
                    )
                    .with_details(json!({
                        "fromLogicalTableId": offending_edge.from,
                        "toLogicalTableId": offending_edge.to,
                        "cardinality": offending_edge.effective_cardinality.as_str(),
                        "originalFromLogicalTableId": offending_edge.original_from,
                        "originalToLogicalTableId": offending_edge.original_to,
                        "originalCardinality": offending_edge.original_cardinality.as_str(),
                    }))]);
                }
                PathSearch::Unreachable => {
                    return Err(vec![SemanticDiagnostic::error(
                        "UNREACHABLE_LOGICAL_TABLE",
                        format!(
                            "No join path connects anchor table `{base_id}` to required logical table `{target_id}`"
                        ),
                    )
                    .with_details(json!({
                        "anchorLogicalTableId": base_id,
                        "targetLogicalTableId": target_id,
                    }))]);
                }
            }
        }

        Ok(JoinPlan {
            strategy: "STAR_JOIN".into(),
            base_logical_table_id: base_id,
            base_alias,
            base_sql_relation,
            joins,
            table_aliases,
            ctes,
            tables_used: tables_used.into_iter().collect(),
        })
    }
}

enum PathSearch {
    Safe(Vec<GraphEdge>),
    FanoutBlocked(GraphEdge),
    Unreachable,
}

fn find_safe_path(
    graph: &BTreeMap<String, Vec<GraphEdge>>,
    already_joined: &BTreeMap<String, String>,
    target: &str,
) -> PathSearch {
    // Pass 1: BFS over safe (1:1 / N:1) edges only.
    if let Some(path) = bfs_path(graph, already_joined, target, true) {
        return PathSearch::Safe(path);
    }
    // Pass 2: BFS over all edges to see if a fan-out edge blocks the path.
    if let Some(any_path) = bfs_path(graph, already_joined, target, false) {
        if let Some(offending) = any_path
            .into_iter()
            .find(|e| !e.effective_cardinality.is_safe_star_join())
        {
            return PathSearch::FanoutBlocked(offending);
        }
    }
    PathSearch::Unreachable
}

fn bfs_path(
    graph: &BTreeMap<String, Vec<GraphEdge>>,
    starts: &BTreeMap<String, String>,
    target: &str,
    safe_only: bool,
) -> Option<Vec<GraphEdge>> {
    let mut visited: BTreeSet<String> = starts.keys().cloned().collect();
    let mut queue: VecDeque<(String, Vec<GraphEdge>)> = VecDeque::new();
    for start in starts.keys() {
        queue.push_back((start.clone(), Vec::new()));
    }

    while let Some((curr, path)) = queue.pop_front() {
        if let Some(edges) = graph.get(&curr) {
            for edge in edges {
                if safe_only && !edge.effective_cardinality.is_safe_star_join() {
                    continue;
                }
                if edge.to == target {
                    let mut full = path.clone();
                    full.push(edge.clone());
                    return Some(full);
                }
                if visited.insert(edge.to.clone()) {
                    let mut next_path = path.clone();
                    next_path.push(edge.clone());
                    queue.push_back((edge.to.clone(), next_path));
                }
            }
        }
    }
    None
}
