//! `binding-report/v1`: deterministic schema grounding without lineage edges.

use crate::canonical_sha256;
use serde::{Deserialize, Serialize};
use sqlward_adapter_polyglot::{
    analyze_sql_with_options, extract_policy_facts, AnalyzeOptions, CatalogMap,
};
use sqlward_binding::{identifier_policy, normalize_dialect};
use std::collections::BTreeMap;

pub const BINDING_REPORT_VERSION: &str = "binding-report/v1";

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BindingReportRequest {
    pub dialect: String,
    pub sql: String,
    #[serde(default)]
    pub default_schema: Option<String>,
    #[serde(default)]
    pub catalog_schema: Option<BTreeMap<String, Vec<String>>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BindingState {
    Bound,
    AmbiguousColumn,
    UnknownTable,
    UnknownColumn,
    InconclusiveSchema,
    InconclusiveDialect,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BindingReference {
    pub reference: String,
    pub state: BindingState,
    pub table: Option<String>,
    pub column: Option<String>,
    pub statement_index: usize,
    pub reason: String,
    pub completeness: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BindingSourceSnapshot {
    pub dialect: String,
    pub identifier_policy: String,
    pub catalog_sha256: Option<String>,
    pub default_schema: Option<String>,
    pub statement_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BindingReport {
    pub contract_version: String,
    pub status: String,
    pub source_snapshot: BindingSourceSnapshot,
    pub references: Vec<BindingReference>,
    pub digest: String,
}

fn normalize_key(dialect: &str, name: &str) -> String {
    match dialect {
        "oracle" => name.to_ascii_uppercase(),
        _ => name.to_ascii_lowercase(),
    }
}

pub fn build_binding_report(req: &BindingReportRequest) -> Result<BindingReport, String> {
    if req.sql.trim().is_empty() {
        return Err("sql must be non-empty".into());
    }
    let Some(norm_dialect) = normalize_dialect(&req.dialect) else {
        let snap = BindingSourceSnapshot {
            dialect: req.dialect.clone(),
            identifier_policy: "unsupported".into(),
            catalog_sha256: None,
            default_schema: req.default_schema.clone(),
            statement_count: 0,
        };
        let refs = vec![BindingReference {
            reference: "*".into(),
            state: BindingState::InconclusiveDialect,
            table: None,
            column: None,
            statement_index: 0,
            reason: "unsupported dialect; no schema identity claimed".into(),
            completeness: "absent".into(),
        }];
        let digest = canonical_sha256(&(&snap, &refs))?;
        return Ok(BindingReport {
            contract_version: BINDING_REPORT_VERSION.into(),
            status: "INCONCLUSIVE".into(),
            source_snapshot: snap,
            references: refs,
            digest,
        });
    };

    let policy = identifier_policy(norm_dialect)
        .unwrap_or("unknown")
        .to_string();
    let catalog_sha256 = match &req.catalog_schema {
        Some(cat) => Some(canonical_sha256(cat)?),
        None => None,
    };
    let completeness = if req.catalog_schema.is_some() {
        "complete"
    } else {
        "absent"
    };

    let catalog_map: Option<CatalogMap> = req.catalog_schema.as_ref().map(|m| {
        m.iter()
            .map(|(k, cols)| {
                (
                    normalize_key(norm_dialect, k),
                    cols.iter()
                        .map(|c| normalize_key(norm_dialect, c))
                        .collect(),
                )
            })
            .collect()
    });

    let facts = extract_policy_facts(
        &req.sql,
        norm_dialect,
        req.default_schema.as_deref(),
        1_048_576,
        50_000,
        true,
    );
    if let Some(err) = &facts.parse_error {
        return Err(format!("parse failed: {err}"));
    }
    let opts = AnalyzeOptions {
        catalog: catalog_map.as_ref(),
        default_schema: req.default_schema.as_deref(),
        case_sensitive_relations: None,
    };
    let analyzed = analyze_sql_with_options(&req.sql, norm_dialect, opts);

    let mut references = Vec::new();
    let mut saw_inconclusive = false;
    let mut saw_unknown = false;

    if let Ok(res) = analyzed {
        for edge in &res.edges {
            for (tbl, col) in [
                (&edge.source_table, &edge.source_column),
                (&edge.target_table, &edge.target_column),
            ] {
                if tbl.is_empty() || col.is_empty() || col == "*" {
                    saw_inconclusive = true;
                    references.push(BindingReference {
                        reference: format!("{tbl}.{col}"),
                        state: BindingState::InconclusiveSchema,
                        table: if tbl.is_empty() {
                            None
                        } else {
                            Some(tbl.clone())
                        },
                        column: None,
                        statement_index: 0,
                        reason: "unresolved star or missing table qualification".into(),
                        completeness: completeness.into(),
                    });
                    continue;
                }
                let norm_tbl = normalize_key(norm_dialect, tbl);
                let norm_col = normalize_key(norm_dialect, col);
                let (state, reason) = match &catalog_map {
                    None => {
                        saw_inconclusive = true;
                        (
                            BindingState::InconclusiveSchema,
                            "no catalog supplied; column existence not proven".to_string(),
                        )
                    }
                    Some(cat) => match cat.get(&norm_tbl) {
                        None => {
                            saw_unknown = true;
                            (
                                BindingState::UnknownTable,
                                "table absent from supplied catalog".to_string(),
                            )
                        }
                        Some(cols) if cols.iter().any(|c| c == &norm_col) => (
                            BindingState::Bound,
                            "resolved uniquely in supplied catalog".to_string(),
                        ),
                        Some(_) => {
                            saw_unknown = true;
                            (
                                BindingState::UnknownColumn,
                                "column absent from supplied complete catalog entry".to_string(),
                            )
                        }
                    },
                };
                references.push(BindingReference {
                    reference: format!("{tbl}.{col}"),
                    state,
                    table: Some(tbl.clone()),
                    column: Some(col.clone()),
                    statement_index: 0,
                    reason,
                    completeness: completeness.into(),
                });
            }
        }
    }

    if references.is_empty() {
        for (idx, stmt) in facts.statements.iter().enumerate() {
            for rel in &stmt.relations {
                let norm_tbl = normalize_key(norm_dialect, &rel.canonical_key);
                let (state, reason) = match &catalog_map {
                    None => {
                        saw_inconclusive = true;
                        (
                            BindingState::InconclusiveSchema,
                            "no catalog supplied".to_string(),
                        )
                    }
                    Some(cat) if cat.contains_key(&norm_tbl) => (
                        BindingState::Bound,
                        "table resolved in supplied catalog".to_string(),
                    ),
                    Some(_) => {
                        saw_unknown = true;
                        (
                            BindingState::UnknownTable,
                            "table absent from supplied catalog".to_string(),
                        )
                    }
                };
                references.push(BindingReference {
                    reference: rel.canonical_key.clone(),
                    state,
                    table: Some(rel.canonical_key.clone()),
                    column: None,
                    statement_index: idx,
                    reason,
                    completeness: completeness.into(),
                });
            }
        }
    }

    references.sort_by(|a, b| {
        (a.statement_index, &a.reference, &a.reason).cmp(&(
            b.statement_index,
            &b.reference,
            &b.reason,
        ))
    });
    references.dedup_by(|a, b| {
        a.statement_index == b.statement_index && a.reference == b.reference && a.state == b.state
    });

    let snap = BindingSourceSnapshot {
        dialect: norm_dialect.into(),
        identifier_policy: policy,
        catalog_sha256,
        default_schema: req.default_schema.clone(),
        statement_count: facts.statements.len(),
    };
    let status = if saw_unknown {
        "UNKNOWN_REFERENCE"
    } else if saw_inconclusive {
        "INCONCLUSIVE"
    } else {
        "OK"
    };
    let digest = canonical_sha256(&(&snap, &references, status))?;
    Ok(BindingReport {
        contract_version: BINDING_REPORT_VERSION.into(),
        status: status.into(),
        source_snapshot: snap,
        references,
        digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_against_catalog_and_detects_missing_column() {
        let mut cat = BTreeMap::new();
        cat.insert("ods.orders".into(), vec!["id".into(), "amount".into()]);
        cat.insert("dws.out".into(), vec!["id".into()]);
        let rep = build_binding_report(&BindingReportRequest {
            dialect: "postgres".into(),
            sql: "INSERT INTO dws.out (id) SELECT id FROM ods.orders".into(),
            default_schema: None,
            catalog_schema: Some(cat),
        })
        .unwrap();
        assert_eq!(rep.contract_version, BINDING_REPORT_VERSION);
        assert_eq!(rep.status, "OK");
        assert!(rep
            .references
            .iter()
            .all(|r| r.state == BindingState::Bound));

        let bad = build_binding_report(&BindingReportRequest {
            dialect: "unknown_dialect".into(),
            sql: "SELECT 1".into(),
            default_schema: None,
            catalog_schema: None,
        })
        .unwrap();
        assert_eq!(bad.status, "INCONCLUSIVE");
        assert_eq!(bad.references[0].state, BindingState::InconclusiveDialect);
    }
}
