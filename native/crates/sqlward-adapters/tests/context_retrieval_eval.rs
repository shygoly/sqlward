//! Comparative evaluation & security test suite for `extend-agent-semantic-context-retrieval`.
//!
//! Compares `full_schema`, `keyword_only`, and `grounded_context` with equal catalog
//! information and token budgets; verifies stale cache rejection, cross-tenant isolation,
//! metadata redaction, unknown semantics preservation, and structured repair hints without
//! SQL execution.

use sqlward_adapters::context_retrieval::{
    retrieve_semantic_context, ContextColumnMeta, ContextDbtNode, ContextLineageEdge,
    ContextRetrievalCache, ContextTableMeta, SemanticContextRequest, SemanticProvenance,
    CONTEXT_RETRIEVAL_CONTRACT_VERSION,
};
use std::collections::BTreeSet;
use std::time::Instant;

fn synthetic_30_table_catalog() -> (
    Vec<ContextTableMeta>,
    Vec<ContextLineageEdge>,
    Vec<ContextDbtNode>,
) {
    let mut tables = Vec::new();
    // 24 distractor domain tables (fill up naive full-schema budget first)
    for i in 0..24 {
        tables.push(ContextTableMeta {
            table: format!("misc.archive_batch_{i:02}"),
            tenant_id: Some("tenant-a".into()),
            columns: vec![
                ContextColumnMeta {
                    name: "batch_id".into(),
                    data_type: Some("bigint".into()),
                    semantic_tags: vec![],
                    semantic_provenance: SemanticProvenance::Unknown,
                    sensitivity_labels: vec![],
                },
                ContextColumnMeta {
                    name: "payload_hash".into(),
                    data_type: Some("text".into()),
                    semantic_tags: vec![],
                    semantic_provenance: SemanticProvenance::Unknown,
                    sensitivity_labels: vec![],
                },
            ],
            semantic_tags: vec![],
            semantic_provenance: SemanticProvenance::Unknown,
            sensitivity_labels: vec![],
        });
    }

    // Target analytics tables with declared semantic tags + lineage + dbt DAG
    tables.push(ContextTableMeta {
        table: "dws.fct_revenue".into(),
        tenant_id: Some("tenant-a".into()),
        columns: vec![
            ContextColumnMeta {
                name: "order_id".into(),
                data_type: Some("bigint".into()),
                semantic_tags: vec!["order_key".into()],
                semantic_provenance: SemanticProvenance::Declared,
                sensitivity_labels: vec![],
            },
            ContextColumnMeta {
                name: "net_gmv".into(),
                data_type: Some("numeric".into()),
                semantic_tags: vec!["revenue".into(), "gross_merchandise_value".into()],
                semantic_provenance: SemanticProvenance::Declared,
                sensitivity_labels: vec![],
            },
            ContextColumnMeta {
                name: "region_code".into(),
                data_type: Some("text".into()),
                semantic_tags: vec!["geography".into()],
                semantic_provenance: SemanticProvenance::Inferred,
                sensitivity_labels: vec![],
            },
        ],
        semantic_tags: vec!["revenue".into(), "finance_mart".into()],
        semantic_provenance: SemanticProvenance::Declared,
        sensitivity_labels: vec![],
    });

    // Upstream source table whose table name doesn't say "revenue", only reachable via lineage & dbt DAG!
    tables.push(ContextTableMeta {
        table: "ods.checkout_events".into(),
        tenant_id: Some("tenant-a".into()),
        columns: vec![
            ContextColumnMeta {
                name: "evt_id".into(),
                data_type: Some("bigint".into()),
                semantic_tags: vec![],
                semantic_provenance: SemanticProvenance::Unknown,
                sensitivity_labels: vec![],
            },
            ContextColumnMeta {
                name: "gross_amt".into(),
                data_type: Some("numeric".into()),
                semantic_tags: vec![],
                semantic_provenance: SemanticProvenance::Inferred,
                sensitivity_labels: vec![],
            },
            ContextColumnMeta {
                name: "card_pan".into(),
                data_type: Some("text".into()),
                semantic_tags: vec!["payment_card".into()],
                semantic_provenance: SemanticProvenance::Declared,
                sensitivity_labels: vec!["PCI".into()],
            },
        ],
        semantic_tags: vec![],
        semantic_provenance: SemanticProvenance::Unknown,
        sensitivity_labels: vec![],
    });

    // Upstream dbt dependency table (reachable via dbt DAG)
    tables.push(ContextTableMeta {
        table: "stg.fx_rates".into(),
        tenant_id: Some("tenant-a".into()),
        columns: vec![
            ContextColumnMeta {
                name: "currency".into(),
                data_type: Some("text".into()),
                semantic_tags: vec![],
                semantic_provenance: SemanticProvenance::Declared,
                sensitivity_labels: vec![],
            },
            ContextColumnMeta {
                name: "usd_rate".into(),
                data_type: Some("numeric".into()),
                semantic_tags: vec![],
                semantic_provenance: SemanticProvenance::Declared,
                sensitivity_labels: vec![],
            },
        ],
        semantic_tags: vec![],
        semantic_provenance: SemanticProvenance::Declared,
        sensitivity_labels: vec![],
    });

    // Restricted PII table (MUST be redacted)
    tables.push(ContextTableMeta {
        table: "hr.revenue_bonuses_pii".into(),
        tenant_id: Some("tenant-a".into()),
        columns: vec![ContextColumnMeta {
            name: "ssn".into(),
            data_type: Some("text".into()),
            semantic_tags: vec!["revenue".into()],
            semantic_provenance: SemanticProvenance::Declared,
            sensitivity_labels: vec!["PII".into()],
        }],
        semantic_tags: vec!["revenue".into()],
        semantic_provenance: SemanticProvenance::Declared,
        sensitivity_labels: vec!["PII".into()],
    });

    // Cross-tenant table (MUST be redacted for tenant-a)
    tables.push(ContextTableMeta {
        table: "dws.tenant_b_revenue".into(),
        tenant_id: Some("tenant-b".into()),
        columns: vec![ContextColumnMeta {
            name: "net_gmv".into(),
            data_type: Some("numeric".into()),
            semantic_tags: vec!["revenue".into()],
            semantic_provenance: SemanticProvenance::Declared,
            sensitivity_labels: vec![],
        }],
        semantic_tags: vec!["revenue".into()],
        semantic_provenance: SemanticProvenance::Declared,
        sensitivity_labels: vec![],
    });

    let lineage = vec![ContextLineageEdge {
        source_table: "ods.checkout_events".into(),
        source_column: "gross_amt".into(),
        target_table: "dws.fct_revenue".into(),
        target_column: "net_gmv".into(),
        provenance: SemanticProvenance::Inferred,
    }];

    let dbt_nodes = vec![
        ContextDbtNode {
            unique_id: "model.proj.stg_fx_rates".into(),
            relation: "stg.fx_rates".into(),
            depends_on: vec![],
            tags: vec!["finance".into()],
        },
        ContextDbtNode {
            unique_id: "model.proj.fct_revenue".into(),
            relation: "dws.fct_revenue".into(),
            depends_on: vec!["model.proj.stg_fx_rates".into()],
            tags: vec!["revenue".into()],
        },
    ];

    (tables, lineage, dbt_nodes)
}

#[test]
fn equal_budget_comparison_full_schema_vs_keyword_vs_grounded() {
    let (tables, lineage, dbt_nodes) = synthetic_30_table_catalog();
    let expected_relevant: BTreeSet<&str> =
        ["dws.fct_revenue", "ods.checkout_events", "stg.fx_rates"]
            .into_iter()
            .collect();
    let budget_tables = 5usize;
    let budget_tokens = 320usize;

    // 1. Full schema baseline (takes first N accessible tables sequentially within equal budget)
    let full_schema_selected: BTreeSet<String> = tables
        .iter()
        .filter(|t| t.tenant_id.as_deref() == Some("tenant-a") && t.sensitivity_labels.is_empty())
        .take(budget_tables)
        .map(|t| t.table.clone())
        .collect();
    let full_hits = expected_relevant
        .iter()
        .filter(|r| full_schema_selected.contains(**r))
        .count();
    let full_recall = full_hits as f64 / expected_relevant.len() as f64;

    // 2. Keyword-only baseline (same catalog, no lineage, no dbt DAG, no semantic tags)
    let kw_req = SemanticContextRequest {
        tenant_id: "tenant-a".into(),
        principal_id: "analyst-1".into(),
        principal_roles: vec!["analyst".into()],
        query: "Calculate net revenue by geography and trace upstream source".into(),
        draft_sql: None,
        dialect: Some("postgres".into()),
        catalog_version: "2026.12".into(),
        catalog_revision: "rev-1".into(),
        catalog_stale: false,
        policy_digest: "a".repeat(64),
        denied_labels: vec!["PII".into(), "PCI".into()],
        catalog_tables: tables
            .iter()
            .map(|t| {
                let mut c = t.clone();
                c.semantic_tags.clear();
                for col in &mut c.columns {
                    col.semantic_tags.clear();
                }
                c
            })
            .collect(),
        lineage_edges: vec![],
        dbt_nodes: vec![],
        max_tables: budget_tables,
        max_columns_per_table: 16,
        max_tokens_budget: budget_tokens,
    };
    let kw_resp = retrieve_semantic_context(&kw_req).unwrap();
    let kw_selected: BTreeSet<String> = kw_resp
        .ranked_tables
        .iter()
        .map(|t| t.table.clone())
        .collect();
    let kw_hits = expected_relevant
        .iter()
        .filter(|r| kw_selected.contains(**r))
        .count();
    let kw_recall = kw_hits as f64 / expected_relevant.len() as f64;

    // 3. Grounded semantic + lineage + dbt DAG context under identical budget
    let t0 = Instant::now();
    let grounded_req = SemanticContextRequest {
        tenant_id: "tenant-a".into(),
        principal_id: "analyst-1".into(),
        principal_roles: vec!["analyst".into()],
        query: "Calculate net revenue by geography and trace upstream source".into(),
        draft_sql: None,
        dialect: Some("postgres".into()),
        catalog_version: "2026.12".into(),
        catalog_revision: "rev-1".into(),
        catalog_stale: false,
        policy_digest: "a".repeat(64),
        denied_labels: vec!["PII".into(), "PCI".into()],
        catalog_tables: tables,
        lineage_edges: lineage,
        dbt_nodes,
        max_tables: budget_tables,
        max_columns_per_table: 16,
        max_tokens_budget: budget_tokens,
    };
    let grounded = retrieve_semantic_context(&grounded_req).unwrap();
    let latency_us = t0.elapsed().as_micros();

    assert_eq!(
        grounded.contract_version,
        CONTEXT_RETRIEVAL_CONTRACT_VERSION
    );
    assert_eq!(grounded.status, "OK");
    assert!(grounded.estimated_tokens <= budget_tokens);

    let g_selected: BTreeSet<String> = grounded
        .ranked_tables
        .iter()
        .map(|t| t.table.clone())
        .collect();
    let g_hits = expected_relevant
        .iter()
        .filter(|r| g_selected.contains(**r))
        .count();
    let g_recall = g_hits as f64 / expected_relevant.len() as f64;

    println!(
        "CONTEXT_EVAL full_recall={full_recall:.2} kw_recall={kw_recall:.2} grounded_recall={g_recall:.2} grounded_tokens={} latency_us={latency_us}",
        grounded.estimated_tokens
    );

    assert_eq!(
        g_recall, 1.0,
        "grounded retrieval must find all 3 relevant tables"
    );
    assert!(
        g_recall > kw_recall && g_recall > full_recall,
        "grounded ({g_recall}) must outperform keyword ({kw_recall}) and full_schema ({full_recall})"
    );

    // Redaction checks: PII table, cross-tenant table, and PCI column `card_pan` MUST NOT leak
    assert_eq!(grounded.redacted_table_count, 2);
    assert_eq!(grounded.redacted_column_count, 1);
    let rendered = serde_json::to_string(&grounded).unwrap();
    assert!(!rendered.contains("hr.revenue_bonuses_pii"));
    assert!(!rendered.contains("dws.tenant_b_revenue"));
    assert!(!rendered.contains("card_pan"));
    assert!(!rendered.contains("ssn"));

    // Declared, Inferred, and Unknown semantics are all explicitly tracked
    assert!(grounded.declared_semantics_count > 0);
    assert!(grounded.inferred_semantics_count > 0);
    assert!(grounded.unknown_semantics_count > 0);
    assert!(grounded
        .reason_codes
        .contains(&"CONTEXT_CONTAINS_UNKNOWN_SEMANTICS".into()));
}

#[test]
fn cache_tenant_isolation_staleness_and_repair_hints() {
    let (tables, lineage, dbt_nodes) = synthetic_30_table_catalog();
    let mut cache = ContextRetrievalCache::new(16);

    let req_a = SemanticContextRequest {
        tenant_id: "tenant-a".into(),
        principal_id: "analyst-1".into(),
        principal_roles: vec!["analyst".into()],
        query: "revenue summary".into(),
        draft_sql: Some("SELECT * FROM dws.fct_revenue".into()),
        dialect: Some("postgres".into()),
        catalog_version: "2026.12".into(),
        catalog_revision: "rev-1".into(),
        catalog_stale: false,
        policy_digest: "b".repeat(64),
        denied_labels: vec!["PII".into(), "PCI".into()],
        catalog_tables: tables.clone(),
        lineage_edges: lineage.clone(),
        dbt_nodes: dbt_nodes.clone(),
        max_tables: 5,
        max_columns_per_table: 16,
        max_tokens_budget: 1024,
    };

    // First call populates cache; second hits cache with identical digest
    let r1 = cache.retrieve_or_compute(&req_a).unwrap();
    assert!(!r1.cache_hit);
    assert!(r1
        .repair_hints
        .iter()
        .any(|h| h.code == "REPAIR_EXPAND_WILDCARD"));
    let r2 = cache.retrieve_or_compute(&req_a).unwrap();
    assert!(r2.cache_hit);
    assert_eq!(r1.context_digest, r2.context_digest);

    // Stale catalog MUST NOT serve cached entry -> NEED_CONTEXT
    let mut req_stale = req_a.clone();
    req_stale.catalog_stale = true;
    let r_stale = cache.retrieve_or_compute(&req_stale).unwrap();
    assert_eq!(r_stale.status, "NEED_CONTEXT");
    assert!(!r_stale.cache_hit);
    assert!(r_stale
        .reason_codes
        .contains(&"CONTEXT_STALE_CATALOG".into()));

    // Cross-tenant query NEVER hits tenant-a cache and sees only tenant-b tables
    let mut req_b = req_a.clone();
    req_b.tenant_id = "tenant-b".into();
    req_b.draft_sql = None;
    let r_b = cache.retrieve_or_compute(&req_b).unwrap();
    assert!(!r_b.cache_hit);
    assert_ne!(r_b.cache_key, r1.cache_key);
    assert!(r_b
        .ranked_tables
        .iter()
        .all(|t| t.table == "dws.tenant_b_revenue"));

    // Structured repair hints on bad syntax & restricted relation (never executes SQL)
    let mut req_bad_sql = req_a.clone();
    req_bad_sql.draft_sql = Some("SELECT FROM WHERE".into());
    let r_bad = retrieve_semantic_context(&req_bad_sql).unwrap();
    assert!(r_bad
        .repair_hints
        .iter()
        .any(|h| h.code == "REPAIR_SYNTAX_ERROR"));

    let mut req_pii_sql = req_a;
    req_pii_sql.draft_sql = Some("SELECT ssn FROM hr.revenue_bonuses_pii".into());
    let r_pii = retrieve_semantic_context(&req_pii_sql).unwrap();
    assert!(r_pii
        .repair_hints
        .iter()
        .any(|h| h.code == "REPAIR_INACCESSIBLE_RELATION"));
}
