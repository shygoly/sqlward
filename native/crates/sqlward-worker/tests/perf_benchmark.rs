//! Native Rust performance & isolation suite (`optimize-native-wasm-performance`).
//!
//! Verifies:
//!   1. 100% parity between uncached baseline (`evaluate_sql_policy_v1_isolated`) and
//!      optimized `PreparedPolicySession` (catalog indexing + bounded IR/facts reuse).
//!   2. Strict cross-tenant isolation (`POLICY_DENIED_PRINCIPAL` on cross-tenant access).
//!   3. Stale catalog fail-closed (`POLICY_CONTEXT_STALE_CATALOG`, never cached ALLOW).
//!   4. Measured baseline vs optimized timings across 100 / 1000 / 5000-table catalogs.

use sqlward_policy::m6_policy::{
    PolicyDecision, PolicyProfile, PolicySnapshot, TrustedPrincipal, TrustedRelation,
};
use sqlward_worker::{evaluate_sql_policy_v1_isolated, PreparedPolicySession, WorkerLimits};
use std::collections::BTreeMap;
use std::time::Instant;

fn build_catalog_snapshot(table_count: usize, stale: bool) -> PolicySnapshot {
    let mut relations = BTreeMap::new();
    relations.insert(
        "ods.orders".into(),
        TrustedRelation {
            kind: "table".into(),
            sensitivity_labels: Some(vec![]),
            columns: Some(vec![
                "order_id".into(),
                "customer_id".into(),
                "amount".into(),
                "status".into(),
            ]),
            column_labels: BTreeMap::new(),
            view_sql: None,
        },
    );
    let mut cust_labels = BTreeMap::new();
    cust_labels.insert("national_id".into(), vec!["PII".into()]);
    relations.insert(
        "ods.customers".into(),
        TrustedRelation {
            kind: "table".into(),
            sensitivity_labels: Some(vec![]),
            columns: Some(vec![
                "customer_id".into(),
                "region".into(),
                "tier".into(),
                "national_id".into(),
            ]),
            column_labels: cust_labels,
            view_sql: None,
        },
    );
    relations.insert(
        "vw.cust_l1".into(),
        TrustedRelation {
            kind: "view".into(),
            sensitivity_labels: Some(vec![]),
            columns: None,
            column_labels: BTreeMap::new(),
            view_sql: Some(
                "SELECT c.customer_id, c.region, c.national_id AS id_ref FROM ods.customers c"
                    .into(),
            ),
        },
    );
    for i in 0..table_count.saturating_sub(3) {
        let mut col_labels = BTreeMap::new();
        if i % 25 == 0 {
            col_labels.insert("code".into(), vec!["PII".into()]);
        }
        relations.insert(
            format!("dim.synthetic_table_{i:04}"),
            TrustedRelation {
                kind: "table".into(),
                sensitivity_labels: Some(vec![]),
                columns: Some(vec![
                    "id".into(),
                    "code".into(),
                    "label".into(),
                    "created_at".into(),
                ]),
                column_labels: col_labels,
                view_sql: None,
            },
        );
    }

    let mut snap = PolicySnapshot::new(format!("pol-perf-{table_count}"), "1.0.0");
    snap.profile = PolicyProfile::ReadOnly;
    snap.denied_labels = vec!["PII".into()];
    snap.allowed_roles = vec!["analyst".into()];
    snap.allowed_tenants = vec!["tenant-a".into()];
    snap.catalog_version = Some(format!("cat-{table_count}"));
    snap.catalog_stale = stale;
    snap.enforce_column_acl = true;
    snap.relations = relations;
    snap
}

#[test]
fn prepared_session_parity_tenant_isolation_and_catalog_scaling() {
    let limits = WorkerLimits::default();
    let tenant_a = TrustedPrincipal {
        principal_id: "analyst-a".into(),
        tenant_id: Some("tenant-a".into()),
        roles: vec!["analyst".into()],
    };
    let tenant_b = TrustedPrincipal {
        principal_id: "analyst-b".into(),
        tenant_id: Some("tenant-b".into()),
        roles: vec!["analyst".into()],
    };

    let ordinary_sql = "SELECT o.order_id, o.amount, c.region FROM ods.orders o JOIN ods.customers c ON c.customer_id = o.customer_id WHERE o.status = 'PAID'";
    let pii_sql = "SELECT id_ref FROM vw.cust_l1";

    // 1. Parity & cross-tenant isolation & stale catalog fail-closed
    let snap100 = build_catalog_snapshot(100, false);
    let session100 = PreparedPolicySession::new("tenant-a", &snap100, &limits);

    for (sql, expected) in [
        (ordinary_sql, PolicyDecision::Allow),
        (pii_sql, PolicyDecision::Deny),
    ] {
        let base = evaluate_sql_policy_v1_isolated(
            sql,
            "postgres",
            &snap100,
            Some(&tenant_a),
            None,
            true,
            &limits,
        )
        .unwrap();
        let prep_cold = session100.evaluate(sql, "postgres", Some(&tenant_a), None, true);
        let prep_warm = session100.evaluate(sql, "postgres", Some(&tenant_a), None, true);
        assert_eq!(base.decision, expected);
        assert_eq!(prep_cold.decision, base.decision);
        assert_eq!(prep_cold.reason_codes, base.reason_codes);
        assert_eq!(
            prep_cold.policy_snapshot.digest,
            base.policy_snapshot.digest
        );
        assert_eq!(prep_warm.decision, base.decision);
        assert_eq!(prep_warm.reason_codes, base.reason_codes);
    }

    // Cross-tenant access to tenant-a session MUST fail closed with POLICY_DENIED_PRINCIPAL
    let cross = session100.evaluate(ordinary_sql, "postgres", Some(&tenant_b), None, true);
    assert_eq!(cross.decision, PolicyDecision::Deny);
    assert!(cross
        .reason_codes
        .iter()
        .any(|r| r == "POLICY_DENIED_PRINCIPAL"));

    // Stale catalog MUST fail closed with NEED_CONTEXT even inside PreparedPolicySession
    let stale_snap = build_catalog_snapshot(100, true);
    let stale_session = PreparedPolicySession::new("tenant-a", &stale_snap, &limits);
    let stale_res = stale_session.evaluate(ordinary_sql, "postgres", Some(&tenant_a), None, true);
    assert_eq!(stale_res.decision, PolicyDecision::NeedContext);
    assert!(stale_res
        .reason_codes
        .iter()
        .any(|r| r == "POLICY_CONTEXT_STALE_CATALOG"));

    // 2. Measure 100 / 1000 / 5000-table scaling (baseline vs prepared warm)
    for count in [100usize, 1000, 5000] {
        let snap = build_catalog_snapshot(count, false);
        let t_base = Instant::now();
        let iters_base = 5;
        for _ in 0..iters_base {
            let r = evaluate_sql_policy_v1_isolated(
                ordinary_sql,
                "postgres",
                &snap,
                Some(&tenant_a),
                None,
                true,
                &limits,
            )
            .unwrap();
            assert_eq!(r.decision, PolicyDecision::Allow);
        }
        let base_mean_us = t_base.elapsed().as_micros() / iters_base as u128;

        let t_prep = Instant::now();
        let session = PreparedPolicySession::new("tenant-a", &snap, &limits);
        let prep_us = t_prep.elapsed().as_micros();
        // Warm cache
        let _ = session.evaluate(ordinary_sql, "postgres", Some(&tenant_a), None, true);
        let iters_warm = 50;
        let t_warm = Instant::now();
        for _ in 0..iters_warm {
            let r = session.evaluate(ordinary_sql, "postgres", Some(&tenant_a), None, true);
            assert_eq!(r.decision, PolicyDecision::Allow);
        }
        let warm_mean_us = t_warm.elapsed().as_micros() / iters_warm as u128;

        println!(
            "PERF_NATIVE tables={count} base_mean_us={base_mean_us} prepare_us={prep_us} warm_mean_us={warm_mean_us}"
        );
    }
}
