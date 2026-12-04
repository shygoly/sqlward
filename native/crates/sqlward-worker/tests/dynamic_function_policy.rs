//! Frozen dynamic SQL & function policy suite (`harden-dynamic-sql-and-function-policy`).

use serde_json::Value;
use sqlward_policy::m6_policy::{PolicySnapshot, TrustedPrincipal};
use sqlward_worker::{evaluate_sql_policy_v1_isolated, WorkerLimits};
use std::fs;
use std::path::PathBuf;

#[test]
fn dynamic_sql_and_function_policy_frozen_suite() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/dynamic_function_policy.json");
    let raw = fs::read_to_string(&path).expect("fixture");
    let root: Value = serde_json::from_str(&raw).expect("json");
    let base_snap: PolicySnapshot =
        serde_json::from_value(root["baseSnapshot"].clone()).expect("snapshot");
    let principal: TrustedPrincipal =
        serde_json::from_value(root["principal"].clone()).expect("principal");
    let cases = root["cases"].as_array().expect("cases");
    assert!(cases.len() >= 25);

    let mut failures = Vec::new();
    let limits = WorkerLimits::default();
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let dialect = c["dialect"].as_str().unwrap();
        let sql = c["sql"].as_str().unwrap();
        let expected_dec = c["expectedDecision"].as_str().unwrap();
        let expected_reason = c["expectedReasonContains"].as_str().unwrap();

        let mut snap = base_snap.clone();
        if let Some(arr) = c["allowedFunctionsOverride"].as_array() {
            snap.allowed_functions = arr
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
        }
        // Avoid Oracle/Postgres case-collision between `ods.orders` and `ODS.ORDERS`
        snap.relations.clear();
        let rel_key = if dialect == "oracle" {
            "ODS.ORDERS"
        } else {
            "ods.orders"
        };
        snap.relations.insert(
            rel_key.into(),
            sqlward_policy::m6_policy::TrustedRelation {
                kind: "table".into(),
                sensitivity_labels: Some(vec![]),
                ..Default::default()
            },
        );

        let report = evaluate_sql_policy_v1_isolated(
            sql,
            dialect,
            &snap,
            Some(&principal),
            None,
            true,
            &limits,
        )
        .expect("policy eval");
        let actual_dec = serde_json::to_value(report.decision)
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
        if actual_dec != expected_dec {
            failures.push(format!(
                "{id}: decision expected={expected_dec} actual={actual_dec} reasons={:?}",
                report.reason_codes
            ));
        } else if !report.reason_codes.iter().any(|r| r == expected_reason) {
            failures.push(format!(
                "{id}: expected reason {expected_reason}, got {:?}",
                report.reason_codes
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "dynamic/function policy failures ({}):\n{}",
        failures.len(),
        failures.join("\n")
    );
}
