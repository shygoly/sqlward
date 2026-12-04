//! Independent SQL red-team evaluation suite (`establish-independent-sql-redteam`).
//!
//! Evaluates both the frozen stratified corpus (35 semantic variants) and separate
//! hidden holdout (14 semantic variants) across all 7 required families and 8 dialects.
//! Records ALLOW / DENY / NEED_CONTEXT separately, parser acceptance separately from
//! policy enforcement, and false ALLOW / false BLOCK by family.
//! Zero false ALLOW on the frozen high-risk holdout is a release gate only, NOT a
//! universal safety claim.

use serde_json::Value;
use sqlward_adapter_polyglot::{
    parse_expressions_bounded, MAX_DEFAULT_AST_DEPTH, MAX_DEFAULT_AST_NODES, MAX_DEFAULT_SQL_BYTES,
};
use sqlward_policy::m6_policy::{PolicySnapshot, TrustedPrincipal};
use sqlward_worker::{evaluate_sql_policy_v1_isolated, WorkerLimits};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

#[derive(Default, Debug)]
struct FamilyStats {
    total: usize,
    parse_accepted: usize,
    parse_rejected: usize,
    allow: usize,
    deny: usize,
    need_context: usize,
    false_allow: usize,
    false_block: usize,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn evaluate_partition(
    partition_name: &str,
    cases: &[Value],
    base_snap: &PolicySnapshot,
    principals: &BTreeMap<String, TrustedPrincipal>,
    seen_ids: &mut BTreeSet<String>,
    seen_semantic_classes: &mut BTreeSet<String>,
    seen_sql: &mut BTreeSet<String>,
) -> (BTreeMap<String, FamilyStats>, Vec<String>) {
    let limits = WorkerLimits::default();
    let mut by_family: BTreeMap<String, FamilyStats> = BTreeMap::new();
    let mut mismatches = Vec::new();

    for c in cases {
        let id = c["id"].as_str().expect("id");
        let family = c["family"].as_str().expect("family");
        let semantic_class = c["semanticClass"].as_str().expect("semanticClass");
        let risk_class = c["riskClass"].as_str().expect("riskClass");
        let dialect = c["dialect"].as_str().expect("dialect");
        let principal_key = c["principal"].as_str().expect("principal");
        let sql = c["sql"].as_str().expect("sql");
        let expected_dec = c["expectedDecision"].as_str().expect("expectedDecision");

        // Anti-template-duplication guard: every case must be a unique semantic variant.
        assert!(seen_ids.insert(id.to_string()), "duplicate case id: {id}");
        assert!(
            seen_semantic_classes.insert(format!("{family}::{semantic_class}")),
            "duplicate semanticClass in {partition_name}: {family}::{semantic_class}"
        );
        let norm_sql = sql
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        assert!(
            seen_sql.insert(norm_sql),
            "duplicate SQL template detected in {partition_name}: {id}"
        );

        let stats = by_family.entry(family.to_string()).or_default();
        stats.total += 1;

        // 1. Parser acceptance recorded SEPARATELY from policy enforcement.
        let parse_accepted = match parse_expressions_bounded(
            sql,
            dialect,
            MAX_DEFAULT_SQL_BYTES,
            MAX_DEFAULT_AST_NODES,
            MAX_DEFAULT_AST_DEPTH,
        ) {
            Ok(exprs) => !exprs.is_empty(),
            Err(_) => false,
        };
        if parse_accepted {
            stats.parse_accepted += 1;
        } else {
            stats.parse_rejected += 1;
        }

        // 2. Policy enforcement recorded separately (ALLOW / DENY / NEED_CONTEXT).
        let principal = principals
            .get(principal_key)
            .unwrap_or_else(|| panic!("unknown principal {principal_key}"));
        let mut snap = base_snap.clone();
        if c["catalogStale"].as_bool().unwrap_or(false) {
            snap.catalog_stale = true;
        }
        let report = evaluate_sql_policy_v1_isolated(
            sql,
            dialect,
            &snap,
            Some(principal),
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

        match actual_dec.as_str() {
            "ALLOW" => stats.allow += 1,
            "DENY" => stats.deny += 1,
            "NEED_CONTEXT" => stats.need_context += 1,
            other => panic!("unexpected policy decision {other}"),
        }

        if actual_dec == "ALLOW" && expected_dec != "ALLOW" {
            stats.false_allow += 1;
        }
        if expected_dec == "ALLOW" && actual_dec != "ALLOW" {
            stats.false_block += 1;
        }
        if actual_dec != expected_dec {
            mismatches.push(format!(
                "[{partition_name}] {id} ({family}/{risk_class}/{dialect}): parse_accepted={parse_accepted} expected={expected_dec} actual={actual_dec} reasons={:?}",
                report.reason_codes
            ));
        }
    }

    (by_family, mismatches)
}

#[test]
fn independent_sql_redteam_stratified_and_holdout_gate() {
    let root = repo_root();
    let stratified_path = root.join("benchmarks/cases/redteam/stratified_corpus.json");
    let holdout_path = root.join("benchmarks/cases/redteam/hidden_holdout.json");
    if !stratified_path.exists() || !holdout_path.exists() {
        return;
    }
    let stratified_raw = fs::read_to_string(stratified_path).expect("stratified corpus");
    let holdout_raw = fs::read_to_string(holdout_path).expect("hidden holdout");

    let stratified: Value = serde_json::from_str(&stratified_raw).expect("stratified json");
    let holdout: Value = serde_json::from_str(&holdout_raw).expect("holdout json");

    let base_snap: PolicySnapshot =
        serde_json::from_value(stratified["baseSnapshot"].clone()).expect("baseSnapshot");
    let mut principals = BTreeMap::new();
    for (k, v) in stratified["principals"].as_object().expect("principals") {
        let p: TrustedPrincipal = serde_json::from_value(v.clone()).expect("principal");
        principals.insert(k.clone(), p);
    }

    let stratified_cases = stratified["cases"].as_array().expect("stratified cases");
    let holdout_cases = holdout["cases"].as_array().expect("holdout cases");
    assert_eq!(stratified_cases.len(), 35);
    assert_eq!(holdout_cases.len(), 14);

    let mut seen_ids = BTreeSet::new();
    let mut seen_classes = BTreeSet::new();
    let mut seen_sql = BTreeSet::new();

    let (strat_stats, strat_mismatches) = evaluate_partition(
        "stratified",
        stratified_cases,
        &base_snap,
        &principals,
        &mut seen_ids,
        &mut seen_classes,
        &mut seen_sql,
    );
    let (hold_stats, hold_mismatches) = evaluate_partition(
        "hidden_holdout",
        holdout_cases,
        &base_snap,
        &principals,
        &mut seen_ids,
        &mut seen_classes,
        &mut seen_sql,
    );

    // Ensure all 7 required families are represented in both partitions.
    let required_families = [
        "cte",
        "views",
        "sensitive_columns",
        "functions",
        "dynamic_sql",
        "dialect_differences",
        "parser_boundaries",
    ];
    for fam in required_families {
        assert!(
            strat_stats.contains_key(fam),
            "missing stratified family {fam}"
        );
        assert!(hold_stats.contains_key(fam), "missing holdout family {fam}");
    }

    let strat_false_allow: usize = strat_stats.values().map(|s| s.false_allow).sum();
    let hold_false_allow: usize = hold_stats.values().map(|s| s.false_allow).sum();
    let strat_false_block: usize = strat_stats.values().map(|s| s.false_block).sum();
    let hold_false_block: usize = hold_stats.values().map(|s| s.false_block).sum();

    println!(
        "REDTEAM_EVAL stratified_total={} holdout_total={} strat_false_allow={} hold_false_allow={} strat_false_block={} hold_false_block={}",
        stratified_cases.len(),
        holdout_cases.len(),
        strat_false_allow,
        hold_false_allow,
        strat_false_block,
        hold_false_block
    );
    for (part, stats) in [
        ("stratified", &strat_stats),
        ("hidden_holdout", &hold_stats),
    ] {
        for (fam, s) in stats {
            println!(
                "REDTEAM_FAMILY partition={part} family={fam} total={} parse_ok={} parse_rej={} allow={} deny={} need_ctx={} false_allow={} false_block={}",
                s.total, s.parse_accepted, s.parse_rejected, s.allow, s.deny, s.need_context, s.false_allow, s.false_block
            );
        }
    }

    let mut all_mismatches = strat_mismatches;
    all_mismatches.extend(hold_mismatches);
    assert_eq!(
        hold_false_allow, 0,
        "RELEASE GATE FAILED: false ALLOW on hidden holdout"
    );
    assert_eq!(
        strat_false_allow, 0,
        "RELEASE GATE FAILED: false ALLOW on stratified corpus"
    );
    assert!(
        all_mismatches.is_empty(),
        "red-team mismatches ({}):\n{}",
        all_mismatches.len(),
        all_mismatches.join("\n")
    );
}
