//! Deterministic AST fact extraction from `polyglot-sql` for M6 `policy-decision/v1`.
//!
//! Never executes SQL. Enforces pre-parse byte & dynamic-template bounds, AST node limits,
//! CTE non-shadowing on qualified/write targets, T-SQL locking hint detection, and nested
//! write-CTE / side-effect escalation.

use crate::{dialect_type, parse_expressions};
use polyglot_sql::expressions::{Expression, Identifier, TableRef};
use polyglot_sql::traversal::ExpressionWalk;
use sqlward_binding::{fold_ident, graph_ident, normalize_dialect};
use sqlward_ir::{PolicyRelationRef, PolicyStatementFacts, StatementShape};
use std::collections::BTreeSet;

const LOCKING_TABLE_HINTS: &[&str] = &[
    "HOLDLOCK",
    "PAGLOCK",
    "REPEATABLEREAD",
    "ROWLOCK",
    "SERIALIZABLE",
    "TABLOCK",
    "TABLOCKX",
    "UPDLOCK",
    "XLOCK",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedPolicyFacts {
    pub dialect: String,
    pub has_dynamic_templates: bool,
    pub statements: Vec<PolicyStatementFacts>,
    pub parse_error: Option<String>,
    pub input_bounds_violation: Option<String>,
    pub ast_limit_violation: Option<String>,
    pub dialect_setting_required: bool,
}

pub fn has_dynamic_template_markers(sql: &str) -> bool {
    sql.contains("{{")
        || sql.contains("}}")
        || sql.contains("${")
        || sql.contains("%{")
        || sql.contains("<%")
        || sql.contains("%>")
}

/// Parse `sql` under `dialect` and extract parser-independent `PolicyStatementFacts` per statement.
pub fn extract_policy_facts(
    sql: &str,
    dialect: &str,
    default_schema: Option<&str>,
    max_input_bytes: usize,
    max_ast_nodes: usize,
    case_setting_provided: bool,
) -> ExtractedPolicyFacts {
    let mut out = ExtractedPolicyFacts {
        dialect: dialect.to_string(),
        has_dynamic_templates: has_dynamic_template_markers(sql),
        statements: Vec::new(),
        parse_error: None,
        input_bounds_violation: None,
        ast_limit_violation: None,
        dialect_setting_required: false,
    };

    if dialect_type(dialect).is_err() {
        return out;
    }

    if sql.len() > max_input_bytes {
        out.input_bounds_violation =
            Some("input exceeds configured static-analysis byte limit".into());
        return out;
    }

    if sql.trim().is_empty() {
        out.parse_error = Some("empty SQL input".into());
        return out;
    }

    if out.has_dynamic_templates {
        return out;
    }

    let norm_dialect = normalize_dialect(dialect).unwrap_or(dialect);

    let exprs = match parse_expressions(sql, dialect) {
        Ok(list) if !list.is_empty() => list,
        Ok(_) => {
            out.parse_error = Some("empty statement list".into());
            return out;
        }
        Err(_) => {
            out.parse_error = Some("SQL parse error".into());
            return out;
        }
    };

    let mut total_nodes = 0usize;
    for stmt in &exprs {
        total_nodes = total_nodes.saturating_add(stmt.count(|_| true));
        if total_nodes > max_ast_nodes {
            out.ast_limit_violation = Some("parsed AST exceeds configured node limit".into());
            return out;
        }
    }

    if matches!(norm_dialect, "mysql" | "tsql")
        && !case_setting_provided
        && requires_case_setting(&exprs, norm_dialect, default_schema)
    {
        out.dialect_setting_required = true;
        return out;
    }

    for (idx, stmt) in exprs.iter().enumerate() {
        out.statements
            .push(classify_statement(stmt, idx, norm_dialect, default_schema));
    }

    out
}

fn record_table_ref_variants(
    t: &TableRef,
    variants: &mut std::collections::BTreeMap<String, BTreeSet<String>>,
    non_ascii: &mut bool,
) {
    for raw in [
        Some(t.name.name.as_str()),
        t.schema.as_ref().map(|s| s.name.as_str()),
        t.catalog.as_ref().map(|c| c.name.as_str()),
    ]
    .into_iter()
    .flatten()
    {
        if !raw.is_ascii() {
            *non_ascii = true;
        }
        variants
            .entry(raw.to_ascii_lowercase())
            .or_default()
            .insert(raw.to_string());
    }
}

fn requires_case_setting(
    exprs: &[Expression],
    norm_dialect: &str,
    default_schema: Option<&str>,
) -> bool {
    let mut non_ascii = default_schema.map(|s| !s.is_ascii()).unwrap_or(false);
    for stmt in exprs {
        let mut variants: std::collections::BTreeMap<String, BTreeSet<String>> =
            std::collections::BTreeMap::new();
        match stmt {
            Expression::Insert(ins) => {
                record_table_ref_variants(&ins.table, &mut variants, &mut non_ascii)
            }
            Expression::CreateTable(ct) => {
                record_table_ref_variants(&ct.name, &mut variants, &mut non_ascii)
            }
            Expression::CreateView(cv) => {
                record_table_ref_variants(&cv.name, &mut variants, &mut non_ascii)
            }
            Expression::Update(u) => {
                record_table_ref_variants(&u.table, &mut variants, &mut non_ascii);
                for ex in &u.extra_tables {
                    record_table_ref_variants(ex, &mut variants, &mut non_ascii);
                }
            }
            Expression::Delete(d) => {
                record_table_ref_variants(&d.table, &mut variants, &mut non_ascii);
                for ex in &d.using {
                    record_table_ref_variants(ex, &mut variants, &mut non_ascii);
                }
            }
            _ => {}
        }
        for node in stmt.dfs() {
            if let Expression::Table(t) = node {
                record_table_ref_variants(t, &mut variants, &mut non_ascii);
            } else if let Expression::Column(c) = node {
                if !c.name.name.is_ascii() {
                    non_ascii = true;
                }
                variants
                    .entry(c.name.name.to_ascii_lowercase())
                    .or_default()
                    .insert(c.name.name.clone());
            }
        }
        if norm_dialect == "tsql" && non_ascii {
            return true;
        }
        if variants.values().any(|s| s.len() > 1) {
            return true;
        }
    }
    false
}

fn fold_cte_name(ident: &Identifier, dialect: &str) -> String {
    if dialect == "postgres" {
        fold_ident(&ident.name, dialect, ident.quoted)
            .unwrap_or_else(|_| ident.name.to_ascii_lowercase())
    } else if dialect == "oracle" && !ident.quoted {
        ident.name.to_ascii_uppercase()
    } else {
        graph_ident(&ident.name, dialect, ident.quoted)
            .unwrap_or_else(|_| ident.name.to_ascii_lowercase())
    }
}

fn format_table_ref(
    t: &TableRef,
    dialect: &str,
    default_schema: Option<&str>,
) -> (String, bool, bool) {
    if t.identifier_func.is_some() || t.name.name.trim().is_empty() {
        return (String::new(), false, true);
    }
    let qualified = t.schema.is_some() || t.catalog.is_some();
    let fold_part = |id: &Identifier| -> String {
        if dialect == "postgres" {
            fold_ident(&id.name, dialect, id.quoted).unwrap_or_else(|_| id.name.clone())
        } else if dialect == "oracle" {
            if id.quoted {
                id.name.clone()
            } else {
                id.name.to_ascii_uppercase()
            }
        } else {
            id.name.to_ascii_lowercase()
        }
    };
    let mut parts = Vec::new();
    if let Some(c) = &t.catalog {
        parts.push(fold_part(c));
    }
    if let Some(s) = &t.schema {
        parts.push(fold_part(s));
    } else if t.catalog.is_none() {
        if let Some(ds) = default_schema.map(str::trim).filter(|s| !s.is_empty()) {
            let ds_folded = if dialect == "oracle" {
                ds.to_ascii_uppercase()
            } else {
                ds.to_ascii_lowercase()
            };
            parts.push(ds_folded);
        }
    }
    parts.push(fold_part(&t.name));
    (parts.join("."), qualified, false)
}

fn table_has_locking_hint(t: &TableRef) -> bool {
    for hint in &t.hints {
        if let Ok(val) = serde_json::to_value(hint) {
            if json_contains_locking_hint(&val) {
                return true;
            }
        }
    }
    false
}

fn json_contains_locking_hint(val: &serde_json::Value) -> bool {
    match val {
        serde_json::Value::String(s) => {
            let up = s.trim().to_ascii_uppercase();
            LOCKING_TABLE_HINTS.contains(&up.as_str())
        }
        serde_json::Value::Array(items) => items.iter().any(json_contains_locking_hint),
        serde_json::Value::Object(map) => map.values().any(json_contains_locking_hint),
        _ => false,
    }
}

fn extract_function_name(node: &Expression) -> Option<String> {
    match node {
        Expression::Function(f) => {
            if !f.qualified_name.is_empty() {
                let joined = f
                    .qualified_name
                    .iter()
                    .map(|id| id.name.trim().to_ascii_uppercase())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(".");
                if !joined.is_empty() {
                    return Some(joined);
                }
            }
            let n = f.name.trim().to_ascii_uppercase();
            (!n.is_empty()).then_some(n)
        }
        Expression::Anonymous(a) => match a.this.as_ref() {
            Expression::Column(c) => {
                let mut parts = Vec::new();
                if let Some(t) = &c.table {
                    parts.push(t.name.trim().to_ascii_uppercase());
                }
                parts.push(c.name.name.trim().to_ascii_uppercase());
                Some(parts.join("."))
            }
            _ => None,
        },
        Expression::Count(_) => Some("COUNT".into()),
        Expression::Sum(_) => Some("SUM".into()),
        Expression::Avg(_) => Some("AVG".into()),
        Expression::Min(_) => Some("MIN".into()),
        Expression::Max(_) => Some("MAX".into()),
        Expression::Coalesce(_) => Some("COALESCE".into()),
        Expression::Concat(_) => Some("CONCAT".into()),
        Expression::ArrayAgg(_) => Some("ARRAY_AGG".into()),
        _ => None,
    }
}

#[derive(Default)]
struct ClassifyState {
    relations: Vec<PolicyRelationRef>,
    seen_relations: BTreeSet<(String, bool, bool)>,
    functions: Vec<String>,
    seen_funcs: BTreeSet<String>,
    unsupported_relation: bool,
    has_locks: bool,
    has_nested_write_cte: bool,
    has_select_into: bool,
}

fn push_table_ref(
    t: &TableRef,
    is_write_target: bool,
    dialect: &str,
    default_schema: Option<&str>,
    ctes_ref: &BTreeSet<String>,
    st: &mut ClassifyState,
) {
    if table_has_locking_hint(t) {
        st.has_locks = true;
    }
    let (canonical_key, qualified, bad) = format_table_ref(t, dialect, default_schema);
    if bad {
        st.unsupported_relation = true;
        return;
    }
    if !is_write_target && !qualified {
        let bare = fold_cte_name(&t.name, dialect);
        if ctes_ref.contains(&bare) {
            return;
        }
    }
    if st
        .seen_relations
        .insert((canonical_key.clone(), qualified, is_write_target))
    {
        st.relations.push(PolicyRelationRef {
            canonical_key,
            qualified,
            is_write_target,
        });
    }
}

fn classify_statement(
    stmt: &Expression,
    statement_index: usize,
    dialect: &str,
    default_schema: Option<&str>,
) -> PolicyStatementFacts {
    let mut ctes: BTreeSet<String> = BTreeSet::new();
    let mut st = ClassifyState::default();

    // First collect all CTE names in the statement so unqualified CTE reads are recognized,
    // while qualified tables and write targets are never shadowed.
    let collect_with = |w: &polyglot_sql::expressions::With, set: &mut BTreeSet<String>| {
        for cte in &w.ctes {
            set.insert(fold_cte_name(&cte.alias, dialect));
        }
    };
    if let Expression::Insert(ins) = stmt {
        if let Some(w) = &ins.with {
            collect_with(w, &mut ctes);
        }
    }
    if let Expression::CreateTable(ct) = stmt {
        if let Some(w) = &ct.with_cte {
            collect_with(w, &mut ctes);
        }
    }
    for node in stmt.dfs() {
        if let Expression::Select(sel) = node {
            if let Some(w) = &sel.with {
                collect_with(w, &mut ctes);
            }
        }
    }

    // Record direct write targets first (never shadowed by CTEs).
    match stmt {
        Expression::Insert(ins) => {
            push_table_ref(&ins.table, true, dialect, default_schema, &ctes, &mut st);
        }
        Expression::CreateTable(ct) => {
            push_table_ref(&ct.name, true, dialect, default_schema, &ctes, &mut st);
        }
        Expression::CreateView(cv) => {
            push_table_ref(&cv.name, true, dialect, default_schema, &ctes, &mut st);
        }
        Expression::Update(u) => {
            push_table_ref(&u.table, true, dialect, default_schema, &ctes, &mut st);
            for extra in &u.extra_tables {
                push_table_ref(extra, true, dialect, default_schema, &ctes, &mut st);
            }
        }
        Expression::Delete(d) => {
            push_table_ref(&d.table, true, dialect, default_schema, &ctes, &mut st);
            for u in &d.using {
                push_table_ref(u, false, dialect, default_schema, &ctes, &mut st);
            }
        }
        Expression::Merge(m) => {
            if let Expression::Table(t) = m.this.as_ref() {
                push_table_ref(t, true, dialect, default_schema, &ctes, &mut st);
            }
        }
        _ => {}
    }

    // Walk full AST for nested writes, locks, functions, and read Table nodes.
    let mut nested_side_effect = false;
    for (i, node) in stmt.dfs().enumerate() {
        if let Some(fn_name) = extract_function_name(node) {
            if st.seen_funcs.insert(fn_name.clone()) {
                st.functions.push(fn_name);
            }
        }
        match node {
            Expression::Table(t) => {
                let is_merge_target =
                    matches!(stmt, Expression::Merge(m) if std::ptr::eq(m.this.as_ref(), node));
                if !is_merge_target {
                    push_table_ref(t, false, dialect, default_schema, &ctes, &mut st);
                }
            }
            Expression::Select(sel) => {
                if !sel.locks.is_empty() {
                    st.has_locks = true;
                }
                if let Some(into) = &sel.into {
                    st.has_select_into = true;
                    if let Expression::Table(t) = &into.this {
                        push_table_ref(t, true, dialect, default_schema, &ctes, &mut st);
                    } else {
                        st.unsupported_relation = true;
                    }
                }
            }
            Expression::Insert(_)
            | Expression::Update(_)
            | Expression::Delete(_)
            | Expression::Merge(_)
                if i > 0 =>
            {
                st.has_nested_write_cte = true;
            }
            Expression::CreateTable(_) | Expression::CreateView(_) if i > 0 => {
                nested_side_effect = true;
            }
            _ => {}
        }
    }

    let (operation, mut shape, mut analyzable_write) = match stmt {
        Expression::Select(_) | Expression::Union(_) | Expression::Subquery(_) => {
            if st.has_select_into {
                ("SELECT_INTO".to_string(), StatementShape::Write, false)
            } else {
                ("SELECT".to_string(), StatementShape::Read, false)
            }
        }
        Expression::Insert(_) => ("INSERT".to_string(), StatementShape::Write, true),
        Expression::CreateView(_) => ("CREATE_VIEW".to_string(), StatementShape::Write, true),
        Expression::CreateTable(ct) => (
            "CREATE_TABLE".to_string(),
            StatementShape::Write,
            ct.as_select.is_some(),
        ),
        Expression::Update(_) => ("UPDATE".to_string(), StatementShape::Write, false),
        Expression::Delete(_) => ("DELETE".to_string(), StatementShape::Write, false),
        Expression::Merge(_) => ("MERGE".to_string(), StatementShape::Write, false),
        Expression::DropTable(_) | Expression::DropView(_) => {
            ("DROP".to_string(), StatementShape::SideEffect, false)
        }
        Expression::AlterTable(_) => ("ALTER".to_string(), StatementShape::SideEffect, false),
        Expression::Truncate(_) => ("TRUNCATE".to_string(), StatementShape::SideEffect, false),
        _ => (
            "UNSUPPORTED".to_string(),
            StatementShape::Unsupported,
            false,
        ),
    };

    if st.has_locks || nested_side_effect {
        shape = StatementShape::SideEffect;
        analyzable_write = false;
    } else if st.has_nested_write_cte {
        shape = StatementShape::Write;
        analyzable_write = false;
    }

    PolicyStatementFacts {
        statement_index,
        operation,
        shape,
        analyzable_write,
        relations: st.relations,
        functions: st.functions,
        unsupported_relation: st.unsupported_relation,
        has_locks: st.has_locks,
        has_nested_write_cte: st.has_nested_write_cte,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_large_stack<F, R>(f: F) -> R
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .name("policy-facts-test".into())
            .spawn(f)
            .expect("spawn")
            .join()
            .expect("join")
    }

    #[test]
    fn cte_does_not_shadow_qualified_table_or_write_target() {
        with_large_stack(|| {
            // POL-02 invariant: CTE named `payroll` must NOT shadow `hr.payroll` or write target `payroll`.
            let sql = "WITH payroll AS (SELECT id FROM ods.safe_t) INSERT INTO payroll (id) SELECT p.id FROM payroll p JOIN hr.payroll hp ON p.id = hp.id";
            let facts =
                extract_policy_facts(sql, "postgres", Some("public"), 2_000_000, 50_000, true);
            assert!(facts.parse_error.is_none());
            assert_eq!(facts.statements.len(), 1);
            let st = &facts.statements[0];
            assert_eq!(st.operation, "INSERT");
            assert_eq!(st.shape, StatementShape::Write);
            assert!(st.analyzable_write);
            let keys: Vec<(&str, bool)> = st
                .relations
                .iter()
                .map(|r| (r.canonical_key.as_str(), r.is_write_target))
                .collect();
            assert!(keys.contains(&("public.payroll", true)));
            assert!(keys.contains(&("ods.safe_t", false)));
            assert!(keys.contains(&("hr.payroll", false)));
            // Unqualified CTE read `FROM payroll p` was excluded (only write target `public.payroll` is present)
            assert_eq!(
                st.relations
                    .iter()
                    .filter(|r| r.canonical_key == "public.payroll")
                    .count(),
                1
            );
        });
    }

    #[test]
    fn tsql_locking_hint_and_for_update_escalate_to_side_effect() {
        with_large_stack(|| {
            let sql_pg = "SELECT a FROM ods.orders FOR UPDATE";
            let f_pg = extract_policy_facts(sql_pg, "postgres", None, 2_000_000, 50_000, true);
            assert!(f_pg.statements[0].has_locks);
            assert_eq!(f_pg.statements[0].shape, StatementShape::SideEffect);

            let sql_tsql = "SELECT a FROM ods.orders WITH (UPDLOCK)";
            let f_tsql = extract_policy_facts(sql_tsql, "tsql", None, 2_000_000, 50_000, true);
            assert!(f_tsql.statements[0].has_locks);
            assert_eq!(f_tsql.statements[0].shape, StatementShape::SideEffect);

            // Setting-dependent dialect with case-colliding identifiers and no explicit case setting fails closed to NEED_CONTEXT
            let f_no_ctx = extract_policy_facts(
                "SELECT a.amount FROM ods.Orders a JOIN ods.orders b ON 1=1",
                "tsql",
                None,
                2_000_000,
                50_000,
                false,
            );
            assert!(f_no_ctx.dialect_setting_required);
        });
    }

    #[test]
    fn dynamic_template_and_byte_bounds_rejected_pre_parse() {
        let dyn_facts = extract_policy_facts(
            "SELECT * FROM {{ secret_table }}",
            "postgres",
            None,
            2_000_000,
            50_000,
            true,
        );
        assert!(dyn_facts.has_dynamic_templates);

        let big_facts = extract_policy_facts("SELECT 1", "postgres", None, 4, 50_000, true);
        assert!(big_facts.input_bounds_violation.is_some());
    }
}
