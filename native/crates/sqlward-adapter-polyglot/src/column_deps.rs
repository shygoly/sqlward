//! Transitive column dependency & multi-layer view resolution for column-level ACL.
//!
//! Tracks direct projections, WHERE/HAVING predicates, JOIN ON, GROUP BY, ORDER BY,
//! WINDOW PARTITION/ORDER BY, wildcards (`SELECT *`), nested/recursive CTEs, correlated
//! subqueries, and multi-layer views with explicit cycle detection and fail-closed
//! unresolved-view/unresolved-column signaling. Never executes SQL.

use crate::parse_expressions_bounded;
use polyglot_sql::expressions::{Column, Identifier, Select, TableRef, With};
use polyglot_sql::traversal::{find_ancestor, ExpressionWalk};
use polyglot_sql::Expression;
use sqlward_binding::{fold_ident, graph_ident, RelationBinding, ScopeEnv};
use sqlward_ir::{ColumnDepUsage, PolicyColumnRef};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const MAX_VIEW_EXPANSION_DEPTH: usize = 16;

/// Catalog & view metadata supplied by a trusted snapshot for transitive column resolution.
#[derive(Debug, Clone, Default)]
pub struct ColumnAclCatalog {
    /// Canonical relation key -> known column names (complete list for `*` and binding).
    pub table_columns: BTreeMap<String, Vec<String>>,
    /// Canonical view key -> `Some(view_sql)` if known, `None` if declared as a view without SQL.
    pub views: BTreeMap<String, Option<String>>,
    /// Optional O(1) lowercase-key -> canonical-key index for `table_columns`.
    table_columns_lower: HashMap<String, String>,
    /// Optional O(1) lowercase-key -> canonical-key index for `views`.
    views_lower: HashMap<String, String>,
}

impl ColumnAclCatalog {
    /// Build O(1) case-insensitive lookup indices for large catalogs (100/1000/5000+ tables).
    pub fn build_index(&mut self) {
        self.table_columns_lower.clear();
        self.table_columns_lower.reserve(self.table_columns.len());
        for k in self.table_columns.keys() {
            self.table_columns_lower
                .entry(k.to_ascii_lowercase())
                .or_insert_with(|| k.clone());
        }
        self.views_lower.clear();
        self.views_lower.reserve(self.views.len());
        for k in self.views.keys() {
            self.views_lower
                .entry(k.to_ascii_lowercase())
                .or_insert_with(|| k.clone());
        }
    }

    pub fn get_table_columns(&self, key: &str) -> Option<&Vec<String>> {
        if let Some(v) = self.table_columns.get(key) {
            return Some(v);
        }
        if !self.table_columns_lower.is_empty() {
            let lower = key.to_ascii_lowercase();
            return self
                .table_columns_lower
                .get(&lower)
                .and_then(|canon| self.table_columns.get(canon));
        }
        lookup_catalog_entry(&self.table_columns, key)
    }

    pub fn get_view(&self, key: &str) -> Option<&Option<String>> {
        if let Some(v) = self.views.get(key) {
            return Some(v);
        }
        if !self.views_lower.is_empty() {
            let lower = key.to_ascii_lowercase();
            return self
                .views_lower
                .get(&lower)
                .and_then(|canon| self.views.get(canon));
        }
        lookup_catalog_entry(&self.views, key)
    }
}

#[derive(Debug, Clone, Default)]
pub struct ColumnDepExtraction {
    pub column_refs: Vec<PolicyColumnRef>,
    pub unresolved_column: bool,
    pub unresolved_view: bool,
    pub view_cycle: bool,
}

/// Output column mapping for CTEs, derived subqueries, and expanded views:
/// `"alias.col"` -> list of `(base_relation, base_column, via_view)`.
type DerivedColMap = BTreeMap<String, Vec<(String, String, Option<String>)>>;

/// Extract all physical source column dependencies for a single parsed statement.
pub fn extract_statement_column_deps(
    stmt: &Expression,
    dialect: &str,
    default_schema: Option<&str>,
    catalog: &ColumnAclCatalog,
) -> ColumnDepExtraction {
    let mut out = ColumnDepExtraction::default();
    let mut visiting = BTreeSet::new();
    let mut top_withs: Vec<&With> = Vec::new();
    let query_expr = match stmt {
        Expression::Insert(ins) => {
            if let Some(w) = &ins.with {
                top_withs.push(w);
            }
            match ins.query.as_ref() {
                Some(q) => q,
                None => return out,
            }
        }
        Expression::CreateView(cv) => &cv.query,
        Expression::CreateTable(ct) => {
            if let Some(w) = &ct.with_cte {
                top_withs.push(w);
            }
            match ct.as_select.as_ref() {
                Some(q) => q,
                None => return out,
            }
        }
        other => other,
    };

    let mut refs_set: BTreeSet<PolicyColumnRef> = BTreeSet::new();
    collect_query_deps(
        query_expr,
        &top_withs,
        dialect,
        default_schema,
        catalog,
        None,
        0,
        &mut visiting,
        &mut refs_set,
        &mut out,
    );
    out.column_refs = refs_set.into_iter().collect();
    out
}

fn norm_ident(id: &Identifier, dialect: &str) -> String {
    let d = dialect.to_ascii_lowercase();
    if matches!(d.as_str(), "postgres" | "postgresql" | "pg" | "duckdb") {
        fold_ident(&id.name, dialect, id.quoted).unwrap_or_else(|_| id.name.clone())
    } else if d == "oracle" {
        if id.quoted {
            id.name.clone()
        } else {
            id.name.to_ascii_uppercase()
        }
    } else {
        graph_ident(&id.name, dialect, id.quoted).unwrap_or_else(|_| id.name.to_ascii_lowercase())
    }
}

fn norm_table_key(t: &TableRef, dialect: &str, default_schema: Option<&str>) -> String {
    let mut parts = Vec::new();
    if let Some(c) = &t.catalog {
        parts.push(norm_ident(c, dialect));
    }
    if let Some(s) = &t.schema {
        parts.push(norm_ident(s, dialect));
    } else if t.catalog.is_none() {
        if let Some(ds) = default_schema.map(str::trim).filter(|s| !s.is_empty()) {
            let folded = if dialect.eq_ignore_ascii_case("oracle") {
                ds.to_ascii_uppercase()
            } else {
                ds.to_ascii_lowercase()
            };
            parts.push(folded);
        }
    }
    parts.push(norm_ident(&t.name, dialect));
    parts.join(".")
}

fn lookup_catalog_entry<'a, T>(map: &'a BTreeMap<String, T>, key: &str) -> Option<&'a T> {
    if let Some(v) = map.get(key) {
        return Some(v);
    }
    let lower = key.to_ascii_lowercase();
    map.iter()
        .find(|(k, _)| k.to_ascii_lowercase() == lower)
        .map(|(_, v)| v)
}

fn collect_withs(expr: &Expression) -> Vec<&With> {
    let mut out = Vec::new();
    match expr {
        Expression::Select(s) => {
            if let Some(w) = &s.with {
                out.push(w);
            }
        }
        Expression::Union(u) => {
            if let Some(w) = &u.with {
                out.push(w);
            }
            out.extend(collect_withs(&u.left));
            out.extend(collect_withs(&u.right));
        }
        Expression::Intersect(i) => {
            if let Some(w) = &i.with {
                out.push(w);
            }
            out.extend(collect_withs(&i.left));
            out.extend(collect_withs(&i.right));
        }
        Expression::Except(e) => {
            if let Some(w) = &e.with {
                out.push(w);
            }
            out.extend(collect_withs(&e.left));
            out.extend(collect_withs(&e.right));
        }
        Expression::Subquery(s) => out.extend(collect_withs(&s.this)),
        Expression::Alias(a) => out.extend(collect_withs(&a.this)),
        _ => {}
    }
    out
}

fn collect_selects(expr: &Expression) -> Vec<&Select> {
    match expr {
        Expression::Select(s) => vec![s.as_ref()],
        Expression::Union(u) => {
            let mut v = collect_selects(&u.left);
            v.extend(collect_selects(&u.right));
            v
        }
        Expression::Intersect(i) => {
            let mut v = collect_selects(&i.left);
            v.extend(collect_selects(&i.right));
            v
        }
        Expression::Except(e) => {
            let mut v = collect_selects(&e.left);
            v.extend(collect_selects(&e.right));
            v
        }
        Expression::Subquery(s) => collect_selects(&s.this),
        Expression::Alias(a) => collect_selects(&a.this),
        Expression::JoinedTable(j) => collect_selects(&j.left),
        _ => vec![],
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_query_deps(
    query: &Expression,
    extra_withs: &[&With],
    dialect: &str,
    default_schema: Option<&str>,
    catalog: &ColumnAclCatalog,
    via_view: Option<&str>,
    depth: usize,
    visiting: &mut BTreeSet<String>,
    refs_set: &mut BTreeSet<PolicyColumnRef>,
    out: &mut ColumnDepExtraction,
) {
    let query_withs = collect_withs(query);
    let selects = collect_selects(query);
    for sel in selects {
        let mut scope = ScopeEnv::default();
        let mut dcols = DerivedColMap::new();
        for w in extra_withs {
            register_ctes(
                w,
                &mut scope,
                &mut dcols,
                dialect,
                default_schema,
                catalog,
                via_view,
                depth,
                visiting,
                refs_set,
                out,
            );
        }
        for w in &query_withs {
            register_ctes(
                w,
                &mut scope,
                &mut dcols,
                dialect,
                default_schema,
                catalog,
                via_view,
                depth,
                visiting,
                refs_set,
                out,
            );
        }
        if let Some(sw) = &sel.with {
            if !query_withs.iter().any(|w| std::ptr::eq(*w, sw)) {
                register_ctes(
                    sw,
                    &mut scope,
                    &mut dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    depth,
                    visiting,
                    refs_set,
                    out,
                );
            }
        }
        populate_from(
            sel,
            &mut scope,
            &mut dcols,
            dialect,
            default_schema,
            catalog,
            via_view,
            depth,
            visiting,
            refs_set,
            out,
        );

        // 1. Projections (including wildcards and window functions inside projections)
        for proj in &sel.expressions {
            if matches!(proj, Expression::Star(_)) {
                expand_star_refs(
                    proj, &scope, &dcols, dialect, catalog, via_view, refs_set, out,
                );
            } else {
                walk_expr_deps(
                    proj,
                    &scope,
                    &dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    ColumnDepUsage::Projection,
                    depth,
                    visiting,
                    refs_set,
                    out,
                );
            }
        }

        // 2. JOIN ON
        for join in &sel.joins {
            if let Some(on) = &join.on {
                walk_expr_deps(
                    on,
                    &scope,
                    &dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    ColumnDepUsage::Join,
                    depth,
                    visiting,
                    refs_set,
                    out,
                );
            }
        }
        if let Some(from) = &sel.from {
            for fe in &from.expressions {
                if let Expression::JoinedTable(jt) = fe {
                    for join in &jt.joins {
                        if let Some(on) = &join.on {
                            walk_expr_deps(
                                on,
                                &scope,
                                &dcols,
                                dialect,
                                default_schema,
                                catalog,
                                via_view,
                                ColumnDepUsage::Join,
                                depth,
                                visiting,
                                refs_set,
                                out,
                            );
                        }
                    }
                }
            }
        }

        // 3. WHERE / HAVING predicates
        if let Some(w) = &sel.where_clause {
            walk_expr_deps(
                &w.this,
                &scope,
                &dcols,
                dialect,
                default_schema,
                catalog,
                via_view,
                ColumnDepUsage::Filter,
                depth,
                visiting,
                refs_set,
                out,
            );
        }
        if let Some(h) = &sel.having {
            walk_expr_deps(
                &h.this,
                &scope,
                &dcols,
                dialect,
                default_schema,
                catalog,
                via_view,
                ColumnDepUsage::Filter,
                depth,
                visiting,
                refs_set,
                out,
            );
        }

        // 4. GROUP BY
        if let Some(gb) = &sel.group_by {
            for e in &gb.expressions {
                walk_expr_deps(
                    e,
                    &scope,
                    &dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    ColumnDepUsage::GroupBy,
                    depth,
                    visiting,
                    refs_set,
                    out,
                );
            }
        }

        // 5. ORDER BY
        if let Some(ob) = &sel.order_by {
            for o in &ob.expressions {
                walk_expr_deps(
                    &o.this,
                    &scope,
                    &dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    ColumnDepUsage::OrderBy,
                    depth,
                    visiting,
                    refs_set,
                    out,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn register_ctes(
    with: &With,
    scope: &mut ScopeEnv,
    dcols: &mut DerivedColMap,
    dialect: &str,
    default_schema: Option<&str>,
    catalog: &ColumnAclCatalog,
    via_view: Option<&str>,
    depth: usize,
    visiting: &mut BTreeSet<String>,
    refs_set: &mut BTreeSet<PolicyColumnRef>,
    out: &mut ColumnDepExtraction,
) {
    for cte in &with.ctes {
        register_derived_query(
            &cte.this,
            &cte.alias,
            &cte.columns,
            false,
            scope,
            dcols,
            dialect,
            default_schema,
            catalog,
            via_view,
            depth,
            visiting,
            refs_set,
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn populate_from(
    select: &Select,
    scope: &mut ScopeEnv,
    dcols: &mut DerivedColMap,
    dialect: &str,
    default_schema: Option<&str>,
    catalog: &ColumnAclCatalog,
    via_view: Option<&str>,
    depth: usize,
    visiting: &mut BTreeSet<String>,
    refs_set: &mut BTreeSet<PolicyColumnRef>,
    out: &mut ColumnDepExtraction,
) {
    if let Some(from) = &select.from {
        for fe in &from.expressions {
            register_from_expr(
                fe,
                scope,
                dcols,
                dialect,
                default_schema,
                catalog,
                via_view,
                depth,
                visiting,
                refs_set,
                out,
            );
        }
    }
    for j in &select.joins {
        register_from_expr(
            &j.this,
            scope,
            dcols,
            dialect,
            default_schema,
            catalog,
            via_view,
            depth,
            visiting,
            refs_set,
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn register_from_expr(
    expr: &Expression,
    scope: &mut ScopeEnv,
    dcols: &mut DerivedColMap,
    dialect: &str,
    default_schema: Option<&str>,
    catalog: &ColumnAclCatalog,
    via_view: Option<&str>,
    depth: usize,
    visiting: &mut BTreeSet<String>,
    refs_set: &mut BTreeSet<PolicyColumnRef>,
    out: &mut ColumnDepExtraction,
) {
    match expr {
        Expression::Table(t) => push_table_or_view(
            t,
            None,
            scope,
            dcols,
            dialect,
            default_schema,
            catalog,
            via_view,
            depth,
            visiting,
            refs_set,
            out,
        ),
        Expression::Alias(a) => match &a.this {
            Expression::Table(t) => {
                let alias = norm_ident(&a.alias, dialect);
                push_table_or_view(
                    t,
                    Some(alias),
                    scope,
                    dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    depth,
                    visiting,
                    refs_set,
                    out,
                );
            }
            Expression::Subquery(sq) => register_derived_query(
                &sq.this,
                &a.alias,
                &sq.column_aliases,
                true,
                scope,
                dcols,
                dialect,
                default_schema,
                catalog,
                via_view,
                depth,
                visiting,
                refs_set,
                out,
            ),
            Expression::Select(_)
            | Expression::Union(_)
            | Expression::Intersect(_)
            | Expression::Except(_) => register_derived_query(
                &a.this,
                &a.alias,
                &[],
                true,
                scope,
                dcols,
                dialect,
                default_schema,
                catalog,
                via_view,
                depth,
                visiting,
                refs_set,
                out,
            ),
            Expression::Lateral(lat) => {
                let cids: Vec<Identifier> = lat
                    .column_aliases
                    .iter()
                    .map(|c| Identifier::new(c.clone()))
                    .collect();
                register_derived_query(
                    &lat.this,
                    &a.alias,
                    &cids,
                    true,
                    scope,
                    dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    depth,
                    visiting,
                    refs_set,
                    out,
                );
            }
            _ => {}
        },
        Expression::Subquery(sq) => {
            if let Some(alias) = &sq.alias {
                register_derived_query(
                    &sq.this,
                    alias,
                    &sq.column_aliases,
                    true,
                    scope,
                    dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    depth,
                    visiting,
                    refs_set,
                    out,
                );
            }
        }
        Expression::Lateral(lat) => {
            if let Some(alias_str) = &lat.alias {
                let alias_id = Identifier {
                    name: alias_str.clone(),
                    quoted: lat.alias_quoted,
                    trailing_comments: vec![],
                    span: None,
                };
                let cids: Vec<Identifier> = lat
                    .column_aliases
                    .iter()
                    .map(|c| Identifier::new(c.clone()))
                    .collect();
                let inner = match lat.this.as_ref() {
                    Expression::Subquery(sq) => &sq.this,
                    Expression::Alias(a) => &a.this,
                    other => other,
                };
                register_derived_query(
                    inner,
                    &alias_id,
                    &cids,
                    true,
                    scope,
                    dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    depth,
                    visiting,
                    refs_set,
                    out,
                );
            }
        }
        Expression::JoinedTable(jt) => {
            register_from_expr(
                &jt.left,
                scope,
                dcols,
                dialect,
                default_schema,
                catalog,
                via_view,
                depth,
                visiting,
                refs_set,
                out,
            );
            for j in &jt.joins {
                register_from_expr(
                    &j.this,
                    scope,
                    dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    depth,
                    visiting,
                    refs_set,
                    out,
                );
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn push_table_or_view(
    t: &TableRef,
    alias_override: Option<String>,
    scope: &mut ScopeEnv,
    dcols: &mut DerivedColMap,
    dialect: &str,
    default_schema: Option<&str>,
    catalog: &ColumnAclCatalog,
    via_view: Option<&str>,
    depth: usize,
    visiting: &mut BTreeSet<String>,
    refs_set: &mut BTreeSet<PolicyColumnRef>,
    out: &mut ColumnDepExtraction,
) {
    let bare = norm_ident(&t.name, dialect);
    let effective_alias =
        alias_override.or_else(|| t.alias.as_ref().map(|a| norm_ident(a, dialect)));

    // Unqualified CTE reference
    if t.schema.is_none() && t.catalog.is_none() {
        if let Some(cte) = scope.resolve_table(&bare) {
            if cte.fqn == bare || cte.alias.as_deref() == Some(bare.as_str()) {
                let mut rel = cte.clone();
                if let Some(a) = effective_alias {
                    rel.alias = Some(a);
                }
                scope.push_relation(rel);
                return;
            }
        }
    }

    let fqn = norm_table_key(t, dialect, default_schema);

    // Check if this relation is a view in trusted metadata
    if let Some(view_sql_opt) = catalog.get_view(&fqn) {
        let canonical_view = fqn.to_ascii_lowercase();
        if visiting.contains(&canonical_view) {
            out.view_cycle = true;
            out.unresolved_view = true;
            return;
        }
        if depth >= MAX_VIEW_EXPANSION_DEPTH {
            out.unresolved_view = true;
            return;
        }
        let Some(view_sql) = view_sql_opt.as_deref().filter(|s| !s.trim().is_empty()) else {
            out.unresolved_view = true;
            return;
        };
        let Ok(exprs) = parse_expressions_bounded(view_sql, dialect, 1_000_000, 50_000, 128) else {
            out.unresolved_view = true;
            return;
        };
        if exprs.len() != 1 {
            out.unresolved_view = true;
            return;
        }
        let (view_query, explicit_view_cols) = match &exprs[0] {
            Expression::CreateView(cv) => {
                let cols: Vec<Identifier> = cv.columns.iter().map(|c| c.name.clone()).collect();
                (&cv.query, cols)
            }
            other => (other, vec![]),
        };
        visiting.insert(canonical_view.clone());
        let alias_id = Identifier::new(effective_alias.clone().unwrap_or_else(|| fqn.clone()));
        // Expand view projections into `dcols` AND capture internal view predicates/joins/orders
        register_view_expansion(
            view_query,
            &fqn,
            &alias_id,
            &explicit_view_cols,
            scope,
            dcols,
            dialect,
            default_schema,
            catalog,
            depth + 1,
            visiting,
            refs_set,
            out,
        );
        visiting.remove(&canonical_view);
        return;
    }

    let cols = catalog.get_table_columns(&fqn).cloned();
    let complete = cols.is_some();
    scope.push_relation(RelationBinding {
        fqn,
        raw_fqn: None,
        as_written: None,
        alias: effective_alias,
        columns: cols,
        complete,
    });
    let _ = via_view;
}

#[allow(clippy::too_many_arguments)]
fn register_view_expansion(
    view_query: &Expression,
    view_fqn: &str,
    alias_id: &Identifier,
    explicit_cols: &[Identifier],
    parent_scope: &mut ScopeEnv,
    parent_dcols: &mut DerivedColMap,
    dialect: &str,
    default_schema: Option<&str>,
    catalog: &ColumnAclCatalog,
    depth: usize,
    visiting: &mut BTreeSet<String>,
    refs_set: &mut BTreeSet<PolicyColumnRef>,
    out: &mut ColumnDepExtraction,
) {
    let bind_alias = norm_ident(alias_id, dialect);
    let inner_withs = collect_withs(view_query);
    let selects = collect_selects(view_query);
    if selects.is_empty() {
        out.unresolved_view = true;
        return;
    }

    let mut out_names: Vec<String> = Vec::new();
    let mut col_sources: Vec<Vec<(String, String, Option<String>)>> = Vec::new();
    let explicit_names: Vec<String> = explicit_cols
        .iter()
        .map(|c| norm_ident(c, dialect))
        .collect();

    for sel in selects {
        let mut body_scope = ScopeEnv::default();
        let mut body_dcols = DerivedColMap::new();
        for w in &inner_withs {
            register_ctes(
                w,
                &mut body_scope,
                &mut body_dcols,
                dialect,
                default_schema,
                catalog,
                Some(view_fqn),
                depth,
                visiting,
                refs_set,
                out,
            );
        }
        if let Some(sw) = &sel.with {
            if !inner_withs.iter().any(|w| std::ptr::eq(*w, sw)) {
                register_ctes(
                    sw,
                    &mut body_scope,
                    &mut body_dcols,
                    dialect,
                    default_schema,
                    catalog,
                    Some(view_fqn),
                    depth,
                    visiting,
                    refs_set,
                    out,
                );
            }
        }
        populate_from(
            sel,
            &mut body_scope,
            &mut body_dcols,
            dialect,
            default_schema,
            catalog,
            Some(view_fqn),
            depth,
            visiting,
            refs_set,
            out,
        );

        // Any WHERE / JOIN / HAVING / GROUP BY / ORDER BY inside the view definition
        // always influences rows returned by the view -> record as ViewInternal dependency!
        let mut internal_refs = BTreeSet::new();
        for join in &sel.joins {
            if let Some(on) = &join.on {
                walk_expr_deps(
                    on,
                    &body_scope,
                    &body_dcols,
                    dialect,
                    default_schema,
                    catalog,
                    Some(view_fqn),
                    ColumnDepUsage::ViewInternal,
                    depth,
                    visiting,
                    &mut internal_refs,
                    out,
                );
            }
        }
        if let Some(w) = &sel.where_clause {
            walk_expr_deps(
                &w.this,
                &body_scope,
                &body_dcols,
                dialect,
                default_schema,
                catalog,
                Some(view_fqn),
                ColumnDepUsage::ViewInternal,
                depth,
                visiting,
                &mut internal_refs,
                out,
            );
        }
        if let Some(h) = &sel.having {
            walk_expr_deps(
                &h.this,
                &body_scope,
                &body_dcols,
                dialect,
                default_schema,
                catalog,
                Some(view_fqn),
                ColumnDepUsage::ViewInternal,
                depth,
                visiting,
                &mut internal_refs,
                out,
            );
        }
        if let Some(gb) = &sel.group_by {
            for e in &gb.expressions {
                walk_expr_deps(
                    e,
                    &body_scope,
                    &body_dcols,
                    dialect,
                    default_schema,
                    catalog,
                    Some(view_fqn),
                    ColumnDepUsage::ViewInternal,
                    depth,
                    visiting,
                    &mut internal_refs,
                    out,
                );
            }
        }
        if let Some(ob) = &sel.order_by {
            for o in &ob.expressions {
                walk_expr_deps(
                    &o.this,
                    &body_scope,
                    &body_dcols,
                    dialect,
                    default_schema,
                    catalog,
                    Some(view_fqn),
                    ColumnDepUsage::ViewInternal,
                    depth,
                    visiting,
                    &mut internal_refs,
                    out,
                );
            }
        }
        for r in internal_refs {
            refs_set.insert(PolicyColumnRef {
                relation: r.relation,
                column: r.column,
                usage: ColumnDepUsage::ViewInternal,
                via_view: Some(view_fqn.to_string()),
            });
        }

        // Map view projections
        let branch_projs = extract_select_projections(
            sel,
            &body_scope,
            &body_dcols,
            dialect,
            default_schema,
            catalog,
            Some(view_fqn),
            depth,
            visiting,
            refs_set,
            out,
        );
        merge_branch_projections(
            &explicit_names,
            branch_projs,
            &mut out_names,
            &mut col_sources,
        );
    }

    for (cname, srcs) in out_names.iter().zip(col_sources) {
        let tagged: Vec<(String, String, Option<String>)> = srcs
            .into_iter()
            .map(|(t, c, _)| (t, c, Some(view_fqn.to_string())))
            .collect();
        parent_dcols.insert(format!("{bind_alias}.{cname}"), tagged.clone());
        parent_dcols.insert(format!("{view_fqn}.{cname}"), tagged);
    }
    parent_scope.push_relation(RelationBinding {
        fqn: view_fqn.to_string(),
        raw_fqn: None,
        as_written: None,
        alias: Some(bind_alias),
        columns: Some(out_names),
        complete: true,
    });
}

#[allow(clippy::too_many_arguments)]
fn register_derived_query(
    inner: &Expression,
    alias_id: &Identifier,
    col_aliases: &[Identifier],
    push_as_relation: bool,
    parent_scope: &mut ScopeEnv,
    parent_dcols: &mut DerivedColMap,
    dialect: &str,
    default_schema: Option<&str>,
    catalog: &ColumnAclCatalog,
    via_view: Option<&str>,
    depth: usize,
    visiting: &mut BTreeSet<String>,
    refs_set: &mut BTreeSet<PolicyColumnRef>,
    out: &mut ColumnDepExtraction,
) {
    let alias = norm_ident(alias_id, dialect);
    let inner_withs = collect_withs(inner);
    let selects = collect_selects(inner);
    let explicit_names: Vec<String> = col_aliases.iter().map(|c| norm_ident(c, dialect)).collect();

    let mut out_names: Vec<String> = Vec::new();
    let mut col_sources: Vec<Vec<(String, String, Option<String>)>> = Vec::new();

    for sel in selects {
        let mut body_scope = if push_as_relation {
            parent_scope.clone()
        } else {
            parent_scope.with_only_ctes()
        };
        let mut body_dcols = parent_dcols.clone();
        for w in &inner_withs {
            register_ctes(
                w,
                &mut body_scope,
                &mut body_dcols,
                dialect,
                default_schema,
                catalog,
                via_view,
                depth,
                visiting,
                refs_set,
                out,
            );
        }
        if let Some(sw) = &sel.with {
            if !inner_withs.iter().any(|w| std::ptr::eq(*w, sw)) {
                register_ctes(
                    sw,
                    &mut body_scope,
                    &mut body_dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    depth,
                    visiting,
                    refs_set,
                    out,
                );
            }
        }
        populate_from(
            sel,
            &mut body_scope,
            &mut body_dcols,
            dialect,
            default_schema,
            catalog,
            via_view,
            depth,
            visiting,
            refs_set,
            out,
        );

        // Capture filters/joins/group/order inside CTE or derived subquery!
        for join in &sel.joins {
            if let Some(on) = &join.on {
                walk_expr_deps(
                    on,
                    &body_scope,
                    &body_dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    ColumnDepUsage::Join,
                    depth,
                    visiting,
                    refs_set,
                    out,
                );
            }
        }
        if let Some(w) = &sel.where_clause {
            walk_expr_deps(
                &w.this,
                &body_scope,
                &body_dcols,
                dialect,
                default_schema,
                catalog,
                via_view,
                ColumnDepUsage::Filter,
                depth,
                visiting,
                refs_set,
                out,
            );
        }
        if let Some(h) = &sel.having {
            walk_expr_deps(
                &h.this,
                &body_scope,
                &body_dcols,
                dialect,
                default_schema,
                catalog,
                via_view,
                ColumnDepUsage::Filter,
                depth,
                visiting,
                refs_set,
                out,
            );
        }
        if let Some(gb) = &sel.group_by {
            for e in &gb.expressions {
                walk_expr_deps(
                    e,
                    &body_scope,
                    &body_dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    ColumnDepUsage::GroupBy,
                    depth,
                    visiting,
                    refs_set,
                    out,
                );
            }
        }
        if let Some(ob) = &sel.order_by {
            for o in &ob.expressions {
                walk_expr_deps(
                    &o.this,
                    &body_scope,
                    &body_dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    ColumnDepUsage::OrderBy,
                    depth,
                    visiting,
                    refs_set,
                    out,
                );
            }
        }

        let branch_projs = extract_select_projections(
            sel,
            &body_scope,
            &body_dcols,
            dialect,
            default_schema,
            catalog,
            via_view,
            depth,
            visiting,
            refs_set,
            out,
        );
        merge_branch_projections(
            &explicit_names,
            branch_projs,
            &mut out_names,
            &mut col_sources,
        );
    }

    for (cname, srcs) in out_names.iter().zip(col_sources) {
        parent_dcols.insert(format!("{alias}.{cname}"), srcs);
    }
    let rel = RelationBinding {
        fqn: alias.clone(),
        raw_fqn: None,
        as_written: None,
        alias: Some(alias.clone()),
        columns: Some(out_names),
        complete: true,
    };
    if push_as_relation {
        parent_scope.push_relation(rel);
    } else {
        parent_scope.define_cte(alias, rel);
    }
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn extract_select_projections(
    sel: &Select,
    scope: &ScopeEnv,
    dcols: &DerivedColMap,
    dialect: &str,
    default_schema: Option<&str>,
    catalog: &ColumnAclCatalog,
    via_view: Option<&str>,
    depth: usize,
    visiting: &mut BTreeSet<String>,
    _refs_set: &mut BTreeSet<PolicyColumnRef>,
    out: &mut ColumnDepExtraction,
) -> Vec<(Option<String>, Vec<(String, String, Option<String>)>)> {
    let mut res = Vec::new();
    for proj in &sel.expressions {
        if matches!(proj, Expression::Star(_)) {
            let expanded = expand_star_map(proj, scope, dcols, dialect, catalog, out);
            for (cname, srcs) in expanded {
                res.push((Some(cname), srcs));
            }
            continue;
        }
        let out_name = match proj {
            Expression::Alias(a) => Some(norm_ident(&a.alias, dialect)),
            Expression::Column(c) => Some(norm_ident(&c.name, dialect)),
            Expression::Dot(d) => Some(norm_ident(&d.field, dialect)),
            _ => None,
        };
        let mut local_refs = BTreeSet::new();
        walk_expr_deps(
            proj,
            scope,
            dcols,
            dialect,
            default_schema,
            catalog,
            via_view,
            ColumnDepUsage::Projection,
            depth,
            visiting,
            &mut local_refs,
            out,
        );
        let srcs: Vec<(String, String, Option<String>)> = local_refs
            .into_iter()
            .map(|r| (r.relation, r.column, r.via_view))
            .collect();
        res.push((out_name, srcs));
    }
    res
}

#[allow(clippy::type_complexity)]
fn merge_branch_projections(
    explicit_names: &[String],
    branch_projs: Vec<(Option<String>, Vec<(String, String, Option<String>)>)>,
    out_names: &mut Vec<String>,
    col_sources: &mut Vec<Vec<(String, String, Option<String>)>>,
) {
    if out_names.is_empty() {
        for (idx, (inferred, srcs)) in branch_projs.into_iter().enumerate() {
            let name = explicit_names
                .get(idx)
                .cloned()
                .or(inferred)
                .unwrap_or_else(|| format!("col_{idx}"));
            out_names.push(name);
            col_sources.push(srcs);
        }
    } else {
        for (idx, (_inferred, srcs)) in branch_projs.into_iter().enumerate() {
            if let Some(slot) = col_sources.get_mut(idx) {
                for item in srcs {
                    if !slot.contains(&item) {
                        slot.push(item);
                    }
                }
            }
        }
    }
}

#[allow(clippy::type_complexity)]
fn expand_star_map(
    proj: &Expression,
    scope: &ScopeEnv,
    dcols: &DerivedColMap,
    dialect: &str,
    catalog: &ColumnAclCatalog,
    out: &mut ColumnDepExtraction,
) -> Vec<(String, Vec<(String, String, Option<String>)>)> {
    let table_qual = match proj {
        Expression::Star(s) => s.table.as_ref().map(|t| norm_ident(t, dialect)),
        _ => None,
    };
    let rels: Vec<&RelationBinding> = if let Some(q) = table_qual {
        match scope.resolve_from_alias(&q) {
            Some(r) => vec![r],
            None => {
                out.unresolved_column = true;
                return vec![];
            }
        }
    } else if !scope.relations().is_empty() {
        scope.relations().iter().collect()
    } else {
        out.unresolved_column = true;
        return vec![];
    };

    let mut result = Vec::new();
    for rel in rels {
        let cols = rel
            .columns
            .clone()
            .or_else(|| catalog.get_table_columns(&rel.fqn).cloned());
        let Some(cols) = cols else {
            out.unresolved_column = true;
            continue;
        };
        let prefix = rel.alias.as_deref().unwrap_or(&rel.fqn);
        for c in cols {
            let srcs = dcols
                .get(&format!("{prefix}.{c}"))
                .or_else(|| dcols.get(&format!("{}.{c}", rel.fqn)))
                .cloned()
                .unwrap_or_else(|| vec![(rel.fqn.clone(), c.clone(), None)]);
            result.push((c, srcs));
        }
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn expand_star_refs(
    proj: &Expression,
    scope: &ScopeEnv,
    dcols: &DerivedColMap,
    dialect: &str,
    catalog: &ColumnAclCatalog,
    via_view: Option<&str>,
    refs_set: &mut BTreeSet<PolicyColumnRef>,
    out: &mut ColumnDepExtraction,
) {
    let expanded = expand_star_map(proj, scope, dcols, dialect, catalog, out);
    for (_cname, srcs) in expanded {
        for (rel, col, vv) in srcs {
            refs_set.insert(PolicyColumnRef {
                relation: rel,
                column: col,
                usage: ColumnDepUsage::Wildcard,
                via_view: vv.or_else(|| via_view.map(str::to_string)),
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_col_ref(
    col: &Column,
    scope: &ScopeEnv,
    dcols: &DerivedColMap,
    dialect: &str,
    via_view: Option<&str>,
    usage: ColumnDepUsage,
    refs_set: &mut BTreeSet<PolicyColumnRef>,
    out: &mut ColumnDepExtraction,
) {
    let col_name = norm_ident(&col.name, dialect);
    if let Some(t) = &col.table {
        let key = norm_ident(t, dialect);
        if let Some(rel) = scope.resolve_from_alias(&key) {
            if let Some(mapped) = dcols
                .get(&format!("{key}.{col_name}"))
                .or_else(|| {
                    rel.alias
                        .as_ref()
                        .and_then(|a| dcols.get(&format!("{a}.{col_name}")))
                })
                .or_else(|| dcols.get(&format!("{}.{col_name}", rel.fqn)))
            {
                for (bt, bc, vv) in mapped {
                    refs_set.insert(PolicyColumnRef {
                        relation: bt.clone(),
                        column: bc.clone(),
                        usage,
                        via_view: vv.clone().or_else(|| via_view.map(str::to_string)),
                    });
                }
                return;
            }
            refs_set.insert(PolicyColumnRef {
                relation: rel.fqn.clone(),
                column: col_name,
                usage,
                via_view: via_view.map(str::to_string),
            });
            return;
        }
        if let Some(mapped) = dcols.get(&format!("{key}.{col_name}")) {
            for (bt, bc, vv) in mapped {
                refs_set.insert(PolicyColumnRef {
                    relation: bt.clone(),
                    column: bc.clone(),
                    usage,
                    via_view: vv.clone().or_else(|| via_view.map(str::to_string)),
                });
            }
            return;
        }
        out.unresolved_column = true;
        return;
    }

    if let Some(rel) = scope.resolve_unqualified_column(&col_name) {
        if let Some(mapped) = rel
            .alias
            .as_ref()
            .and_then(|a| dcols.get(&format!("{a}.{col_name}")))
            .or_else(|| dcols.get(&format!("{}.{col_name}", rel.fqn)))
        {
            for (bt, bc, vv) in mapped {
                refs_set.insert(PolicyColumnRef {
                    relation: bt.clone(),
                    column: bc.clone(),
                    usage,
                    via_view: vv.clone().or_else(|| via_view.map(str::to_string)),
                });
            }
            return;
        }
        refs_set.insert(PolicyColumnRef {
            relation: rel.fqn.clone(),
            column: col_name,
            usage,
            via_view: via_view.map(str::to_string),
        });
    } else if !scope.relations().is_empty() {
        out.unresolved_column = true;
    }
}

fn flatten_dot_chain(expr: &Expression) -> Option<Vec<&Identifier>> {
    match expr {
        Expression::Dot(d) => {
            let mut p = flatten_dot_chain(&d.this)?;
            p.push(&d.field);
            Some(p)
        }
        Expression::Column(c) => {
            let mut p = Vec::new();
            if let Some(t) = &c.table {
                p.push(t);
            }
            p.push(&c.name);
            Some(p)
        }
        Expression::Identifier(id) => Some(vec![id]),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_expr_deps(
    expr: &Expression,
    scope: &ScopeEnv,
    dcols: &DerivedColMap,
    dialect: &str,
    default_schema: Option<&str>,
    catalog: &ColumnAclCatalog,
    via_view: Option<&str>,
    usage: ColumnDepUsage,
    depth: usize,
    visiting: &mut BTreeSet<String>,
    refs_set: &mut BTreeSet<PolicyColumnRef>,
    out: &mut ColumnDepExtraction,
) {
    if depth > 64 {
        return;
    }
    match expr {
        Expression::Column(c) => {
            resolve_col_ref(c, scope, dcols, dialect, via_view, usage, refs_set, out);
        }
        Expression::Dot(_) => {
            if let Some(parts) = flatten_dot_chain(expr) {
                if parts.len() >= 2 {
                    let col_name = norm_ident(parts[parts.len() - 1], dialect);
                    let tbl_fqn = parts[..parts.len() - 1]
                        .iter()
                        .map(|p| norm_ident(p, dialect))
                        .collect::<Vec<_>>()
                        .join(".");
                    if let Some(rel) = scope.resolve_from_alias(&tbl_fqn) {
                        if let Some(mapped) = dcols
                            .get(&format!("{tbl_fqn}.{col_name}"))
                            .or_else(|| dcols.get(&format!("{}.{col_name}", rel.fqn)))
                        {
                            for (bt, bc, vv) in mapped {
                                refs_set.insert(PolicyColumnRef {
                                    relation: bt.clone(),
                                    column: bc.clone(),
                                    usage,
                                    via_view: vv.clone().or_else(|| via_view.map(str::to_string)),
                                });
                            }
                        } else {
                            refs_set.insert(PolicyColumnRef {
                                relation: rel.fqn.clone(),
                                column: col_name,
                                usage,
                                via_view: via_view.map(str::to_string),
                            });
                        }
                        return;
                    }
                    out.unresolved_column = true;
                }
            }
        }
        Expression::WindowFunction(wf) => {
            walk_expr_deps(
                &wf.this,
                scope,
                dcols,
                dialect,
                default_schema,
                catalog,
                via_view,
                usage,
                depth + 1,
                visiting,
                refs_set,
                out,
            );
            for p in &wf.over.partition_by {
                walk_expr_deps(
                    p,
                    scope,
                    dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    ColumnDepUsage::Window,
                    depth + 1,
                    visiting,
                    refs_set,
                    out,
                );
            }
            for o in &wf.over.order_by {
                walk_expr_deps(
                    &o.this,
                    scope,
                    dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    ColumnDepUsage::Window,
                    depth + 1,
                    visiting,
                    refs_set,
                    out,
                );
            }
        }
        Expression::Subquery(sq) => {
            walk_correlated_subquery_deps(
                &sq.this,
                scope,
                dcols,
                dialect,
                default_schema,
                catalog,
                via_view,
                usage,
                depth + 1,
                visiting,
                refs_set,
                out,
            );
        }
        Expression::Exists(ex) => {
            walk_correlated_subquery_deps(
                &ex.this,
                scope,
                dcols,
                dialect,
                default_schema,
                catalog,
                via_view,
                ColumnDepUsage::Filter,
                depth + 1,
                visiting,
                refs_set,
                out,
            );
        }
        Expression::In(in_expr) => {
            walk_expr_deps(
                &in_expr.this,
                scope,
                dcols,
                dialect,
                default_schema,
                catalog,
                via_view,
                usage,
                depth + 1,
                visiting,
                refs_set,
                out,
            );
            for e in &in_expr.expressions {
                walk_expr_deps(
                    e,
                    scope,
                    dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    usage,
                    depth + 1,
                    visiting,
                    refs_set,
                    out,
                );
            }
            if let Some(q) = &in_expr.query {
                walk_correlated_subquery_deps(
                    q,
                    scope,
                    dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    ColumnDepUsage::Filter,
                    depth + 1,
                    visiting,
                    refs_set,
                    out,
                );
            }
        }
        Expression::Select(_)
        | Expression::Union(_)
        | Expression::Intersect(_)
        | Expression::Except(_) => {
            walk_correlated_subquery_deps(
                expr,
                scope,
                dcols,
                dialect,
                default_schema,
                catalog,
                via_view,
                usage,
                depth + 1,
                visiting,
                refs_set,
                out,
            );
        }
        other => {
            for node in other.dfs().skip(1) {
                let inside_special = find_ancestor(other, node, |a| {
                    !std::ptr::eq(a, other)
                        && matches!(
                            a,
                            Expression::Select(_)
                                | Expression::Subquery(_)
                                | Expression::Union(_)
                                | Expression::Intersect(_)
                                | Expression::Except(_)
                                | Expression::Exists(_)
                                | Expression::WindowFunction(_)
                                | Expression::Dot(_)
                        )
                })
                .is_some();
                if inside_special {
                    continue;
                }
                match node {
                    Expression::Column(_)
                    | Expression::Dot(_)
                    | Expression::WindowFunction(_)
                    | Expression::Subquery(_)
                    | Expression::Exists(_)
                    | Expression::In(_)
                    | Expression::Select(_)
                    | Expression::Union(_)
                    | Expression::Intersect(_)
                    | Expression::Except(_) => {
                        walk_expr_deps(
                            node,
                            scope,
                            dcols,
                            dialect,
                            default_schema,
                            catalog,
                            via_view,
                            usage,
                            depth + 1,
                            visiting,
                            refs_set,
                            out,
                        );
                    }
                    _ => {}
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_correlated_subquery_deps(
    query: &Expression,
    outer_scope: &ScopeEnv,
    outer_dcols: &DerivedColMap,
    dialect: &str,
    default_schema: Option<&str>,
    catalog: &ColumnAclCatalog,
    via_view: Option<&str>,
    usage: ColumnDepUsage,
    depth: usize,
    visiting: &mut BTreeSet<String>,
    refs_set: &mut BTreeSet<PolicyColumnRef>,
    out: &mut ColumnDepExtraction,
) {
    let inner_withs = collect_withs(query);
    for sel in collect_selects(query) {
        let mut child_scope = outer_scope.clone();
        let mut child_dcols = outer_dcols.clone();
        for w in &inner_withs {
            register_ctes(
                w,
                &mut child_scope,
                &mut child_dcols,
                dialect,
                default_schema,
                catalog,
                via_view,
                depth,
                visiting,
                refs_set,
                out,
            );
        }
        populate_from(
            sel,
            &mut child_scope,
            &mut child_dcols,
            dialect,
            default_schema,
            catalog,
            via_view,
            depth,
            visiting,
            refs_set,
            out,
        );
        for p in &sel.expressions {
            if matches!(p, Expression::Star(_)) {
                expand_star_refs(
                    p,
                    &child_scope,
                    &child_dcols,
                    dialect,
                    catalog,
                    via_view,
                    refs_set,
                    out,
                );
            } else {
                walk_expr_deps(
                    p,
                    &child_scope,
                    &child_dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    usage,
                    depth + 1,
                    visiting,
                    refs_set,
                    out,
                );
            }
        }
        if let Some(w) = &sel.where_clause {
            walk_expr_deps(
                &w.this,
                &child_scope,
                &child_dcols,
                dialect,
                default_schema,
                catalog,
                via_view,
                ColumnDepUsage::Filter,
                depth + 1,
                visiting,
                refs_set,
                out,
            );
        }
        for j in &sel.joins {
            if let Some(on) = &j.on {
                walk_expr_deps(
                    on,
                    &child_scope,
                    &child_dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    ColumnDepUsage::Join,
                    depth + 1,
                    visiting,
                    refs_set,
                    out,
                );
            }
        }
        if let Some(h) = &sel.having {
            walk_expr_deps(
                &h.this,
                &child_scope,
                &child_dcols,
                dialect,
                default_schema,
                catalog,
                via_view,
                ColumnDepUsage::Filter,
                depth + 1,
                visiting,
                refs_set,
                out,
            );
        }
        if let Some(gb) = &sel.group_by {
            for e in &gb.expressions {
                walk_expr_deps(
                    e,
                    &child_scope,
                    &child_dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    ColumnDepUsage::GroupBy,
                    depth + 1,
                    visiting,
                    refs_set,
                    out,
                );
            }
        }
        if let Some(ob) = &sel.order_by {
            for o in &ob.expressions {
                walk_expr_deps(
                    &o.this,
                    &child_scope,
                    &child_dcols,
                    dialect,
                    default_schema,
                    catalog,
                    via_view,
                    ColumnDepUsage::OrderBy,
                    depth + 1,
                    visiting,
                    refs_set,
                    out,
                );
            }
        }
    }
}
