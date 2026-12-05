//! AST-level expression hygiene using `polyglot-sql`:
//! - Fail-fast expression parsing & column binding at snapshot preparation time.
//! - Automatic table-alias qualification for every bare column inside `expressionSql`.
//! - Parenthesized `CASE` generation for `valueNormalization`.
//! - `customViewSql` CTE output-column & transitive physical column lineage extraction.

use crate::types::{PhysicalSchema, SemanticDiagnostic};
use polyglot_sql::expressions::Identifier;
use polyglot_sql::traversal::{transform_all, ExpressionWalk};
use polyglot_sql::{generate, parse, DialectType, Expression};
use serde_json::json;
use sqlward_adapter_polyglot::{extract_statement_column_deps, ColumnAclCatalog};
use std::collections::{BTreeMap, BTreeSet};

pub fn polyglot_dialect(dialect: &str) -> Result<DialectType, String> {
    match dialect.trim().to_ascii_lowercase().as_str() {
        "postgres" | "postgresql" | "pg" => Ok(DialectType::PostgreSQL),
        "duckdb" => Ok(DialectType::DuckDB),
        "mysql" => Ok(DialectType::MySQL),
        other => Err(format!("unsupported semantic compiler dialect: {other}")),
    }
}

/// Parse `expressionSql` as `SELECT (<expr_sql>) FROM <source_table>` and return the inner
/// `Expression` AST (unwrapping the outer `Paren` we injected).
pub fn parse_expression_ast(
    expr_sql: &str,
    source_table: &str,
    dialect: &str,
) -> Result<Expression, String> {
    let dt = polyglot_dialect(dialect)?;
    let wrapped = format!("SELECT ({expr_sql}) FROM {source_table}");
    let stmts = parse(&wrapped, dt).map_err(|e| format!("failed to parse expressionSql: {e}"))?;
    let Some(Expression::Select(sel)) = stmts.into_iter().next() else {
        return Err("expressionSql did not parse into a SELECT projection".into());
    };
    let Some(first_proj) = sel.expressions.into_iter().next() else {
        return Err("expressionSql produced empty projection".into());
    };
    Ok(unwrap_outer_paren(first_proj))
}

fn unwrap_outer_paren(expr: Expression) -> Expression {
    match expr {
        Expression::Paren(p) => p.this,
        other => other,
    }
}

/// Validate `expressionSql` against the bound logical table's valid column set.
/// Returns the deduplicated list of referenced column names (lowercased) on success,
/// or `UNKNOWN_COLUMN_IN_EXPRESSION` / `INVALID_EXPRESSION_SQL` diagnostics on failure.
pub fn validate_expression_columns(
    object_code: &str,
    table_display_name: &str,
    expr_sql: &str,
    valid_columns: &BTreeSet<String>,
    dialect: &str,
    _allowed_functions: &BTreeSet<String>,
) -> Result<Vec<String>, Vec<SemanticDiagnostic>> {
    let ast = match parse_expression_ast(expr_sql, "src_table", dialect) {
        Ok(ast) => ast,
        Err(msg) => {
            return Err(vec![SemanticDiagnostic::error(
                "INVALID_EXPRESSION_SQL",
                format!("object `{object_code}` has invalid expressionSql: {msg}"),
            )
            .with_object(object_code)]);
        }
    };

    let mut referenced = BTreeSet::new();
    let mut diagnostics = Vec::new();

    for node in ast.dfs() {
        if let Expression::Column(col) = node {
            let col_name = col.name.name.trim();
            if col_name.is_empty() || col_name == "*" {
                continue;
            }
            let norm = col_name.to_ascii_lowercase();
            if !valid_columns.contains(&norm) {
                diagnostics.push(
                    SemanticDiagnostic::error(
                        "UNKNOWN_COLUMN_IN_EXPRESSION",
                        format!(
                            "Column `{col_name}` in expressionSql for object `{object_code}` does not exist in table `{table_display_name}`"
                        ),
                    )
                    .with_object(object_code)
                    .with_suggestions(valid_columns.iter().cloned().collect())
                    .with_details(json!({
                        "objectCode": object_code,
                        "table": table_display_name,
                        "column": col_name,
                    })),
                );
            } else {
                referenced.insert(norm);
            }
        }
    }

    if !diagnostics.is_empty() {
        return Err(diagnostics);
    }

    Ok(referenced.into_iter().collect())
}

/// Qualify every bare `Expression::Column` node inside `expr_sql` with `table_alias` via AST
/// transformation (`transform_all`) and emit dialect-valid SQL via `polyglot_sql::generate`.
pub fn qualify_expression_ast(
    expr_sql: &str,
    table_alias: &str,
    dialect: &str,
) -> Result<String, String> {
    let dt = polyglot_dialect(dialect)?;
    let ast = parse_expression_ast(expr_sql, "src_table", dialect)?;
    let alias_owned = table_alias.to_string();

    let rewritten = transform_all(ast, &|node| match node {
        Expression::Column(mut col) => {
            if col.table.is_none() && col.name.name != "*" {
                col.table = Some(Identifier::new(alias_owned.clone()));
            }
            Ok(Expression::Column(col))
        }
        other => Ok(other),
    })
    .map_err(|e| format!("failed to qualify expression AST: {e}"))?;

    generate(&rewritten, dt).map_err(|e| format!("failed to generate expression SQL: {e}"))
}

/// Escape a SQL single-quoted string literal safely.
pub fn sql_string_literal(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Wrap a qualified expression in a parenthesized `CASE ((<expr>)) WHEN ... ELSE <expr> END`
/// preserving operator precedence even when `<expr>` is a complex function or arithmetic expression.
pub fn wrap_value_normalization(
    qualified_expr_sql: &str,
    rules: &BTreeMap<String, String>,
) -> String {
    if rules.is_empty() {
        return qualified_expr_sql.to_string();
    }
    let mut parts = Vec::with_capacity(rules.len());
    for (raw, normalized) in rules {
        parts.push(format!(
            "WHEN {} THEN {}",
            sql_string_literal(raw),
            sql_string_literal(normalized)
        ));
    }
    format!(
        "CASE (({qualified_expr_sql})) {} ELSE {qualified_expr_sql} END",
        parts.join(" ")
    )
}

#[derive(Debug, Clone)]
pub struct ParsedCustomView {
    pub output_columns: BTreeSet<String>,
    pub physical_columns: BTreeSet<String>,
    pub physical_tables: BTreeSet<String>,
}

/// Parse a `LogicalTable.customViewSql` statement, extract its projected output column names
/// and transitive physical column dependencies against `PhysicalSchema`.
pub fn parse_custom_view_sql(
    logical_table_id: &str,
    view_sql: &str,
    physical_schema: &PhysicalSchema,
    dialect: &str,
) -> Result<ParsedCustomView, Vec<SemanticDiagnostic>> {
    let dt = match polyglot_dialect(dialect) {
        Ok(dt) => dt,
        Err(msg) => {
            return Err(vec![SemanticDiagnostic::error("UNSUPPORTED_DIALECT", msg)]);
        }
    };

    let stmts = match parse(view_sql, dt) {
        Ok(s) if !s.is_empty() => s,
        Ok(_) => {
            return Err(vec![SemanticDiagnostic::error(
                "INVALID_CUSTOM_VIEW_SQL",
                format!("customViewSql for `{logical_table_id}` is empty"),
            )]);
        }
        Err(e) => {
            return Err(vec![SemanticDiagnostic::error(
                "INVALID_CUSTOM_VIEW_SQL",
                format!("failed to parse customViewSql for `{logical_table_id}`: {e}"),
            )]);
        }
    };

    let stmt = &stmts[0];
    let mut catalog = ColumnAclCatalog::default();
    for (tbl, cols) in physical_schema {
        catalog
            .table_columns
            .insert(tbl.to_ascii_lowercase(), cols.clone());
    }
    catalog.build_index();

    let deps = extract_statement_column_deps(stmt, dialect, None, &catalog);
    let mut physical_columns = BTreeSet::new();
    let mut physical_tables = BTreeSet::new();
    for cref in &deps.column_refs {
        let rel = cref.relation.to_ascii_lowercase();
        let col = cref.column.to_ascii_lowercase();
        physical_tables.insert(rel.clone());
        physical_columns.insert(format!("{rel}.{col}"));
    }

    let mut output_columns = BTreeSet::new();
    collect_select_output_columns(stmt, physical_schema, &mut output_columns);

    Ok(ParsedCustomView {
        output_columns,
        physical_columns,
        physical_tables,
    })
}

fn collect_select_output_columns(
    expr: &Expression,
    physical_schema: &PhysicalSchema,
    out: &mut BTreeSet<String>,
) {
    match expr {
        Expression::Select(sel) => {
            for proj in &sel.expressions {
                match proj {
                    Expression::Alias(a) => {
                        out.insert(a.alias.name.to_ascii_lowercase());
                    }
                    Expression::Column(c) => {
                        if c.name.name == "*" {
                            // Expand wildcard from FROM tables if present in physical schema
                            if let Some(from) = &sel.from {
                                for tbl_expr in &from.expressions {
                                    collect_table_columns(tbl_expr, physical_schema, out);
                                }
                            }
                        } else {
                            out.insert(c.name.name.to_ascii_lowercase());
                        }
                    }
                    Expression::Star(_) => {
                        if let Some(from) = &sel.from {
                            for tbl_expr in &from.expressions {
                                collect_table_columns(tbl_expr, physical_schema, out);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Expression::Union(u) => {
            collect_select_output_columns(&u.left, physical_schema, out);
        }
        Expression::Subquery(sq) => {
            collect_select_output_columns(&sq.this, physical_schema, out);
        }
        _ => {}
    }
}

fn collect_table_columns(
    expr: &Expression,
    physical_schema: &PhysicalSchema,
    out: &mut BTreeSet<String>,
) {
    if let Expression::Table(t) = expr {
        let mut parts = Vec::new();
        if let Some(cat) = &t.catalog {
            parts.push(cat.name.to_ascii_lowercase());
        }
        if let Some(sch) = &t.schema {
            parts.push(sch.name.to_ascii_lowercase());
        }
        parts.push(t.name.name.to_ascii_lowercase());
        let key = parts.join(".");
        if let Some(cols) = physical_schema
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == key)
            .map(|(_, v)| v)
        {
            for c in cols {
                out.insert(c.to_ascii_lowercase());
            }
        }
    }
}
