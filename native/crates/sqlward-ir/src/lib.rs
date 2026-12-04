//! Versioned semantic IR for SqlWard native core.
//!
//! Separates syntax AST (upstream-owned), semantic IR (this crate), and bound
//! lineage graphs. Unknown / unsupported nodes are first-class and must survive
//! canonical serialization — they MUST NOT disappear.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// IR schema version embedded in every document.
pub const IR_SCHEMA_VERSION: &str = "0.1.0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IrDocument {
    pub schema_version: String,
    pub dialect: String,
    pub statements: Vec<IrStatement>,
}

impl IrDocument {
    pub fn new(dialect: impl Into<String>, statements: Vec<IrStatement>) -> Self {
        Self {
            schema_version: IR_SCHEMA_VERSION.to_string(),
            dialect: dialect.into(),
            statements,
        }
    }

    /// Deterministic canonical JSON (sorted object keys via BTreeMap encoding path).
    pub fn to_canonical_json(&self) -> Result<String, serde_json::Error> {
        let value = serde_json::to_value(self)?;
        let canonical = sort_value(value);
        serde_json::to_string(&canonical)
    }

    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IrStatement {
    Select(SelectStmt),
    Insert(InsertStmt),
    CreateTableAs(CreateTableAsStmt),
    CreateView(CreateViewStmt),
    /// Explicit unsupported / unresolved AST region — must never be dropped.
    Unsupported(UnsupportedNode),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnsupportedNode {
    pub reason_code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_span: Option<SourceSpan>,
    /// Opaque upstream node type name for diagnostics (never raw SQL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_node_kind: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceSpan {
    pub start_byte: u32,
    pub end_byte: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ident {
    pub name: String,
    pub quoted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualifiedName {
    pub parts: Vec<Ident>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectStmt {
    pub projections: Vec<Projection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub from: Vec<TableRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknowns: Vec<UnsupportedNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InsertStmt {
    pub target: QualifiedName,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_columns: Vec<Ident>,
    pub source: Box<IrStatement>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateTableAsStmt {
    pub target: QualifiedName,
    pub source: Box<IrStatement>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateViewStmt {
    pub target: QualifiedName,
    pub source: Box<IrStatement>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Projection {
    pub expr: Expr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<Ident>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Expr {
    ColumnRef {
        table: Option<Ident>,
        column: Ident,
    },
    Star {
        table: Option<Ident>,
    },
    Transform {
        name: String,
        args: Vec<Expr>,
    },
    /// Expression region that cannot be typed yet — preserved explicitly.
    Unknown(UnsupportedNode),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableRef {
    pub name: QualifiedName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<Ident>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DependencyType {
    Direct,
    Indirect,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ColumnEdge {
    pub source_table: String,
    pub source_column: String,
    pub target_table: String,
    pub target_column: String,
    pub dependency_type: DependencyType,
    pub relation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transform_expr: Option<String>,
    #[serde(default)]
    pub masking_applied: bool,
    /// Source table name as typed (case preserved). Present only for mysql/tsql when the
    /// request carries `caseSensitiveRelations`; `source_table` stays the folded key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_table_as_written: Option<String>,
    /// Target table name as typed. Same presence rules as `source_table_as_written`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_table_as_written: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BoundGraph {
    pub schema_version: String,
    pub completeness: CatalogCompleteness,
    pub edges: Vec<ColumnEdge>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknowns: Vec<UnsupportedNode>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CatalogCompleteness {
    Complete,
    Partial,
    Absent,
}

/// Coarse static statement shape used by M6 `policy-decision/v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatementShape {
    Read,
    Write,
    SideEffect,
    Unsupported,
}

/// One physical relation reference extracted from a SQL statement AST for policy evaluation.
///
/// Qualified table references and physical write targets MUST never be shadowed by a CTE
/// sharing an unqualified name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyRelationRef {
    pub canonical_key: String,
    #[serde(default)]
    pub qualified: bool,
    #[serde(default)]
    pub is_write_target: bool,
}

/// Classification of a SQL function invocation extracted from the AST.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FunctionKind {
    Scalar,
    Aggregate,
    Window,
    TableValued,
    Procedure,
    #[default]
    Unknown,
}

/// Structured function call fact extracted from a SQL statement AST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyFunctionCall {
    pub name: String,
    #[serde(default)]
    pub kind: FunctionKind,
    #[serde(default)]
    pub schema_qualified: bool,
}

/// Clause/context where a physical source column is referenced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColumnDepUsage {
    Projection,
    Filter,
    Join,
    GroupBy,
    OrderBy,
    Window,
    ViewInternal,
    Wildcard,
}

/// Resolved physical source column dependency extracted for transitive column ACL.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyColumnRef {
    pub relation: String,
    pub column: String,
    pub usage: ColumnDepUsage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_view: Option<String>,
}

/// Parser-independent per-statement AST facts consumed by M6 `policy-decision/v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyStatementFacts {
    pub statement_index: usize,
    pub operation: String,
    pub shape: StatementShape,
    #[serde(default)]
    pub analyzable_write: bool,
    #[serde(default)]
    pub relations: Vec<PolicyRelationRef>,
    #[serde(default)]
    pub functions: Vec<String>,
    #[serde(default)]
    pub function_calls: Vec<PolicyFunctionCall>,
    #[serde(default)]
    pub column_refs: Vec<PolicyColumnRef>,
    #[serde(default)]
    pub unsupported_relation: bool,
    #[serde(default)]
    pub has_locks: bool,
    #[serde(default)]
    pub has_nested_write_cte: bool,
    #[serde(default)]
    pub has_dynamic_sql: bool,
    #[serde(default)]
    pub has_procedural_block: bool,
    #[serde(default)]
    pub has_table_function: bool,
    #[serde(default)]
    pub has_bind_parameters: bool,
    #[serde(default)]
    pub has_unresolved_column: bool,
    #[serde(default)]
    pub has_unresolved_view: bool,
    #[serde(default)]
    pub has_view_cycle: bool,
}

fn sort_value(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut ordered = BTreeMap::new();
            for (k, v) in map {
                ordered.insert(k, sort_value(v));
            }
            serde_json::Value::Object(ordered.into_iter().collect())
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(sort_value).collect())
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn fixture_path(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(name)
    }

    #[test]
    fn unsupported_statement_survives_roundtrip() {
        let doc = IrDocument::new(
            "postgres",
            vec![IrStatement::Unsupported(UnsupportedNode {
                reason_code: "UNSUPPORTED_AST".into(),
                message: "dynamic SQL EXECUTE IMMEDIATE not statically resolved".into(),
                source_span: Some(SourceSpan {
                    start_byte: 10,
                    end_byte: 40,
                }),
                upstream_node_kind: Some("Execute".into()),
            })],
        );
        let json = doc.to_canonical_json().expect("canonical json");
        assert!(json.contains("UNSUPPORTED"));
        assert!(json.contains("UNSUPPORTED_AST"));
        let back = IrDocument::from_json(&json).expect("parse");
        assert_eq!(back, doc);
        match &back.statements[0] {
            IrStatement::Unsupported(u) => assert_eq!(u.reason_code, "UNSUPPORTED_AST"),
            other => panic!("unsupported node disappeared: {other:?}"),
        }
    }

    #[test]
    fn unknown_expr_inside_select_cannot_disappear() {
        let doc = IrDocument::new(
            "postgres",
            vec![IrStatement::Select(SelectStmt {
                projections: vec![Projection {
                    expr: Expr::Unknown(UnsupportedNode {
                        reason_code: "UNKNOWN_EXPR".into(),
                        message: "opaque expression".into(),
                        source_span: None,
                        upstream_node_kind: Some("JsonPath".into()),
                    }),
                    alias: Some(Ident {
                        name: "x".into(),
                        quoted: false,
                    }),
                }],
                from: vec![],
                unknowns: vec![],
            })],
        );
        let json = doc.to_canonical_json().unwrap();
        let back = IrDocument::from_json(&json).unwrap();
        let IrStatement::Select(sel) = &back.statements[0] else {
            panic!("expected select");
        };
        assert!(matches!(sel.projections[0].expr, Expr::Unknown(_)));
    }

    #[test]
    fn golden_unsupported_fixture_matches() {
        let path = fixture_path("unsupported_execute.json");
        let raw = fs::read_to_string(&path).expect("fixture present");
        let expected: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let doc = IrDocument::from_json(&raw).expect("fixture parses as IrDocument");
        assert!(matches!(doc.statements[0], IrStatement::Unsupported(_)));
        let canonical: serde_json::Value =
            serde_json::from_str(&doc.to_canonical_json().unwrap()).unwrap();
        assert_eq!(canonical, sort_value(expected));
    }

    #[test]
    fn dependency_unknown_is_explicit() {
        let edge = ColumnEdge {
            source_table: "a".into(),
            source_column: "id".into(),
            target_table: "b".into(),
            target_column: "id".into(),
            dependency_type: DependencyType::Unknown,
            relation: "UNKNOWN".into(),
            transform_expr: None,
            masking_applied: false,
            source_table_as_written: None,
            target_table_as_written: None,
        };
        let json = serde_json::to_string(&edge).unwrap();
        assert!(json.contains("UNKNOWN"));
    }
}
