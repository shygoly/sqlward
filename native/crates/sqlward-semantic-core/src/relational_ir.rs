//! Versioned Typed Relational Plan IR (`add-relational-plan-ir`).
//!
//! Represents a typed relational DAG with stable node/column IDs, typed expressions,
//! relational operators (`Scan`, `Project`, `Filter`, `Join`, `Aggregate`, `Union`,
//! `Sort`, `Limit`, and explicit non-executable `Unsupported`), validation, canonical
//! digesting, and deterministic SQL lowering with IR column-level lineage tracking.

use crate::canonical::{canonical_sha256_digest, normalize_identifier, normalize_qualified_name};
use crate::catalog::{
    check_type_compatibility, CanonicalDataType, TypeCompatibility, TypedSchemaCatalog,
};
use crate::v1::{AggregationKind, Cardinality, JoinType, SemanticDiagnostic, SortDirection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const RELATIONAL_PLAN_IR_VERSION: &str = "1.0.0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanColumn {
    pub col_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_type: Option<CanonicalDataType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nullable: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_columns: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PredicateOp {
    Eq,
    Neq,
    NullSafeEq,
    Gt,
    Gte,
    Lt,
    Lte,
    And,
    Or,
    Not,
    IsNull,
    IsNotNull,
    Like,
    In,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseBranch {
    pub when: TypedExpr,
    pub then: TypedExpr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TypedExpr {
    Literal {
        value: Value,
        #[serde(default, rename = "dataType", skip_serializing_if = "Option::is_none")]
        data_type: Option<CanonicalDataType>,
    },
    Column {
        #[serde(rename = "nodeId")]
        node_id: String,
        #[serde(rename = "colId")]
        col_id: String,
        name: String,
        #[serde(default, rename = "dataType", skip_serializing_if = "Option::is_none")]
        data_type: Option<CanonicalDataType>,
    },
    Function {
        name: String,
        args: Vec<TypedExpr>,
        #[serde(
            default,
            rename = "returnType",
            skip_serializing_if = "Option::is_none"
        )]
        return_type: Option<CanonicalDataType>,
    },
    Cast {
        expr: Box<TypedExpr>,
        #[serde(rename = "targetType")]
        target_type: CanonicalDataType,
        #[serde(default)]
        validated: bool,
    },
    Predicate {
        op: PredicateOp,
        left: Box<TypedExpr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        right: Option<Box<TypedExpr>>,
    },
    Case {
        branches: Vec<CaseBranch>,
        #[serde(default, rename = "elseExpr", skip_serializing_if = "Option::is_none")]
        else_expr: Option<Box<TypedExpr>>,
        #[serde(
            default,
            rename = "resultType",
            skip_serializing_if = "Option::is_none"
        )]
        result_type: Option<CanonicalDataType>,
    },
    Aggregate {
        func: AggregationKind,
        expr: Box<TypedExpr>,
        #[serde(default)]
        distinct: bool,
        #[serde(
            default,
            rename = "returnType",
            skip_serializing_if = "Option::is_none"
        )]
        return_type: Option<CanonicalDataType>,
    },
    /// Explicitly marks an unlowered dialect-specific raw expression boundary.
    DialectRaw {
        dialect: String,
        sql: String,
        #[serde(default, rename = "referencedColumns")]
        referenced_columns: Vec<String>,
        #[serde(
            default,
            rename = "returnType",
            skip_serializing_if = "Option::is_none"
        )]
        return_type: Option<CanonicalDataType>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectItem {
    pub col_id: String,
    pub alias: String,
    pub expr: TypedExpr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinKeyPair {
    pub left_col_id: String,
    pub right_col_id: String,
    #[serde(default)]
    pub null_safe: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SortKey {
    pub expr: TypedExpr,
    #[serde(default)]
    pub direction: SortDirection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PlanOp {
    Scan {
        relation: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alias: Option<String>,
    },
    Project {
        input: String,
        items: Vec<ProjectItem>,
    },
    Filter {
        input: String,
        predicate: TypedExpr,
    },
    Join {
        left: String,
        right: String,
        #[serde(rename = "joinType")]
        join_type: JoinType,
        #[serde(rename = "onKeys")]
        on_keys: Vec<JoinKeyPair>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cardinality: Option<Cardinality>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        grain: Vec<String>,
    },
    Aggregate {
        input: String,
        #[serde(rename = "groupBy")]
        group_by: Vec<ProjectItem>,
        aggregates: Vec<ProjectItem>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        grain: Vec<String>,
    },
    Union {
        inputs: Vec<String>,
        #[serde(default)]
        all: bool,
    },
    Sort {
        input: String,
        #[serde(rename = "orderBy")]
        order_by: Vec<SortKey>,
    },
    Limit {
        input: String,
        count: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        offset: Option<u64>,
    },
    Unsupported {
        kind: String,
        reason: String,
    },
}

impl PlanOp {
    pub fn input_ids(&self) -> Vec<&str> {
        match self {
            Self::Scan { .. } | Self::Unsupported { .. } => Vec::new(),
            Self::Project { input, .. }
            | Self::Filter { input, .. }
            | Self::Aggregate { input, .. }
            | Self::Sort { input, .. }
            | Self::Limit { input, .. } => vec![input.as_str()],
            Self::Join { left, right, .. } => vec![left.as_str(), right.as_str()],
            Self::Union { inputs, .. } => inputs.iter().map(String::as_str).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanNode {
    pub node_id: String,
    pub op: PlanOp,
    #[serde(default)]
    pub output_schema: Vec<PlanColumn>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelationalPlanIr {
    pub schema_version: String,
    pub plan_id: String,
    pub dialect: String,
    pub root_node_id: String,
    pub nodes: Vec<PlanNode>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub provenance: BTreeMap<String, Value>,
}

impl RelationalPlanIr {
    pub fn canonical_digest(&self) -> Result<String, serde_json::Error> {
        canonical_sha256_digest(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanValidationReport {
    pub valid: bool,
    pub executable: bool,
    pub plan_digest: String,
    pub diagnostics: Vec<SemanticDiagnostic>,
}

/// Validate acyclicity, node/column references, catalog presence, join key type compatibility,
/// grain constraints, and unsupported operators before SQL lowering.
pub fn validate_relational_plan(
    plan: &RelationalPlanIr,
    catalog: Option<&TypedSchemaCatalog>,
) -> PlanValidationReport {
    let mut diagnostics = Vec::new();
    let plan_digest = plan
        .canonical_digest()
        .unwrap_or_else(|_| "sha256:error".to_string());

    if plan.schema_version != RELATIONAL_PLAN_IR_VERSION {
        diagnostics.push(SemanticDiagnostic::error(
            "UNSUPPORTED_PLAN_IR_VERSION",
            format!(
                "Unsupported relational plan IR schemaVersion `{}` (expected `{}`)",
                plan.schema_version, RELATIONAL_PLAN_IR_VERSION
            ),
        ));
    }

    let mut node_map: BTreeMap<&str, &PlanNode> = BTreeMap::new();
    for node in &plan.nodes {
        if node_map.insert(node.node_id.as_str(), node).is_some() {
            diagnostics.push(SemanticDiagnostic::error(
                "PLAN_DUPLICATE_NODE_ID",
                format!("Duplicate nodeId `{}` in RelationalPlanIr", node.node_id),
            ));
        }
    }

    if !node_map.contains_key(plan.root_node_id.as_str()) {
        diagnostics.push(SemanticDiagnostic::error(
            "PLAN_MISSING_ROOT_NODE",
            format!(
                "Root nodeId `{}` does not exist in plan.nodes",
                plan.root_node_id
            ),
        ));
    }

    // Check input references & DAG acyclicity
    let mut has_unsupported = false;
    for node in &plan.nodes {
        for input_id in node.op.input_ids() {
            if !node_map.contains_key(input_id) {
                diagnostics.push(
                    SemanticDiagnostic::error(
                        "PLAN_MISSING_NODE_REF",
                        format!(
                            "Node `{}` references missing input node `{input_id}`",
                            node.node_id
                        ),
                    )
                    .with_object(&node.node_id),
                );
            }
        }
        if let PlanOp::Unsupported { kind, reason } = &node.op {
            has_unsupported = true;
            diagnostics.push(
                SemanticDiagnostic::error(
                    "PLAN_UNSUPPORTED_OPERATOR",
                    format!(
                        "Node `{}` uses unsupported operator `{kind}`: {reason}",
                        node.node_id
                    ),
                )
                .with_object(&node.node_id),
            );
        }
    }

    if detect_plan_cycle(&node_map) {
        diagnostics.push(SemanticDiagnostic::error(
            "PLAN_CYCLE_DETECTED",
            "RelationalPlanIr node graph contains a cycle",
        ));
    }

    // Validate per-node schema, catalog presence, expressions, and join key types
    let mut node_col_index: BTreeMap<&str, BTreeMap<&str, &PlanColumn>> = BTreeMap::new();
    for node in &plan.nodes {
        let mut cols = BTreeMap::new();
        for c in &node.output_schema {
            if cols.insert(c.col_id.as_str(), c).is_some() {
                diagnostics.push(
                    SemanticDiagnostic::error(
                        "PLAN_DUPLICATE_COLUMN_ID",
                        format!(
                            "Node `{}` declares duplicate colId `{}`",
                            node.node_id, c.col_id
                        ),
                    )
                    .with_object(&node.node_id),
                );
            }
        }
        node_col_index.insert(node.node_id.as_str(), cols);
    }

    for node in &plan.nodes {
        match &node.op {
            PlanOp::Scan { relation, .. } => {
                if let Some(cat) = catalog {
                    let Some(tbl) = cat.find_table(relation) else {
                        diagnostics.push(
                            SemanticDiagnostic::error(
                                "PLAN_UNKNOWN_RELATION",
                                format!(
                                    "Scan node `{}` references relation `{relation}` absent from catalog",
                                    node.node_id
                                ),
                            )
                            .with_object(&node.node_id),
                        );
                        continue;
                    };
                    for col in &node.output_schema {
                        let norm = normalize_identifier(
                            &col.name,
                            &cat.dialect,
                            col.name.starts_with('"'),
                        );
                        if tbl
                            .columns
                            .iter()
                            .all(|c| c.canonical_name(&cat.dialect) != norm)
                        {
                            diagnostics.push(
                                SemanticDiagnostic::error(
                                    "PLAN_MISSING_COLUMN_REF",
                                    format!(
                                        "Scan node `{}` references absent column `{}` on `{relation}`",
                                        node.node_id, col.name
                                    ),
                                )
                                .with_object(&node.node_id)
                                .with_details(json!({"nodeId": node.node_id, "column": col.name})),
                            );
                        }
                    }
                }
            }
            PlanOp::Project { input, items } => {
                for item in items {
                    validate_expr(
                        &node.node_id,
                        &item.expr,
                        &[input.as_str()],
                        &node_col_index,
                        &plan.dialect,
                        &mut diagnostics,
                    );
                }
            }
            PlanOp::Filter { input, predicate } => {
                validate_expr(
                    &node.node_id,
                    predicate,
                    &[input.as_str()],
                    &node_col_index,
                    &plan.dialect,
                    &mut diagnostics,
                );
            }
            PlanOp::Join {
                left,
                right,
                on_keys,
                cardinality,
                ..
            } => {
                if on_keys.is_empty() {
                    diagnostics.push(
                        SemanticDiagnostic::error(
                            "PLAN_EMPTY_JOIN_KEYS",
                            format!("Join node `{}` has no join keys", node.node_id),
                        )
                        .with_object(&node.node_id),
                    );
                }
                if matches!(
                    cardinality,
                    Some(Cardinality::OneToMany | Cardinality::ManyToMany)
                ) {
                    diagnostics.push(
                        SemanticDiagnostic::error(
                            "PLAN_JOIN_GRAIN_RISK",
                            format!(
                                "Join node `{}` has fan-out cardinality `{}` without explicit grain resolution",
                                node.node_id,
                                cardinality.unwrap().as_str()
                            ),
                        )
                        .with_object(&node.node_id),
                    );
                }
                let lcols = node_col_index.get(left.as_str());
                let rcols = node_col_index.get(right.as_str());
                for k in on_keys {
                    let lc = lcols.and_then(|m| m.get(k.left_col_id.as_str())).copied();
                    let rc = rcols.and_then(|m| m.get(k.right_col_id.as_str())).copied();
                    if lc.is_none() {
                        diagnostics.push(
                            SemanticDiagnostic::error(
                                "PLAN_MISSING_COLUMN_REF",
                                format!(
                                    "Join node `{}` left key `{}` not found on input `{left}`",
                                    node.node_id, k.left_col_id
                                ),
                            )
                            .with_object(&node.node_id),
                        );
                    }
                    if rc.is_none() {
                        diagnostics.push(
                            SemanticDiagnostic::error(
                                "PLAN_MISSING_COLUMN_REF",
                                format!(
                                    "Join node `{}` right key `{}` not found on input `{right}`",
                                    node.node_id, k.right_col_id
                                ),
                            )
                            .with_object(&node.node_id),
                        );
                    }
                    if let (Some(lcol), Some(rcol)) = (lc, rc) {
                        if let (Some(lt), Some(rt)) = (&lcol.data_type, &rcol.data_type) {
                            let c1 = check_type_compatibility(Some(lt), Some(rt));
                            let c2 = check_type_compatibility(Some(rt), Some(lt));
                            if !matches!(
                                c1,
                                TypeCompatibility::Exact | TypeCompatibility::WideningSafe
                            ) && !matches!(
                                c2,
                                TypeCompatibility::Exact | TypeCompatibility::WideningSafe
                            ) {
                                diagnostics.push(
                                    SemanticDiagnostic::error(
                                        "PLAN_JOIN_KEY_TYPE_MISMATCH",
                                        format!(
                                            "Join node `{}` joins incompatible key types `{}` ({:?}) and `{}` ({:?})",
                                            node.node_id, lcol.name, lt, rcol.name, rt
                                        ),
                                    )
                                    .with_object(&node.node_id)
                                    .with_details(json!({
                                        "nodeId": node.node_id,
                                        "leftColId": lcol.col_id,
                                        "rightColId": rcol.col_id,
                                    })),
                                );
                            }
                        }
                    }
                }
            }
            PlanOp::Aggregate {
                input,
                group_by,
                aggregates,
                ..
            } => {
                for g in group_by {
                    validate_expr(
                        &node.node_id,
                        &g.expr,
                        &[input.as_str()],
                        &node_col_index,
                        &plan.dialect,
                        &mut diagnostics,
                    );
                }
                for a in aggregates {
                    validate_expr(
                        &node.node_id,
                        &a.expr,
                        &[input.as_str()],
                        &node_col_index,
                        &plan.dialect,
                        &mut diagnostics,
                    );
                }
            }
            PlanOp::Union { inputs, .. } => {
                if inputs.len() < 2 {
                    diagnostics.push(SemanticDiagnostic::error(
                        "PLAN_INVALID_UNION",
                        format!("Union node `{}` requires at least 2 inputs", node.node_id),
                    ));
                } else if let Some(first) = node_map.get(inputs[0].as_str()) {
                    let expected_arity = first.output_schema.len();
                    for other_id in &inputs[1..] {
                        if let Some(other) = node_map.get(other_id.as_str()) {
                            if other.output_schema.len() != expected_arity {
                                diagnostics.push(SemanticDiagnostic::error(
                                    "PLAN_UNION_ARITY_MISMATCH",
                                    format!(
                                        "Union node `{}` input `{other_id}` has {} columns, expected {expected_arity}",
                                        node.node_id,
                                        other.output_schema.len()
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
            PlanOp::Sort { input, order_by } => {
                for sk in order_by {
                    validate_expr(
                        &node.node_id,
                        &sk.expr,
                        &[input.as_str()],
                        &node_col_index,
                        &plan.dialect,
                        &mut diagnostics,
                    );
                }
            }
            PlanOp::Limit { .. } | PlanOp::Unsupported { .. } => {}
        }
    }

    let valid = diagnostics.is_empty();
    PlanValidationReport {
        valid,
        executable: valid && !has_unsupported,
        plan_digest,
        diagnostics,
    }
}

fn validate_expr(
    owner_node_id: &str,
    expr: &TypedExpr,
    allowed_inputs: &[&str],
    node_col_index: &BTreeMap<&str, BTreeMap<&str, &PlanColumn>>,
    plan_dialect: &str,
    diagnostics: &mut Vec<SemanticDiagnostic>,
) {
    match expr {
        TypedExpr::Literal { .. } => {}
        TypedExpr::Column {
            node_id,
            col_id,
            name,
            ..
        } => {
            if !allowed_inputs.contains(&node_id.as_str()) {
                diagnostics.push(
                    SemanticDiagnostic::error(
                        "PLAN_MISSING_NODE_REF",
                        format!(
                            "Node `{owner_node_id}` expression references column `{name}` on non-input node `{node_id}`"
                        ),
                    )
                    .with_object(owner_node_id),
                );
                return;
            }
            let exists = node_col_index
                .get(node_id.as_str())
                .map(|m| m.contains_key(col_id.as_str()))
                .unwrap_or(false);
            if !exists {
                diagnostics.push(
                    SemanticDiagnostic::error(
                        "PLAN_MISSING_COLUMN_REF",
                        format!(
                            "Node `{owner_node_id}` references absent column `{col_id}` (`{name}`) on input `{node_id}`"
                        ),
                    )
                    .with_object(owner_node_id)
                    .with_details(json!({"nodeId": owner_node_id, "colId": col_id, "column": name})),
                );
            }
        }
        TypedExpr::Function { args, .. } => {
            for a in args {
                validate_expr(
                    owner_node_id,
                    a,
                    allowed_inputs,
                    node_col_index,
                    plan_dialect,
                    diagnostics,
                );
            }
        }
        TypedExpr::Cast { expr, .. } => {
            validate_expr(
                owner_node_id,
                expr,
                allowed_inputs,
                node_col_index,
                plan_dialect,
                diagnostics,
            );
        }
        TypedExpr::Predicate { left, right, .. } => {
            validate_expr(
                owner_node_id,
                left,
                allowed_inputs,
                node_col_index,
                plan_dialect,
                diagnostics,
            );
            if let Some(r) = right {
                validate_expr(
                    owner_node_id,
                    r,
                    allowed_inputs,
                    node_col_index,
                    plan_dialect,
                    diagnostics,
                );
            }
        }
        TypedExpr::Case {
            branches,
            else_expr,
            ..
        } => {
            for b in branches {
                validate_expr(
                    owner_node_id,
                    &b.when,
                    allowed_inputs,
                    node_col_index,
                    plan_dialect,
                    diagnostics,
                );
                validate_expr(
                    owner_node_id,
                    &b.then,
                    allowed_inputs,
                    node_col_index,
                    plan_dialect,
                    diagnostics,
                );
            }
            if let Some(e) = else_expr {
                validate_expr(
                    owner_node_id,
                    e,
                    allowed_inputs,
                    node_col_index,
                    plan_dialect,
                    diagnostics,
                );
            }
        }
        TypedExpr::Aggregate { expr, .. } => {
            validate_expr(
                owner_node_id,
                expr,
                allowed_inputs,
                node_col_index,
                plan_dialect,
                diagnostics,
            );
        }
        TypedExpr::DialectRaw { dialect, .. } => {
            if !dialect.eq_ignore_ascii_case(plan_dialect) {
                diagnostics.push(
                    SemanticDiagnostic::error(
                        "PLAN_DIALECT_BOUNDARY_MISMATCH",
                        format!(
                            "Node `{owner_node_id}` contains DialectRaw expression for `{dialect}` inside `{plan_dialect}` plan"
                        ),
                    )
                    .with_object(owner_node_id),
                );
            }
        }
    }
}

fn detect_plan_cycle(node_map: &BTreeMap<&str, &PlanNode>) -> bool {
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    for id in node_map.keys() {
        if state.get(*id).copied().unwrap_or(0) == 0 && dfs_plan_cycle(id, node_map, &mut state) {
            return true;
        }
    }
    false
}

fn dfs_plan_cycle<'a>(
    id: &'a str,
    node_map: &BTreeMap<&'a str, &'a PlanNode>,
    state: &mut BTreeMap<&'a str, u8>,
) -> bool {
    state.insert(id, 1);
    if let Some(node) = node_map.get(id) {
        for dep in node.op.input_ids() {
            if let Some((&k, _)) = node_map.get_key_value(dep) {
                match state.get(k).copied().unwrap_or(0) {
                    1 => return true,
                    0 if dfs_plan_cycle(k, node_map, state) => return true,
                    _ => {}
                }
            }
        }
    }
    state.insert(id, 2);
    false
}

/// Deterministic SQL emitter interface for `RelationalPlanIr`.
pub trait RelationalSqlEmitter {
    fn dialect(&self) -> &'static str;
    fn quote_ident(&self, ident: &str) -> String;
    fn render_null_safe_eq(&self, left: &str, right: &str) -> String;
    fn render_cast_type(&self, dt: &CanonicalDataType) -> String;
}

pub struct StandardRelationalEmitter {
    dialect: &'static str,
}

impl StandardRelationalEmitter {
    pub fn for_dialect(dialect: &str) -> Result<Self, Box<SemanticDiagnostic>> {
        match dialect.to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" => Ok(Self { dialect: "postgres" }),
            "duckdb" => Ok(Self { dialect: "duckdb" }),
            "mysql" => Ok(Self { dialect: "mysql" }),
            other => Err(Box::new(SemanticDiagnostic::error(
                "UNSUPPORTED_PLAN_EMITTER_DIALECT",
                format!("No relational plan SQL emitter for dialect `{other}` (supported: postgres, duckdb, mysql)"),
            ))),
        }
    }
}

impl RelationalSqlEmitter for StandardRelationalEmitter {
    fn dialect(&self) -> &'static str {
        self.dialect
    }

    fn quote_ident(&self, ident: &str) -> String {
        if self.dialect == "mysql" {
            format!("`{}`", ident.replace('`', "``"))
        } else {
            format!("\"{}\"", ident.replace('"', "\"\""))
        }
    }

    fn render_null_safe_eq(&self, left: &str, right: &str) -> String {
        if self.dialect == "mysql" {
            format!("{left} <=> {right}")
        } else {
            format!("{left} IS NOT DISTINCT FROM {right}")
        }
    }

    fn render_cast_type(&self, dt: &CanonicalDataType) -> String {
        match dt {
            CanonicalDataType::Boolean => "BOOLEAN".into(),
            CanonicalDataType::Integer { bits: Some(16) } => "SMALLINT".into(),
            CanonicalDataType::Integer { bits: Some(64) } => "BIGINT".into(),
            CanonicalDataType::Integer { .. } => "INTEGER".into(),
            CanonicalDataType::Decimal {
                precision: Some(p),
                scale: Some(s),
            } => {
                format!("DECIMAL({p}, {s})")
            }
            CanonicalDataType::Decimal { .. } => "DECIMAL".into(),
            CanonicalDataType::Float { bits: Some(32) } => "REAL".into(),
            CanonicalDataType::Float { .. } => "DOUBLE PRECISION".into(),
            CanonicalDataType::String {
                max_length: Some(n),
            } => format!("VARCHAR({n})"),
            CanonicalDataType::String { .. } => {
                if self.dialect == "mysql" {
                    "CHAR".into()
                } else {
                    "VARCHAR".into()
                }
            }
            CanonicalDataType::Date => "DATE".into(),
            CanonicalDataType::Timestamp {
                with_timezone: Some(true),
            } => {
                if self.dialect == "mysql" {
                    "DATETIME".into()
                } else {
                    "TIMESTAMPTZ".into()
                }
            }
            CanonicalDataType::Timestamp { .. } => "TIMESTAMP".into(),
            CanonicalDataType::Time { .. } => "TIME".into(),
            CanonicalDataType::Uuid => {
                if self.dialect == "mysql" {
                    "CHAR(36)".into()
                } else {
                    "UUID".into()
                }
            }
            CanonicalDataType::Json => "JSON".into(),
            CanonicalDataType::Binary => {
                if self.dialect == "mysql" {
                    "VARBINARY(255)".into()
                } else {
                    "BYTEA".into()
                }
            }
            CanonicalDataType::Unknown { raw_type } => raw_type.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoweredSqlResult {
    pub status: String,
    pub dialect: String,
    pub plan_digest: String,
    pub sql: Option<String>,
    /// Output `colId` -> sorted upstream IR/physical column lineage dependencies.
    pub column_lineage: BTreeMap<String, Vec<String>>,
    pub diagnostics: Vec<SemanticDiagnostic>,
}

/// Validate and deterministically lower a `RelationalPlanIr` into dialect SQL using topological CTEs
/// while retaining field-level lineage back to IR node/column IDs and physical source columns.
pub fn lower_relational_plan(
    plan: &RelationalPlanIr,
    catalog: Option<&TypedSchemaCatalog>,
) -> LoweredSqlResult {
    let validation = validate_relational_plan(plan, catalog);
    if !validation.executable {
        return LoweredSqlResult {
            status: "ERROR".into(),
            dialect: plan.dialect.clone(),
            plan_digest: validation.plan_digest,
            sql: None,
            column_lineage: BTreeMap::new(),
            diagnostics: validation.diagnostics,
        };
    }

    let emitter = match StandardRelationalEmitter::for_dialect(&plan.dialect) {
        Ok(e) => e,
        Err(diag) => {
            return LoweredSqlResult {
                status: "ERROR".into(),
                dialect: plan.dialect.clone(),
                plan_digest: validation.plan_digest,
                sql: None,
                column_lineage: BTreeMap::new(),
                diagnostics: vec![*diag],
            };
        }
    };

    let node_map: BTreeMap<&str, &PlanNode> =
        plan.nodes.iter().map(|n| (n.node_id.as_str(), n)).collect();

    // Topological order reachable from root_node_id
    let mut visited = BTreeSet::new();
    let mut order = Vec::new();
    collect_topo(&plan.root_node_id, &node_map, &mut visited, &mut order);

    let mut cte_name_by_node: BTreeMap<&str, String> = BTreeMap::new();
    let mut col_names_by_node: BTreeMap<&str, BTreeMap<&str, String>> = BTreeMap::new();
    let mut lineage_by_node_col: BTreeMap<(&str, &str), BTreeSet<String>> = BTreeMap::new();
    let mut ctes: Vec<String> = Vec::new();
    let mut final_sql = String::new();

    for (idx, node_id) in order.iter().enumerate() {
        let node = node_map[node_id];
        let cte_alias = format!("n_{}", sanitize_ident(node_id));
        cte_name_by_node.insert(node_id, cte_alias.clone());

        let mut col_map = BTreeMap::new();
        for c in &node.output_schema {
            col_map.insert(c.col_id.as_str(), c.name.clone());
        }
        col_names_by_node.insert(node_id, col_map);

        let is_root = idx + 1 == order.len();
        let node_sql = render_node(
            node,
            &emitter,
            &cte_name_by_node,
            &col_names_by_node,
            &mut lineage_by_node_col,
        );

        if is_root {
            final_sql = node_sql;
        } else {
            ctes.push(format!("{cte_alias} AS ({node_sql})"));
        }
    }

    let sql = if ctes.is_empty() {
        final_sql
    } else {
        format!("WITH {} {}", ctes.join(", "), final_sql)
    };

    let root = node_map[plan.root_node_id.as_str()];
    let mut column_lineage = BTreeMap::new();
    for c in &root.output_schema {
        let deps = lineage_by_node_col
            .get(&(root.node_id.as_str(), c.col_id.as_str()))
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        column_lineage.insert(c.col_id.clone(), deps);
    }

    LoweredSqlResult {
        status: "OK".into(),
        dialect: emitter.dialect().to_string(),
        plan_digest: validation.plan_digest,
        sql: Some(sql),
        column_lineage,
        diagnostics: Vec::new(),
    }
}

fn collect_topo<'a>(
    node_id: &'a str,
    node_map: &BTreeMap<&'a str, &'a PlanNode>,
    visited: &mut BTreeSet<&'a str>,
    order: &mut Vec<&'a str>,
) {
    let Some((&k, node)) = node_map.get_key_value(node_id) else {
        return;
    };
    if !visited.insert(k) {
        return;
    }
    for dep in node.op.input_ids() {
        collect_topo(dep, node_map, visited, order);
    }
    order.push(k);
}

fn sanitize_ident(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

fn render_node<'a>(
    node: &'a PlanNode,
    emitter: &StandardRelationalEmitter,
    cte_names: &BTreeMap<&'a str, String>,
    col_names: &BTreeMap<&'a str, BTreeMap<&'a str, String>>,
    lineage: &mut BTreeMap<(&'a str, &'a str), BTreeSet<String>>,
) -> String {
    match &node.op {
        PlanOp::Scan { relation, alias } => {
            let rel_norm = normalize_qualified_name(relation, emitter.dialect());
            let alias_str = alias.as_deref().unwrap_or("s");
            let projections: Vec<String> = node
                .output_schema
                .iter()
                .map(|c| {
                    let mut deps = BTreeSet::new();
                    deps.insert(format!("{rel_norm}.{}", c.name));
                    deps.insert(format!("ir:{}:{}", node.node_id, c.col_id));
                    lineage.insert((node.node_id.as_str(), c.col_id.as_str()), deps);
                    format!("{alias_str}.{}", c.name)
                })
                .collect();
            let select_list = if projections.is_empty() {
                "*".to_string()
            } else {
                projections.join(", ")
            };
            format!("SELECT {select_list} FROM {rel_norm} AS {alias_str}")
        }
        PlanOp::Project { input, items } => {
            let from_cte = &cte_names[input.as_str()];
            let mut projs = Vec::with_capacity(items.len());
            for item in items {
                let mut deps = BTreeSet::new();
                let rendered =
                    render_expr(&item.expr, emitter, col_names, None, lineage, &mut deps);
                deps.insert(format!("ir:{}:{}", node.node_id, item.col_id));
                lineage.insert((node.node_id.as_str(), item.col_id.as_str()), deps);
                projs.push(format!("{rendered} AS {}", item.alias));
            }
            format!("SELECT {} FROM {from_cte}", projs.join(", "))
        }
        PlanOp::Filter { input, predicate } => {
            let from_cte = &cte_names[input.as_str()];
            let mut pred_deps = BTreeSet::new();
            let pred_sql =
                render_expr(predicate, emitter, col_names, None, lineage, &mut pred_deps);
            let projs: Vec<String> = node
                .output_schema
                .iter()
                .map(|c| {
                    let mut deps = lineage
                        .get(&(input.as_str(), c.col_id.as_str()))
                        .cloned()
                        .unwrap_or_default();
                    deps.extend(pred_deps.iter().cloned());
                    deps.insert(format!("ir:{}:{}", node.node_id, c.col_id));
                    lineage.insert((node.node_id.as_str(), c.col_id.as_str()), deps);
                    c.name.clone()
                })
                .collect();
            let select_list = if projs.is_empty() {
                "*".to_string()
            } else {
                projs.join(", ")
            };
            format!("SELECT {select_list} FROM {from_cte} WHERE {pred_sql}")
        }
        PlanOp::Join {
            left,
            right,
            join_type,
            on_keys,
            ..
        } => {
            let l_cte = &cte_names[left.as_str()];
            let r_cte = &cte_names[right.as_str()];
            let mut join_key_deps = BTreeSet::new();
            let on_parts: Vec<String> = on_keys
                .iter()
                .map(|k| {
                    let lname = &col_names[left.as_str()][k.left_col_id.as_str()];
                    let rname = &col_names[right.as_str()][k.right_col_id.as_str()];
                    if let Some(d) = lineage.get(&(left.as_str(), k.left_col_id.as_str())) {
                        join_key_deps.extend(d.iter().cloned());
                    }
                    if let Some(d) = lineage.get(&(right.as_str(), k.right_col_id.as_str())) {
                        join_key_deps.extend(d.iter().cloned());
                    }
                    let lhs = format!("l.{lname}");
                    let rhs = format!("r.{rname}");
                    if k.null_safe {
                        emitter.render_null_safe_eq(&lhs, &rhs)
                    } else {
                        format!("{lhs} = {rhs}")
                    }
                })
                .collect();

            let mut projs = Vec::new();
            for c in &node.output_schema {
                let mut deps = join_key_deps.clone();
                if col_names[left.as_str()].contains_key(c.col_id.as_str()) {
                    let lname = &col_names[left.as_str()][c.col_id.as_str()];
                    if let Some(d) = lineage.get(&(left.as_str(), c.col_id.as_str())) {
                        deps.extend(d.iter().cloned());
                    }
                    projs.push(format!("l.{lname} AS {}", c.name));
                } else if col_names[right.as_str()].contains_key(c.col_id.as_str()) {
                    let rname = &col_names[right.as_str()][c.col_id.as_str()];
                    if let Some(d) = lineage.get(&(right.as_str(), c.col_id.as_str())) {
                        deps.extend(d.iter().cloned());
                    }
                    projs.push(format!("r.{rname} AS {}", c.name));
                } else {
                    projs.push(c.name.clone());
                }
                deps.insert(format!("ir:{}:{}", node.node_id, c.col_id));
                lineage.insert((node.node_id.as_str(), c.col_id.as_str()), deps);
            }
            format!(
                "SELECT {} FROM {l_cte} AS l {} {r_cte} AS r ON {}",
                projs.join(", "),
                join_type.as_sql(),
                on_parts.join(" AND ")
            )
        }
        PlanOp::Aggregate {
            input,
            group_by,
            aggregates,
            ..
        } => {
            let from_cte = &cte_names[input.as_str()];
            let mut projs = Vec::new();
            let mut gb_exprs = Vec::new();
            for g in group_by {
                let mut deps = BTreeSet::new();
                let rendered = render_expr(&g.expr, emitter, col_names, None, lineage, &mut deps);
                deps.insert(format!("ir:{}:{}", node.node_id, g.col_id));
                lineage.insert((node.node_id.as_str(), g.col_id.as_str()), deps);
                projs.push(format!("{rendered} AS {}", g.alias));
                gb_exprs.push(rendered);
            }
            for a in aggregates {
                let mut deps = BTreeSet::new();
                let rendered = render_expr(&a.expr, emitter, col_names, None, lineage, &mut deps);
                deps.insert(format!("ir:{}:{}", node.node_id, a.col_id));
                lineage.insert((node.node_id.as_str(), a.col_id.as_str()), deps);
                projs.push(format!("{rendered} AS {}", a.alias));
            }
            if gb_exprs.is_empty() {
                format!("SELECT {} FROM {from_cte}", projs.join(", "))
            } else {
                format!(
                    "SELECT {} FROM {from_cte} GROUP BY {}",
                    projs.join(", "),
                    gb_exprs.join(", ")
                )
            }
        }
        PlanOp::Union { inputs, all } => {
            let kw = if *all { " UNION ALL " } else { " UNION " };
            for c in &node.output_schema {
                let mut deps = BTreeSet::new();
                for inp in inputs {
                    if let Some(d) = lineage.get(&(inp.as_str(), c.col_id.as_str())) {
                        deps.extend(d.iter().cloned());
                    }
                }
                deps.insert(format!("ir:{}:{}", node.node_id, c.col_id));
                lineage.insert((node.node_id.as_str(), c.col_id.as_str()), deps);
            }
            inputs
                .iter()
                .map(|i| format!("SELECT * FROM {}", cte_names[i.as_str()]))
                .collect::<Vec<_>>()
                .join(kw)
        }
        PlanOp::Sort { input, order_by } => {
            let from_cte = &cte_names[input.as_str()];
            for c in &node.output_schema {
                let mut deps = lineage
                    .get(&(input.as_str(), c.col_id.as_str()))
                    .cloned()
                    .unwrap_or_default();
                deps.insert(format!("ir:{}:{}", node.node_id, c.col_id));
                lineage.insert((node.node_id.as_str(), c.col_id.as_str()), deps);
            }
            let ob: Vec<String> = order_by
                .iter()
                .map(|sk| {
                    let mut dummy = BTreeSet::new();
                    let e = render_expr(&sk.expr, emitter, col_names, None, lineage, &mut dummy);
                    format!("{e} {}", sk.direction.as_sql())
                })
                .collect();
            format!("SELECT * FROM {from_cte} ORDER BY {}", ob.join(", "))
        }
        PlanOp::Limit {
            input,
            count,
            offset,
        } => {
            let from_cte = &cte_names[input.as_str()];
            for c in &node.output_schema {
                let mut deps = lineage
                    .get(&(input.as_str(), c.col_id.as_str()))
                    .cloned()
                    .unwrap_or_default();
                deps.insert(format!("ir:{}:{}", node.node_id, c.col_id));
                lineage.insert((node.node_id.as_str(), c.col_id.as_str()), deps);
            }
            match offset {
                Some(off) => format!("SELECT * FROM {from_cte} LIMIT {count} OFFSET {off}"),
                None => format!("SELECT * FROM {from_cte} LIMIT {count}"),
            }
        }
        PlanOp::Unsupported { .. } => unreachable!("validated before lowering"),
    }
}

fn render_expr<'a>(
    expr: &TypedExpr,
    emitter: &StandardRelationalEmitter,
    col_names: &BTreeMap<&'a str, BTreeMap<&'a str, String>>,
    table_alias: Option<&str>,
    lineage: &BTreeMap<(&'a str, &'a str), BTreeSet<String>>,
    out_deps: &mut BTreeSet<String>,
) -> String {
    match expr {
        TypedExpr::Literal { value, .. } => render_literal(value),
        TypedExpr::Column {
            node_id,
            col_id,
            name,
            ..
        } => {
            if let Some(d) = lineage.get(&(node_id.as_str(), col_id.as_str())) {
                out_deps.extend(d.iter().cloned());
            } else {
                out_deps.insert(format!("ir:{node_id}:{col_id}"));
            }
            let col = col_names
                .get(node_id.as_str())
                .and_then(|m| m.get(col_id.as_str()))
                .map(String::as_str)
                .unwrap_or(name.as_str());
            match table_alias {
                Some(a) => format!("{a}.{col}"),
                None => col.to_string(),
            }
        }
        TypedExpr::Function { name, args, .. } => {
            let rendered_args: Vec<String> = args
                .iter()
                .map(|a| render_expr(a, emitter, col_names, table_alias, lineage, out_deps))
                .collect();
            format!(
                "{}({})",
                name.to_ascii_uppercase(),
                rendered_args.join(", ")
            )
        }
        TypedExpr::Cast {
            expr, target_type, ..
        } => {
            let inner = render_expr(expr, emitter, col_names, table_alias, lineage, out_deps);
            format!("CAST({inner} AS {})", emitter.render_cast_type(target_type))
        }
        TypedExpr::Predicate { op, left, right } => {
            let l = render_expr(left, emitter, col_names, table_alias, lineage, out_deps);
            match op {
                PredicateOp::IsNull => format!("{l} IS NULL"),
                PredicateOp::IsNotNull => format!("{l} IS NOT NULL"),
                PredicateOp::Not => format!("NOT ({l})"),
                PredicateOp::NullSafeEq => {
                    let r = right
                        .as_deref()
                        .map(|e| render_expr(e, emitter, col_names, table_alias, lineage, out_deps))
                        .unwrap_or_else(|| "NULL".into());
                    emitter.render_null_safe_eq(&l, &r)
                }
                _ => {
                    let r = right
                        .as_deref()
                        .map(|e| render_expr(e, emitter, col_names, table_alias, lineage, out_deps))
                        .unwrap_or_else(|| "NULL".into());
                    let sym = match op {
                        PredicateOp::Eq => "=",
                        PredicateOp::Neq => "<>",
                        PredicateOp::Gt => ">",
                        PredicateOp::Gte => ">=",
                        PredicateOp::Lt => "<",
                        PredicateOp::Lte => "<=",
                        PredicateOp::And => "AND",
                        PredicateOp::Or => "OR",
                        PredicateOp::Like => "LIKE",
                        PredicateOp::In => "IN",
                        _ => "=",
                    };
                    format!("({l} {sym} {r})")
                }
            }
        }
        TypedExpr::Case {
            branches,
            else_expr,
            ..
        } => {
            let mut s = String::from("CASE");
            for b in branches {
                let w = render_expr(&b.when, emitter, col_names, table_alias, lineage, out_deps);
                let t = render_expr(&b.then, emitter, col_names, table_alias, lineage, out_deps);
                s.push_str(&format!(" WHEN {w} THEN {t}"));
            }
            if let Some(el) = else_expr {
                let e = render_expr(el, emitter, col_names, table_alias, lineage, out_deps);
                s.push_str(&format!(" ELSE {e}"));
            }
            s.push_str(" END");
            s
        }
        TypedExpr::Aggregate {
            func,
            expr,
            distinct,
            ..
        } => {
            let inner = render_expr(expr, emitter, col_names, table_alias, lineage, out_deps);
            match func {
                AggregationKind::Sum => {
                    if *distinct {
                        format!("SUM(DISTINCT {inner})")
                    } else {
                        format!("SUM({inner})")
                    }
                }
                AggregationKind::Count => {
                    if *distinct {
                        format!("COUNT(DISTINCT {inner})")
                    } else {
                        format!("COUNT({inner})")
                    }
                }
                AggregationKind::CountDistinct => format!("COUNT(DISTINCT {inner})"),
                AggregationKind::Avg => format!("AVG({inner})"),
                AggregationKind::Min => format!("MIN({inner})"),
                AggregationKind::Max => format!("MAX({inner})"),
            }
        }
        TypedExpr::DialectRaw {
            sql,
            referenced_columns,
            ..
        } => {
            for r in referenced_columns {
                out_deps.insert(r.clone());
            }
            sql.clone()
        }
    }
}

fn render_literal(v: &Value) -> String {
    match v {
        Value::Null => "NULL".into(),
        Value::Bool(b) => if *b { "TRUE" } else { "FALSE" }.into(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => format!("'{}'", s.replace('\'', "''")),
        Value::Array(arr) => format!(
            "({})",
            arr.iter()
                .map(render_literal)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Value::Object(_) => format!("'{}'", v.to_string().replace('\'', "''")),
    }
}
