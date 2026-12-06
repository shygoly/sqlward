//! Stateless snapshot preparation (`prepare_semantic_snapshot`) and deterministic
//! semantic query compilation (`compile_semantic_query`, `compile_semantic_query_with`).

use crate::emitter::{default_emitter, DialectEmitter, LogicalQueryPlan, OrderByItem, SelectItem};
use crate::expr::{
    parse_custom_view_sql, qualify_expression_ast, sql_string_literal, validate_expression_columns,
    wrap_value_normalization, ParsedCustomView,
};
use crate::multi_fact::MultiFactCtePlanner;
use crate::planner::{CteDefinition, GraphEdge, JoinPlan, JoinPlanner, StarJoinPlanner};
use crate::types::{
    AggregationKind, CompileMode, CompileOptions, CompileSemanticResult, CompileStatus, FilterOp,
    FilterRequest, LineageSummary, LogicalTable, MetricKind, ObjectType, OntologySnapshot,
    PhysicalSchema, PlanSummary, PlannerMode, PolicyDecisionSummary, PolicyEvaluationStatus,
    PolicyViolation, SemanticDiagnostic, SemanticMapping, SemanticObject, SemanticQuery,
    ONTOLOGY_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlward_adapter_polyglot::{extract_policy_facts_with_catalog, ColumnAclCatalog};
use sqlward_adapters::bind::{build_binding_report, BindingReportRequest, BindingState};
use sqlward_policy::m6_policy::{
    evaluate_policy_v1_prepared, PolicyDecision, PolicyEvaluationInput, PolicySnapshot,
    PreparedPolicySnapshot, TrustedPrincipal,
};
use sqlward_semantic_core::canonical::canonical_sha256_digest;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_LOGICAL_TABLES: usize = 256;
pub const MAX_SEMANTIC_OBJECTS: usize = 2048;
pub const MAX_SEMANTIC_MAPPINGS: usize = 4096;
pub const MAX_SEMANTIC_LINKS: usize = 2048;
pub const MAX_QUERY_METRICS: usize = 64;
pub const MAX_QUERY_DIMENSIONS: usize = 64;
pub const MAX_QUERY_FILTERS: usize = 128;

/// Reusable, immutable, in-memory prepared semantic snapshot.
#[derive(Debug, Clone)]
pub struct PreparedSemanticSnapshot {
    pub snapshot_id: String,
    pub dialect: String,
    pub snapshot_digest: String,
    pub ontology: OntologySnapshot,
    pub physical_schema: PhysicalSchema,
    pub logical_tables: BTreeMap<String, LogicalTable>,
    pub objects: BTreeMap<String, SemanticObject>,
    /// Selected mappings grouped by `object_code`, sorted by descending `priority`, then `logical_table_id`.
    pub mappings_by_object: BTreeMap<String, Vec<SemanticMapping>>,
    /// Pre-computed physical column lineage for every semantic object (`"schema.table.col"`).
    pub object_lineage: BTreeMap<String, Vec<String>>,
    pub(crate) custom_views: BTreeMap<String, ParsedCustomView>,
    pub(crate) join_graph: BTreeMap<String, Vec<GraphEdge>>,
    pub(crate) prepared_policy: Option<PreparedPolicySnapshot>,
    pub policy_digest: Option<String>,
    pub catalog_digest: String,
    pub(crate) acl_catalog: ColumnAclCatalog,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareSemanticSummary {
    pub snapshot_id: String,
    pub dialect: String,
    pub snapshot_digest: String,
    pub logical_table_count: usize,
    pub object_count: usize,
    pub mapping_count: usize,
    pub link_count: usize,
    pub object_lineage: BTreeMap<String, Vec<String>>,
}

impl PreparedSemanticSnapshot {
    pub fn summary(&self) -> PrepareSemanticSummary {
        PrepareSemanticSummary {
            snapshot_id: self.snapshot_id.clone(),
            dialect: self.dialect.clone(),
            snapshot_digest: self.snapshot_digest.clone(),
            logical_table_count: self.logical_tables.len(),
            object_count: self.objects.len(),
            mapping_count: self.ontology.mappings.len(),
            link_count: self.ontology.links.len(),
            object_lineage: self.object_lineage.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareSemanticError {
    pub diagnostics: Vec<SemanticDiagnostic>,
}

impl std::fmt::Display for PrepareSemanticError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let msgs: Vec<String> = self
            .diagnostics
            .iter()
            .map(|d| format!("[{}] {}", d.code, d.message))
            .collect();
        write!(f, "{}", msgs.join("; "))
    }
}

impl std::error::Error for PrepareSemanticError {}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn find_physical_columns<'a>(
    schema: &'a PhysicalSchema,
    relation: &str,
) -> Option<(&'a str, &'a Vec<String>)> {
    if let Some((k, v)) = schema.get_key_value(relation) {
        return Some((k.as_str(), v));
    }
    let lower = relation.to_ascii_lowercase();
    schema
        .iter()
        .find(|(k, _)| k.to_ascii_lowercase() == lower)
        .map(|(k, v)| (k.as_str(), v))
}

/// Prepare and pre-compile an immutable `OntologySnapshot` v1 against `PhysicalSchema`
/// and optional `PolicySnapshot` completely offline.
pub fn prepare_semantic_snapshot(
    ontology: OntologySnapshot,
    physical_schema: PhysicalSchema,
    policy_snapshot: Option<PolicySnapshot>,
) -> Result<PreparedSemanticSnapshot, PrepareSemanticError> {
    let mut diagnostics = Vec::new();

    if ontology.schema_version != ONTOLOGY_SCHEMA_VERSION {
        diagnostics.push(SemanticDiagnostic::error(
            "UNSUPPORTED_SCHEMA_VERSION",
            format!(
                "Expected OntologySnapshot schemaVersion `{ONTOLOGY_SCHEMA_VERSION}`, got `{}`",
                ontology.schema_version
            ),
        ));
    }
    if ontology.snapshot_id.trim().is_empty() {
        diagnostics.push(SemanticDiagnostic::error(
            "INVALID_SNAPSHOT_ID",
            "snapshotId must be non-empty",
        ));
    }

    // Bounded resource limits (fail closed before indexing)
    if ontology.logical_tables.len() > MAX_LOGICAL_TABLES
        || ontology.objects.len() > MAX_SEMANTIC_OBJECTS
        || ontology.mappings.len() > MAX_SEMANTIC_MAPPINGS
        || ontology.links.len() > MAX_SEMANTIC_LINKS
    {
        diagnostics.push(SemanticDiagnostic::error(
            "RESOURCE_LIMIT_EXCEEDED",
            format!(
                "OntologySnapshot exceeds bounded resource limits (tables<={MAX_LOGICAL_TABLES}, objects<={MAX_SEMANTIC_OBJECTS}, mappings<={MAX_SEMANTIC_MAPPINGS}, links<={MAX_SEMANTIC_LINKS})"
            ),
        ));
        return Err(PrepareSemanticError { diagnostics });
    }
    let norm_dialect = ontology.dialect.trim().to_ascii_lowercase();
    if default_emitter(&norm_dialect).is_none() {
        diagnostics.push(
            SemanticDiagnostic::error(
                "UNSUPPORTED_DIALECT",
                format!("Unsupported OSS dialect `{}`", ontology.dialect),
            )
            .with_suggestions(vec!["postgres".into(), "duckdb".into(), "mysql".into()]),
        );
    }

    if !diagnostics.is_empty() {
        return Err(PrepareSemanticError { diagnostics });
    }

    // 1. Index logical tables & parse customViewSql
    let mut logical_tables: BTreeMap<String, LogicalTable> = BTreeMap::new();
    let mut valid_columns_by_lt: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut display_table_by_lt: BTreeMap<String, String> = BTreeMap::new();
    let mut custom_views: BTreeMap<String, ParsedCustomView> = BTreeMap::new();

    for lt in &ontology.logical_tables {
        if logical_tables
            .insert(lt.logical_table_id.clone(), lt.clone())
            .is_some()
        {
            diagnostics.push(SemanticDiagnostic::error(
                "DUPLICATE_LOGICAL_TABLE",
                format!("Duplicate logicalTableId `{}`", lt.logical_table_id),
            ));
            continue;
        }
        if let Some(view_sql) = &lt.custom_view_sql {
            match parse_custom_view_sql(
                &lt.logical_table_id,
                view_sql,
                &physical_schema,
                &norm_dialect,
            ) {
                Ok(parsed) => {
                    valid_columns_by_lt
                        .insert(lt.logical_table_id.clone(), parsed.output_columns.clone());
                    display_table_by_lt
                        .insert(lt.logical_table_id.clone(), lt.logical_table_id.clone());
                    custom_views.insert(lt.logical_table_id.clone(), parsed);
                }
                Err(mut errs) => diagnostics.append(&mut errs),
            }
        } else if let Some(rel) = &lt.physical_relation {
            match find_physical_columns(&physical_schema, rel) {
                Some((canon_rel, cols)) => {
                    let col_set: BTreeSet<String> =
                        cols.iter().map(|c| c.to_ascii_lowercase()).collect();
                    valid_columns_by_lt.insert(lt.logical_table_id.clone(), col_set);
                    display_table_by_lt.insert(lt.logical_table_id.clone(), canon_rel.to_string());
                }
                None => {
                    diagnostics.push(
                        SemanticDiagnostic::error(
                            "UNKNOWN_PHYSICAL_TABLE",
                            format!(
                                "LogicalTable `{}` references physicalRelation `{rel}` absent from PhysicalSchema",
                                lt.logical_table_id
                            ),
                        )
                        .with_details(json!({
                            "logicalTableId": lt.logical_table_id,
                            "physicalRelation": rel,
                        })),
                    );
                }
            }
        } else {
            diagnostics.push(SemanticDiagnostic::error(
                "INVALID_LOGICAL_TABLE",
                format!(
                    "LogicalTable `{}` must specify physicalRelation or customViewSql",
                    lt.logical_table_id
                ),
            ));
        }
    }

    // 2. Index semantic objects
    let mut objects: BTreeMap<String, SemanticObject> = BTreeMap::new();
    for obj in &ontology.objects {
        if objects
            .insert(obj.object_code.clone(), obj.clone())
            .is_some()
        {
            diagnostics.push(
                SemanticDiagnostic::error(
                    "DUPLICATE_SEMANTIC_OBJECT",
                    format!("Duplicate objectCode `{}`", obj.object_code),
                )
                .with_object(&obj.object_code),
            );
        }
    }

    let allowed_functions: BTreeSet<String> = ontology
        .allowed_functions
        .iter()
        .map(|f| f.trim().to_ascii_uppercase())
        .collect();

    // 3. Validate & bind every mapping, computing pre-bound physical column lineage
    let mut mappings_by_object: BTreeMap<String, Vec<SemanticMapping>> = BTreeMap::new();
    let mut raw_object_lineage: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for m in &ontology.mappings {
        if !objects.contains_key(&m.object_code) {
            diagnostics.push(
                SemanticDiagnostic::error(
                    "UNKNOWN_SEMANTIC_OBJECT",
                    format!("Mapping references unknown objectCode `{}`", m.object_code),
                )
                .with_object(&m.object_code),
            );
            continue;
        }
        let Some(valid_cols) = valid_columns_by_lt.get(&m.logical_table_id) else {
            if !logical_tables.contains_key(&m.logical_table_id) {
                diagnostics.push(
                    SemanticDiagnostic::error(
                        "UNKNOWN_LOGICAL_TABLE",
                        format!(
                            "Mapping for `{}` references unknown logicalTableId `{}`",
                            m.object_code, m.logical_table_id
                        ),
                    )
                    .with_object(&m.object_code),
                );
            }
            continue;
        };

        let table_disp = display_table_by_lt
            .get(&m.logical_table_id)
            .cloned()
            .unwrap_or_else(|| m.logical_table_id.clone());

        let mut referenced_cols: Vec<String> = Vec::new();
        if let Some(expr_sql) = &m.expression_sql {
            match validate_expression_columns(
                &m.object_code,
                &table_disp,
                expr_sql,
                valid_cols,
                &norm_dialect,
                &allowed_functions,
            ) {
                Ok(cols) => referenced_cols.extend(cols),
                Err(mut errs) => {
                    diagnostics.append(&mut errs);
                    continue;
                }
            }
        } else if let Some(phys_col) = &m.physical_column {
            let norm_col = phys_col.to_ascii_lowercase();
            if !valid_cols.contains(&norm_col) {
                diagnostics.push(
                    SemanticDiagnostic::error(
                        "UNKNOWN_COLUMN_IN_EXPRESSION",
                        format!(
                            "Column `{phys_col}` in mapping for object `{}` does not exist in table `{table_disp}`",
                            m.object_code
                        ),
                    )
                    .with_object(&m.object_code)
                    .with_suggestions(valid_cols.iter().cloned().collect())
                    .with_details(json!({
                        "objectCode": m.object_code,
                        "table": table_disp,
                        "column": phys_col,
                    })),
                );
                continue;
            }
            referenced_cols.push(norm_col);
        } else {
            diagnostics.push(
                SemanticDiagnostic::error(
                    "INVALID_MAPPING",
                    format!(
                        "Mapping for `{}` must define either physicalColumn or expressionSql",
                        m.object_code
                    ),
                )
                .with_object(&m.object_code),
            );
            continue;
        }

        let lineage_entry = raw_object_lineage.entry(m.object_code.clone()).or_default();
        if let Some(cv) = custom_views.get(&m.logical_table_id) {
            for pc in &cv.physical_columns {
                lineage_entry.insert(pc.clone());
            }
        } else {
            for col in &referenced_cols {
                lineage_entry.insert(format!("{table_disp}.{col}"));
            }
        }

        mappings_by_object
            .entry(m.object_code.clone())
            .or_default()
            .push(m.clone());
    }

    for list in mappings_by_object.values_mut() {
        list.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.logical_table_id.cmp(&b.logical_table_id))
        });
    }

    // Detect ambiguous equal-priority mappings for the same (objectCode, mappingRole)
    for (obj_code, list) in &mappings_by_object {
        let mut by_role: BTreeMap<String, Vec<&SemanticMapping>> = BTreeMap::new();
        for m in list {
            by_role
                .entry(format!("{:?}", m.mapping_role))
                .or_default()
                .push(m);
        }
        for (role, role_maps) in by_role {
            if role_maps.len() >= 2 && role_maps[0].priority == role_maps[1].priority {
                let first = role_maps[0];
                let second = role_maps[1];
                let same_target = first.logical_table_id == second.logical_table_id
                    && first.physical_column == second.physical_column
                    && first.expression_sql == second.expression_sql;
                if !same_target {
                    diagnostics.push(
                        SemanticDiagnostic::error(
                            "AMBIGUOUS_SEMANTIC_MAPPING",
                            format!(
                                "Object `{obj_code}` has ambiguous equal-priority ({}) mappings for role `{role}` across `{}` and `{}`",
                                first.priority, first.logical_table_id, second.logical_table_id
                            ),
                        )
                        .with_object(obj_code),
                    );
                }
            }
        }
    }

    // Detect recursive derived metric cycles at prepare time
    detect_derived_metric_cycles(&objects, &mut diagnostics);

    // Propagate derived metric & defaultFilter lineage
    let mut object_lineage: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for obj in objects.values() {
        let mut cols = raw_object_lineage
            .get(&obj.object_code)
            .cloned()
            .unwrap_or_default();
        if obj.spec.metric_kind == Some(MetricKind::Derived) {
            for dep_code in [
                obj.spec.numerator_object_code.as_deref(),
                obj.spec.denominator_object_code.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                if let Some(dep_cols) = raw_object_lineage.get(dep_code) {
                    cols.extend(dep_cols.iter().cloned());
                }
            }
        }
        for df in &obj.spec.default_filters {
            if let Some(fcols) = raw_object_lineage.get(&df.object_code) {
                cols.extend(fcols.iter().cloned());
            }
        }
        object_lineage.insert(obj.object_code.clone(), cols.into_iter().collect());
    }

    // 4. Index join graph (bidirectional with inverted cardinality on reverse edge)
    let mut join_graph: BTreeMap<String, Vec<GraphEdge>> = BTreeMap::new();
    for link in &ontology.links {
        if !logical_tables.contains_key(&link.from_logical_table_id)
            || !logical_tables.contains_key(&link.to_logical_table_id)
        {
            diagnostics.push(SemanticDiagnostic::error(
                "INVALID_SEMANTIC_LINK",
                format!(
                    "SemanticLink `{} -> {}` references unknown logicalTableId",
                    link.from_logical_table_id, link.to_logical_table_id
                ),
            ));
            continue;
        }
        if link.join_specs.is_empty() {
            diagnostics.push(SemanticDiagnostic::error(
                "INVALID_SEMANTIC_LINK",
                format!(
                    "SemanticLink `{} -> {}` has empty joinSpecs",
                    link.from_logical_table_id, link.to_logical_table_id
                ),
            ));
            continue;
        }

        let join_type = link.join_specs[0].join_type;
        if link.join_specs.iter().any(|js| js.join_type != join_type) {
            diagnostics.push(SemanticDiagnostic::error(
                "INCONSISTENT_COMPOSITE_JOIN_TYPE",
                format!(
                    "SemanticLink `{} -> {}` has inconsistent joinType across composite joinSpecs",
                    link.from_logical_table_id, link.to_logical_table_id
                ),
            ));
            continue;
        }
        let mut missing_join_key = false;
        let from_cols = valid_columns_by_lt.get(&link.from_logical_table_id);
        let to_cols = valid_columns_by_lt.get(&link.to_logical_table_id);
        for js in &link.join_specs {
            let lcol = js.left_column.trim().to_ascii_lowercase();
            let rcol = js.right_column.trim().to_ascii_lowercase();
            if lcol.is_empty() || from_cols.map(|c| !c.contains(&lcol)).unwrap_or(true) {
                diagnostics.push(SemanticDiagnostic::error(
                    "INVALID_JOIN_KEY_COLUMN",
                    format!(
                        "SemanticLink `{} -> {}` leftColumn `{}` does not exist on `{}`",
                        link.from_logical_table_id,
                        link.to_logical_table_id,
                        js.left_column,
                        link.from_logical_table_id
                    ),
                ));
                missing_join_key = true;
            }
            if rcol.is_empty() || to_cols.map(|c| !c.contains(&rcol)).unwrap_or(true) {
                diagnostics.push(SemanticDiagnostic::error(
                    "INVALID_JOIN_KEY_COLUMN",
                    format!(
                        "SemanticLink `{} -> {}` rightColumn `{}` does not exist on `{}`",
                        link.from_logical_table_id,
                        link.to_logical_table_id,
                        js.right_column,
                        link.to_logical_table_id
                    ),
                ));
                missing_join_key = true;
            }
        }
        if missing_join_key {
            continue;
        }
        let forward_on: Vec<(String, String)> = link
            .join_specs
            .iter()
            .map(|js| (js.left_column.clone(), js.right_column.clone()))
            .collect();
        let reverse_on: Vec<(String, String)> = link
            .join_specs
            .iter()
            .map(|js| (js.right_column.clone(), js.left_column.clone()))
            .collect();

        join_graph
            .entry(link.from_logical_table_id.clone())
            .or_default()
            .push(GraphEdge {
                from: link.from_logical_table_id.clone(),
                to: link.to_logical_table_id.clone(),
                effective_cardinality: link.cardinality,
                original_from: link.from_logical_table_id.clone(),
                original_to: link.to_logical_table_id.clone(),
                original_cardinality: link.cardinality,
                join_type,
                on_conditions: forward_on,
            });

        join_graph
            .entry(link.to_logical_table_id.clone())
            .or_default()
            .push(GraphEdge {
                from: link.to_logical_table_id.clone(),
                to: link.from_logical_table_id.clone(),
                effective_cardinality: link.cardinality.inverse(),
                original_from: link.from_logical_table_id.clone(),
                original_to: link.to_logical_table_id.clone(),
                original_cardinality: link.cardinality,
                join_type,
                on_conditions: reverse_on,
            });
    }

    if !diagnostics.is_empty() {
        return Err(PrepareSemanticError { diagnostics });
    }

    // 5. Build ColumnAclCatalog & PreparedPolicySnapshot
    let mut acl_catalog = ColumnAclCatalog::default();
    for (tbl, cols) in &physical_schema {
        acl_catalog
            .table_columns
            .insert(tbl.to_ascii_lowercase(), cols.clone());
    }

    let policy_digest = policy_snapshot
        .as_ref()
        .map(|ps| canonical_sha256_digest(ps).unwrap_or_else(|_| "sha256:error".to_string()));
    let catalog_digest =
        canonical_sha256_digest(&physical_schema).unwrap_or_else(|_| "sha256:error".to_string());

    let prepared_policy = policy_snapshot.map(|mut ps| {
        for (tbl, cols) in &physical_schema {
            let entry = ps.relations.entry(tbl.to_ascii_lowercase()).or_default();
            if entry.columns.is_none() {
                entry.columns = Some(cols.clone());
            }
            if entry.sensitivity_labels.is_none() {
                entry.sensitivity_labels = Some(Vec::new());
            }
        }
        for (k, rel) in &ps.relations {
            if let Some(cols) = &rel.columns {
                acl_catalog
                    .table_columns
                    .entry(k.to_ascii_lowercase())
                    .or_insert_with(|| cols.clone());
            }
            if rel.kind.eq_ignore_ascii_case("view") || rel.view_sql.is_some() {
                acl_catalog
                    .views
                    .insert(k.to_ascii_lowercase(), rel.view_sql.clone());
            }
        }
        PreparedPolicySnapshot::prepare(&ps)
    });
    acl_catalog.build_index();

    let digest_input = serde_json::to_vec(&(&ontology, &physical_schema)).unwrap_or_default();
    let snapshot_digest = sha256_hex(&digest_input);

    Ok(PreparedSemanticSnapshot {
        snapshot_id: ontology.snapshot_id.clone(),
        dialect: norm_dialect,
        snapshot_digest,
        ontology,
        physical_schema,
        logical_tables,
        objects,
        mappings_by_object,
        object_lineage,
        custom_views,
        join_graph,
        prepared_policy,
        policy_digest,
        catalog_digest,
        acl_catalog,
    })
}

/// Compile a `SemanticQuery` using the default OSS `StarJoinPlanner` and dialect emitter.
pub fn compile_semantic_query(
    snapshot: &PreparedSemanticSnapshot,
    query: &SemanticQuery,
    principal: Option<&TrustedPrincipal>,
) -> CompileSemanticResult {
    compile_semantic_query_with_options(snapshot, query, principal, &CompileOptions::default())
}

/// Compile a `SemanticQuery` with explicit strictness mode and policy digest pinning.
pub fn compile_semantic_query_with_options(
    snapshot: &PreparedSemanticSnapshot,
    query: &SemanticQuery,
    principal: Option<&TrustedPrincipal>,
    options: &CompileOptions,
) -> CompileSemanticResult {
    let Some(emitter) = default_emitter(&snapshot.dialect) else {
        return error_result(
            &snapshot.dialect,
            vec![SemanticDiagnostic::error(
                "UNSUPPORTED_DIALECT",
                format!(
                    "No default DialectEmitter for dialect `{}`",
                    snapshot.dialect
                ),
            )],
        );
    };
    if query.metrics.len() > MAX_QUERY_METRICS
        || query.dimensions.len() > MAX_QUERY_DIMENSIONS
        || query.filters.len() > MAX_QUERY_FILTERS
    {
        return error_result(
            &snapshot.dialect,
            vec![SemanticDiagnostic::error(
                "RESOURCE_LIMIT_EXCEEDED",
                format!(
                    "SemanticQuery exceeds bounded limits (metrics<={MAX_QUERY_METRICS}, dimensions<={MAX_QUERY_DIMENSIONS}, filters<={MAX_QUERY_FILTERS})"
                ),
            )],
        );
    }
    if query.planner_mode == Some(PlannerMode::MultiFactCte) {
        return MultiFactCtePlanner.compile_with_options(
            snapshot,
            query,
            principal,
            emitter.as_ref(),
            options,
        );
    }
    let planner = StarJoinPlanner;
    compile_semantic_query_with_all(
        snapshot,
        query,
        principal,
        &planner,
        emitter.as_ref(),
        options,
    )
}

/// Compile a `SemanticQuery` using custom `JoinPlanner` and `DialectEmitter` implementations.
pub fn compile_semantic_query_with(
    snapshot: &PreparedSemanticSnapshot,
    query: &SemanticQuery,
    principal: Option<&TrustedPrincipal>,
    planner: &dyn JoinPlanner,
    emitter: &dyn DialectEmitter,
) -> CompileSemanticResult {
    compile_semantic_query_with_all(
        snapshot,
        query,
        principal,
        planner,
        emitter,
        &CompileOptions::default(),
    )
}

fn compile_semantic_query_with_all(
    snapshot: &PreparedSemanticSnapshot,
    query: &SemanticQuery,
    principal: Option<&TrustedPrincipal>,
    planner: &dyn JoinPlanner,
    emitter: &dyn DialectEmitter,
    options: &CompileOptions,
) -> CompileSemanticResult {
    let dialect = emitter.dialect_name().to_string();

    // 1. Validate SemanticQuery against OntologySnapshot
    if let Err(diags) = validate_semantic_query(snapshot, query) {
        return error_result(&dialect, diags);
    }

    // 2. Collect required logical tables (including non-projected filters & derived metrics)
    let mut required_fact_tables: Vec<String> = Vec::new();
    let mut required_tables: Vec<String> = Vec::new();
    let mut used_object_codes: BTreeSet<String> = BTreeSet::new();

    let mut register_object_tables =
        |obj_code: &str, is_metric_root: bool| -> Result<(), Vec<SemanticDiagnostic>> {
            collect_object_requirements(
                snapshot,
                obj_code,
                is_metric_root,
                &mut required_fact_tables,
                &mut required_tables,
                &mut used_object_codes,
                &mut BTreeSet::new(),
            )
        };

    for m in &query.metrics {
        if let Err(diags) = register_object_tables(m, true) {
            return error_result(&dialect, diags);
        }
    }
    for d in &query.dimensions {
        if let Err(diags) = register_object_tables(&d.object_code, false) {
            return error_result(&dialect, diags);
        }
    }
    for f in &query.filters {
        if let Err(diags) = register_object_tables(&f.object_code, false) {
            return error_result(&dialect, diags);
        }
    }
    for o in &query.order_by {
        if let Err(diags) = register_object_tables(&o.object_code, false) {
            return error_result(&dialect, diags);
        }
    }

    // 3. Plan joins via JoinPlanner trait
    let join_plan = match planner.plan(snapshot, &required_fact_tables, &required_tables) {
        Ok(plan) => plan,
        Err(diags) => return error_result(&dialect, diags),
    };

    // 4. Build LogicalQueryPlan with AST-qualified expressions
    let mut select_items: Vec<SelectItem> = Vec::new();
    let mut group_by: Vec<String> = Vec::new();
    let mut rendered_by_code: BTreeMap<String, String> = BTreeMap::new();

    for dim in &query.dimensions {
        let base_expr = match render_mapping_expr(snapshot, &dim.object_code, &join_plan, emitter) {
            Ok(e) => e,
            Err(diags) => return error_result(&dialect, diags),
        };
        let dim_expr = match dim.time_grain {
            Some(grain) => emitter.render_time_grain(&base_expr, grain),
            None => base_expr,
        };
        rendered_by_code.insert(dim.object_code.clone(), dim_expr.clone());
        select_items.push(SelectItem {
            expr_sql: dim_expr.clone(),
            alias: dim.object_code.clone(),
        });
        if !query.metrics.is_empty() {
            group_by.push(dim_expr);
        }
    }

    for metric_code in &query.metrics {
        let metric_expr = match render_metric_expr(
            snapshot,
            metric_code,
            &join_plan,
            emitter,
            &mut BTreeSet::new(),
        ) {
            Ok(e) => e,
            Err(diags) => return error_result(&dialect, diags),
        };
        rendered_by_code.insert(metric_code.clone(), metric_expr.clone());
        select_items.push(SelectItem {
            expr_sql: metric_expr,
            alias: metric_code.clone(),
        });
    }

    let mut where_predicates: Vec<String> = Vec::new();
    for flt in &query.filters {
        match render_filter_predicate(snapshot, flt, &join_plan, emitter) {
            Ok(pred) => where_predicates.push(pred),
            Err(diags) => return error_result(&dialect, diags),
        }
    }

    let mut order_by: Vec<OrderByItem> = Vec::new();
    for ord in &query.order_by {
        let expr_sql = if let Some(existing) = rendered_by_code.get(&ord.object_code) {
            existing.clone()
        } else {
            match render_mapping_expr(snapshot, &ord.object_code, &join_plan, emitter) {
                Ok(e) => e,
                Err(diags) => return error_result(&dialect, diags),
            }
        };
        order_by.push(OrderByItem {
            expr_sql,
            direction: ord.direction,
        });
    }

    let logical_plan = LogicalQueryPlan {
        ctes: join_plan.ctes.clone(),
        select_items,
        from_relation: join_plan.base_sql_relation.clone(),
        from_alias: join_plan.base_alias.clone(),
        joins: join_plan.joins.clone(),
        where_predicates,
        group_by,
        order_by,
        limit: query.limit,
    };

    let rendered_sql = match emitter.emit_query(&logical_plan) {
        Ok(sql) => sql,
        Err(err) => {
            return error_result(
                &dialect,
                vec![SemanticDiagnostic::error("SQL_EMIT_ERROR", err)],
            );
        }
    };

    // 5. Same-process post-compile verification: bind + transitive column lineage + policy gate
    let plan_summary = PlanSummary {
        strategy: join_plan.strategy.clone(),
        ctes: join_plan.ctes.iter().map(|c| c.cte_name.clone()).collect(),
        tables_used: join_plan.tables_used.clone(),
    };

    finalize_compiled_sql(
        snapshot,
        &dialect,
        rendered_sql,
        plan_summary,
        &used_object_codes,
        &join_plan.ctes,
        principal,
        options.compile_mode,
        options.expected_policy_digest.as_deref(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn finalize_compiled_sql(
    snapshot: &PreparedSemanticSnapshot,
    dialect: &str,
    rendered_sql: String,
    plan_summary: PlanSummary,
    used_object_codes: &BTreeSet<String>,
    custom_view_ctes: &[CteDefinition],
    principal: Option<&TrustedPrincipal>,
    compile_mode: CompileMode,
    expected_policy_digest: Option<&str>,
) -> CompileSemanticResult {
    let dialect = dialect.to_string();
    let is_strict = matches!(
        compile_mode,
        CompileMode::StrictReadOnly | CompileMode::StrictExecutableWrite
    );
    // 5a. Post-compile bind verification (fail-closed on binder error & ambiguity; strict on unresolved)
    let mut bind_schema = snapshot.physical_schema.clone();
    for cte in custom_view_ctes {
        for (lt_id, cv) in &snapshot.custom_views {
            if crate::planner::cte_name_for_logical_table(lt_id) == cte.cte_name {
                bind_schema.insert(
                    cte.cte_name.clone(),
                    cv.output_columns.iter().cloned().collect(),
                );
            }
        }
    }
    match build_binding_report(&BindingReportRequest {
        dialect: dialect.clone(),
        sql: rendered_sql.clone(),
        default_schema: None,
        catalog_schema: Some(bind_schema),
    }) {
        Err(err) => {
            return error_result(
                &dialect,
                vec![SemanticDiagnostic::error(
                    "POST_COMPILE_BIND_ERROR",
                    format!("Compiled SQL failed post-compile binding: {err}"),
                )],
            );
        }
        Ok(bind_report) => {
            let ambig: Vec<_> = bind_report
                .references
                .iter()
                .filter(|r| r.state == BindingState::AmbiguousColumn)
                .collect();
            if !ambig.is_empty() {
                return error_result(
                    &dialect,
                    vec![SemanticDiagnostic::error(
                        "POST_COMPILE_BIND_AMBIGUITY",
                        format!(
                            "Compiled SQL failed post-compile bind with {} ambiguous column reference(s)",
                            ambig.len()
                        ),
                    )],
                );
            }
            if is_strict {
                let unresolved: Vec<_> = bind_report
                    .references
                    .iter()
                    .filter(|r| {
                        matches!(
                            r.state,
                            BindingState::UnknownColumn
                                | BindingState::UnknownTable
                                | BindingState::InconclusiveSchema
                                | BindingState::InconclusiveDialect
                        )
                    })
                    .collect();
                if !unresolved.is_empty() {
                    return error_result(
                        &dialect,
                        vec![SemanticDiagnostic::error(
                            "POST_COMPILE_BIND_UNRESOLVED",
                            format!(
                                "Strict post-compile bind failed with {} unresolved reference(s)",
                                unresolved.len()
                            ),
                        )],
                    );
                }
            }
        }
    }

    // 5b. Extract transitive physical column lineage & policy facts (fail-closed on incomplete/bounded errors)
    let facts = extract_policy_facts_with_catalog(
        &rendered_sql,
        &dialect,
        None,
        1_048_576,
        50_000,
        true,
        Some(&snapshot.acl_catalog),
    );
    if facts.input_bounds_violation.is_some() || facts.ast_limit_violation.is_some() {
        return error_result(
            &dialect,
            vec![SemanticDiagnostic::error(
                "RESOURCE_LIMIT_EXCEEDED",
                "Compiled SQL exceeded parser resource bounds during post-compile lineage extraction",
            )],
        );
    }
    if facts.parse_error.is_some() || facts.has_dynamic_templates {
        return error_result(
            &dialect,
            vec![SemanticDiagnostic::error(
                "POST_COMPILE_LINEAGE_INCOMPLETE",
                format!(
                    "Post-compile lineage extraction incomplete: {}",
                    facts
                        .parse_error
                        .unwrap_or_else(|| "dynamic SQL template detected".to_string())
                ),
            )],
        );
    }

    let mut physical_columns: BTreeSet<String> = BTreeSet::new();
    for code in used_object_codes {
        if let Some(cols) = snapshot.object_lineage.get(code) {
            for c in cols {
                physical_columns.insert(c.to_ascii_lowercase());
            }
        }
    }
    for stmt in &facts.statements {
        for cref in &stmt.column_refs {
            physical_columns.insert(format!(
                "{}.{}",
                cref.relation.to_ascii_lowercase(),
                cref.column.to_ascii_lowercase()
            ));
        }
    }

    let max_sensitivity = compute_max_sensitivity(snapshot, used_object_codes);
    let lineage = LineageSummary {
        physical_columns: physical_columns.into_iter().collect(),
        max_sensitivity,
    };

    // 5c. Verify policy digest freshness if caller pinned expectedPolicyDigest
    if let Some(expected_digest) = expected_policy_digest {
        if snapshot.policy_digest.as_deref() != Some(expected_digest) {
            return CompileSemanticResult {
                status: CompileStatus::Denied,
                dialect,
                sql: None,
                plan_summary,
                lineage,
                policy_decision: PolicyDecisionSummary {
                    allowed: false,
                    violations: vec![PolicyViolation {
                        code: "STALE_POLICY_DIGEST".into(),
                        message: format!(
                            "Expected policyDigest `{expected_digest}`, but prepared snapshot carries `{}`",
                            snapshot.policy_digest.as_deref().unwrap_or("none")
                        ),
                        physical_column: None,
                        label: None,
                        policy_rule: None,
                    }],
                    evaluation_status: Some(PolicyEvaluationStatus::StalePolicyDigest),
                    policy_digest: snapshot.policy_digest.clone(),
                    catalog_digest: Some(snapshot.catalog_digest.clone()),
                    principal_id: principal.map(|p| p.principal_id.clone()),
                },
                diagnostics: Vec::new(),
            };
        }
    }

    // 5d. Policy enforcement via evaluate_policy_v1_prepared
    if let Some(prepared_policy) = &snapshot.prepared_policy {
        if compile_mode == CompileMode::StrictExecutableWrite && principal.is_none() {
            return CompileSemanticResult {
                status: CompileStatus::Denied,
                dialect,
                sql: None,
                plan_summary,
                lineage,
                policy_decision: PolicyDecisionSummary {
                    allowed: false,
                    violations: vec![PolicyViolation {
                        code: "MISSING_PRINCIPAL_AUTHORIZATION".into(),
                        message: "StrictExecutableWrite mode requires explicit principal identity for policy authorization".into(),
                        physical_column: None,
                        label: None,
                        policy_rule: Some(prepared_policy.normalized.policy_id.clone()),
                    }],
                    evaluation_status: Some(PolicyEvaluationStatus::MissingPolicy),
                    policy_digest: snapshot.policy_digest.clone(),
                    catalog_digest: Some(snapshot.catalog_digest.clone()),
                    principal_id: None,
                },
                diagnostics: Vec::new(),
            };
        }
        let eval_input = PolicyEvaluationInput {
            dialect: facts.dialect.clone(),
            sql_hash: sha256_hex(rendered_sql.as_bytes()),
            has_dynamic_templates: facts.has_dynamic_templates,
            statements: facts.statements.clone(),
            parse_error: facts.parse_error.clone(),
            input_bounds_violation: facts.input_bounds_violation,
            ast_limit_violation: facts.ast_limit_violation,
            dialect_setting_required: facts.dialect_setting_required,
        };
        let report = evaluate_policy_v1_prepared(&eval_input, prepared_policy, principal);
        let mut violations =
            collect_label_violations(&prepared_policy.normalized, &lineage.physical_columns);

        if report.decision != PolicyDecision::Allow && violations.is_empty() {
            for (idx, code) in report.reason_codes.iter().enumerate() {
                let msg = report
                    .reason_details
                    .get(idx)
                    .cloned()
                    .unwrap_or_else(|| code.clone());
                violations.push(PolicyViolation {
                    code: code.clone(),
                    message: msg,
                    physical_column: None,
                    label: None,
                    policy_rule: Some(prepared_policy.normalized.policy_id.clone()),
                });
            }
        }

        if !violations.is_empty() || report.decision != PolicyDecision::Allow {
            return CompileSemanticResult {
                status: CompileStatus::Denied,
                dialect,
                sql: None,
                plan_summary,
                lineage,
                policy_decision: PolicyDecisionSummary {
                    allowed: false,
                    violations,
                    evaluation_status: Some(PolicyEvaluationStatus::EvaluatedDeny),
                    policy_digest: snapshot.policy_digest.clone(),
                    catalog_digest: Some(snapshot.catalog_digest.clone()),
                    principal_id: principal.map(|p| p.principal_id.clone()),
                },
                diagnostics: Vec::new(),
            };
        }

        return CompileSemanticResult {
            status: CompileStatus::Ok,
            dialect,
            sql: Some(rendered_sql),
            plan_summary,
            lineage,
            policy_decision: PolicyDecisionSummary {
                allowed: true,
                violations: Vec::new(),
                evaluation_status: Some(PolicyEvaluationStatus::EvaluatedAllow),
                policy_digest: snapshot.policy_digest.clone(),
                catalog_digest: Some(snapshot.catalog_digest.clone()),
                principal_id: principal.map(|p| p.principal_id.clone()),
            },
            diagnostics: Vec::new(),
        };
    }

    // No PolicySnapshot attached
    if compile_mode == CompileMode::StrictExecutableWrite {
        return CompileSemanticResult {
            status: CompileStatus::Denied,
            dialect,
            sql: None,
            plan_summary,
            lineage,
            policy_decision: PolicyDecisionSummary {
                allowed: false,
                violations: vec![PolicyViolation {
                    code: "MISSING_WRITE_POLICY".into(),
                    message: "StrictExecutableWrite requires an attached PolicySnapshot bound to catalog and principal; unverified writes are never authorized".into(),
                    physical_column: None,
                    label: None,
                    policy_rule: None,
                }],
                evaluation_status: Some(PolicyEvaluationStatus::MissingPolicy),
                policy_digest: None,
                catalog_digest: Some(snapshot.catalog_digest.clone()),
                principal_id: principal.map(|p| p.principal_id.clone()),
            },
            diagnostics: Vec::new(),
        };
    }

    CompileSemanticResult {
        status: CompileStatus::Ok,
        dialect,
        sql: Some(rendered_sql),
        plan_summary,
        lineage,
        policy_decision: PolicyDecisionSummary {
            allowed: true,
            violations: Vec::new(),
            evaluation_status: Some(PolicyEvaluationStatus::NotEvaluatedLegacyReadOnly),
            policy_digest: None,
            catalog_digest: Some(snapshot.catalog_digest.clone()),
            principal_id: principal.map(|p| p.principal_id.clone()),
        },
        diagnostics: Vec::new(),
    }
}

fn detect_derived_metric_cycles(
    objects: &BTreeMap<String, SemanticObject>,
    diagnostics: &mut Vec<SemanticDiagnostic>,
) {
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    for code in objects.keys() {
        if state.get(code.as_str()).copied().unwrap_or(0) == 0 {
            dfs_metric_cycle(code, objects, &mut state, diagnostics);
        }
    }
}

fn dfs_metric_cycle<'a>(
    code: &'a str,
    objects: &'a BTreeMap<String, SemanticObject>,
    state: &mut BTreeMap<&'a str, u8>,
    diagnostics: &mut Vec<SemanticDiagnostic>,
) {
    state.insert(code, 1);
    if let Some(obj) = objects.get(code) {
        if obj.spec.metric_kind == Some(MetricKind::Derived) {
            for dep in [
                obj.spec.numerator_object_code.as_deref(),
                obj.spec.denominator_object_code.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                if let Some((k, _)) = objects.get_key_value(dep) {
                    match state.get(k.as_str()).copied().unwrap_or(0) {
                        1 => {
                            diagnostics.push(
                                SemanticDiagnostic::error(
                                    "CYCLIC_DERIVED_METRIC",
                                    format!(
                                        "Derived metric `{code}` introduces a cycle involving `{k}`"
                                    ),
                                )
                                .with_object(code),
                            );
                        }
                        0 => dfs_metric_cycle(k, objects, state, diagnostics),
                        _ => {}
                    }
                }
            }
        }
    }
    state.insert(code, 2);
}

pub(crate) fn error_result(
    dialect: &str,
    diagnostics: Vec<SemanticDiagnostic>,
) -> CompileSemanticResult {
    CompileSemanticResult {
        status: CompileStatus::Error,
        dialect: dialect.to_string(),
        sql: None,
        plan_summary: PlanSummary::default(),
        lineage: LineageSummary::default(),
        policy_decision: PolicyDecisionSummary {
            allowed: false,
            violations: Vec::new(),
            evaluation_status: None,
            policy_digest: None,
            catalog_digest: None,
            principal_id: None,
        },
        diagnostics,
    }
}

pub(crate) fn validate_semantic_query(
    snapshot: &PreparedSemanticSnapshot,
    query: &SemanticQuery,
) -> Result<(), Vec<SemanticDiagnostic>> {
    let mut diagnostics = Vec::new();

    if query.metrics.is_empty() && query.dimensions.is_empty() {
        diagnostics.push(SemanticDiagnostic::error(
            "EMPTY_SEMANTIC_QUERY",
            "SemanticQuery must request at least one metric or dimension",
        ));
        return Err(diagnostics);
    }

    let all_metrics: Vec<String> = snapshot
        .objects
        .values()
        .filter(|o| o.object_type == ObjectType::Metric)
        .map(|o| o.object_code.clone())
        .collect();
    let all_dims: Vec<String> = snapshot
        .objects
        .values()
        .filter(|o| matches!(o.object_type, ObjectType::Dimension | ObjectType::Attribute))
        .map(|o| o.object_code.clone())
        .collect();
    let all_objects: Vec<String> = snapshot.objects.keys().cloned().collect();

    for m_code in &query.metrics {
        match snapshot.objects.get(m_code) {
            None => diagnostics.push(
                SemanticDiagnostic::error(
                    "UNKNOWN_SEMANTIC_OBJECT",
                    format!("Unknown metric `{m_code}`"),
                )
                .with_object(m_code)
                .with_suggestions(all_metrics.clone()),
            ),
            Some(obj) if obj.object_type != ObjectType::Metric => diagnostics.push(
                SemanticDiagnostic::error(
                    "INVALID_OBJECT_TYPE",
                    format!("Object `{m_code}` is not a METRIC"),
                )
                .with_object(m_code)
                .with_suggestions(all_metrics.clone()),
            ),
            Some(obj) => {
                if !obj.spec.allowed_dimensions.is_empty() {
                    for dim in &query.dimensions {
                        if !obj.spec.allowed_dimensions.contains(&dim.object_code) {
                            diagnostics.push(
                                SemanticDiagnostic::error(
                                    "DISALLOWED_DIMENSION",
                                    format!(
                                        "Dimension `{}` is not allowed for metric `{m_code}`. Permitted dimensions: {}",
                                        dim.object_code,
                                        obj.spec.allowed_dimensions.join(", ")
                                    ),
                                )
                                .with_object(&dim.object_code)
                                .with_suggestions(obj.spec.allowed_dimensions.clone())
                                .with_details(json!({
                                    "metric": m_code,
                                    "dimension": dim.object_code,
                                    "allowedDimensions": obj.spec.allowed_dimensions,
                                })),
                            );
                        }
                    }
                }
            }
        }
    }

    for dim in &query.dimensions {
        if !snapshot.objects.contains_key(&dim.object_code) {
            diagnostics.push(
                SemanticDiagnostic::error(
                    "UNKNOWN_SEMANTIC_OBJECT",
                    format!("Unknown dimension `{}`", dim.object_code),
                )
                .with_object(&dim.object_code)
                .with_suggestions(all_dims.clone()),
            );
        }
    }

    for flt in &query.filters {
        if !snapshot.objects.contains_key(&flt.object_code) {
            diagnostics.push(
                SemanticDiagnostic::error(
                    "UNKNOWN_SEMANTIC_OBJECT",
                    format!("Unknown filter object `{}`", flt.object_code),
                )
                .with_object(&flt.object_code)
                .with_suggestions(all_dims.clone()),
            );
        }
    }

    for ord in &query.order_by {
        if !snapshot.objects.contains_key(&ord.object_code) {
            diagnostics.push(
                SemanticDiagnostic::error(
                    "UNKNOWN_SEMANTIC_OBJECT",
                    format!("Unknown orderBy object `{}`", ord.object_code),
                )
                .with_object(&ord.object_code)
                .with_suggestions(all_objects.clone()),
            );
        }
    }

    if !diagnostics.is_empty() {
        return Err(diagnostics);
    }
    Ok(())
}

fn collect_object_requirements(
    snapshot: &PreparedSemanticSnapshot,
    obj_code: &str,
    is_metric_root: bool,
    required_fact_tables: &mut Vec<String>,
    required_tables: &mut Vec<String>,
    used_objects: &mut BTreeSet<String>,
    visiting: &mut BTreeSet<String>,
) -> Result<(), Vec<SemanticDiagnostic>> {
    if !visiting.insert(obj_code.to_string()) {
        return Err(vec![SemanticDiagnostic::error(
            "CYCLIC_DERIVED_METRIC",
            format!("Cyclic DERIVED metric definition involving `{obj_code}`"),
        )
        .with_object(obj_code)]);
    }
    used_objects.insert(obj_code.to_string());

    let obj = snapshot.objects.get(obj_code).ok_or_else(|| {
        vec![SemanticDiagnostic::error(
            "UNKNOWN_SEMANTIC_OBJECT",
            format!("Unknown semantic object `{obj_code}`"),
        )
        .with_object(obj_code)]
    })?;

    if obj.spec.metric_kind == Some(MetricKind::Derived) {
        let num = obj.spec.numerator_object_code.as_deref().ok_or_else(|| {
            vec![SemanticDiagnostic::error(
                "INVALID_DERIVED_METRIC",
                format!("DERIVED metric `{obj_code}` missing numeratorObjectCode"),
            )
            .with_object(obj_code)]
        })?;
        let den = obj.spec.denominator_object_code.as_deref().ok_or_else(|| {
            vec![SemanticDiagnostic::error(
                "INVALID_DERIVED_METRIC",
                format!("DERIVED metric `{obj_code}` missing denominatorObjectCode"),
            )
            .with_object(obj_code)]
        })?;
        collect_object_requirements(
            snapshot,
            num,
            true,
            required_fact_tables,
            required_tables,
            used_objects,
            visiting,
        )?;
        collect_object_requirements(
            snapshot,
            den,
            true,
            required_fact_tables,
            required_tables,
            used_objects,
            visiting,
        )?;
    } else if let Some(mapping) = primary_mapping(snapshot, obj_code) {
        let lt_id = &mapping.logical_table_id;
        required_tables.push(lt_id.clone());
        if is_metric_root {
            required_fact_tables.push(lt_id.clone());
        }
    } else {
        return Err(vec![SemanticDiagnostic::error(
            "UNMAPPED_SEMANTIC_OBJECT",
            format!("Semantic object `{obj_code}` has no mapping in OntologySnapshot"),
        )
        .with_object(obj_code)]);
    }

    for df in &obj.spec.default_filters {
        collect_object_requirements(
            snapshot,
            &df.object_code,
            false,
            required_fact_tables,
            required_tables,
            used_objects,
            visiting,
        )?;
    }

    visiting.remove(obj_code);
    Ok(())
}

pub(crate) fn primary_mapping<'a>(
    snapshot: &'a PreparedSemanticSnapshot,
    obj_code: &str,
) -> Option<&'a SemanticMapping> {
    snapshot
        .mappings_by_object
        .get(obj_code)
        .and_then(|list| list.first())
}

pub(crate) fn render_mapping_expr(
    snapshot: &PreparedSemanticSnapshot,
    obj_code: &str,
    join_plan: &JoinPlan,
    emitter: &dyn DialectEmitter,
) -> Result<String, Vec<SemanticDiagnostic>> {
    let mapping = primary_mapping(snapshot, obj_code).ok_or_else(|| {
        vec![SemanticDiagnostic::error(
            "UNMAPPED_SEMANTIC_OBJECT",
            format!("Semantic object `{obj_code}` has no mapping"),
        )
        .with_object(obj_code)]
    })?;

    let alias = join_plan
        .table_aliases
        .get(&mapping.logical_table_id)
        .ok_or_else(|| {
            vec![SemanticDiagnostic::error(
                "UNPLANNED_LOGICAL_TABLE",
                format!(
                    "Logical table `{}` for `{obj_code}` was not included in join plan",
                    mapping.logical_table_id
                ),
            )
            .with_object(obj_code)]
        })?;

    let qualified_expr = if let Some(expr_sql) = &mapping.expression_sql {
        qualify_expression_ast(expr_sql, alias, emitter.dialect_name()).map_err(|msg| {
            vec![SemanticDiagnostic::error("EXPRESSION_QUALIFY_ERROR", msg).with_object(obj_code)]
        })?
    } else if let Some(col) = &mapping.physical_column {
        format!("{alias}.{}", emitter.quote_ident(col))
    } else {
        return Err(vec![SemanticDiagnostic::error(
            "INVALID_MAPPING",
            format!("Mapping for `{obj_code}` has neither physicalColumn nor expressionSql"),
        )
        .with_object(obj_code)]);
    };

    if let Some(norm_rules) = &mapping.value_normalization {
        if !norm_rules.is_empty() {
            return Ok(wrap_value_normalization(&qualified_expr, norm_rules));
        }
    }

    Ok(qualified_expr)
}

pub(crate) fn render_metric_expr(
    snapshot: &PreparedSemanticSnapshot,
    obj_code: &str,
    join_plan: &JoinPlan,
    emitter: &dyn DialectEmitter,
    visiting: &mut BTreeSet<String>,
) -> Result<String, Vec<SemanticDiagnostic>> {
    if !visiting.insert(obj_code.to_string()) {
        return Err(vec![SemanticDiagnostic::error(
            "CYCLIC_DERIVED_METRIC",
            format!("Cyclic DERIVED metric `{obj_code}`"),
        )
        .with_object(obj_code)]);
    }

    let obj = snapshot.objects.get(obj_code).ok_or_else(|| {
        vec![SemanticDiagnostic::error(
            "UNKNOWN_SEMANTIC_OBJECT",
            format!("Unknown metric `{obj_code}`"),
        )
        .with_object(obj_code)]
    })?;

    let rendered = if obj.spec.metric_kind == Some(MetricKind::Derived) {
        let num_code = obj.spec.numerator_object_code.as_deref().unwrap();
        let den_code = obj.spec.denominator_object_code.as_deref().unwrap();
        let num_sql = render_metric_expr(snapshot, num_code, join_plan, emitter, visiting)?;
        let den_sql = render_metric_expr(snapshot, den_code, join_plan, emitter, visiting)?;
        emitter.render_safe_divide(&num_sql, &den_sql)
    } else {
        let base_expr = render_mapping_expr(snapshot, obj_code, join_plan, emitter)?;
        let inner_expr = if obj.spec.default_filters.is_empty() {
            base_expr
        } else {
            let mut preds = Vec::new();
            for df in &obj.spec.default_filters {
                preds.push(render_filter_predicate(snapshot, df, join_plan, emitter)?);
            }
            format!("CASE WHEN {} THEN {base_expr} END", preds.join(" AND "))
        };
        match obj.spec.aggregation.unwrap_or(AggregationKind::Sum) {
            AggregationKind::Sum => format!("SUM({inner_expr})"),
            AggregationKind::Count => format!("COUNT({inner_expr})"),
            AggregationKind::CountDistinct => format!("COUNT(DISTINCT {inner_expr})"),
            AggregationKind::Avg => format!("AVG({inner_expr})"),
            AggregationKind::Min => format!("MIN({inner_expr})"),
            AggregationKind::Max => format!("MAX({inner_expr})"),
        }
    };

    visiting.remove(obj_code);
    Ok(rendered)
}

pub(crate) fn render_filter_predicate(
    snapshot: &PreparedSemanticSnapshot,
    flt: &FilterRequest,
    join_plan: &JoinPlan,
    emitter: &dyn DialectEmitter,
) -> Result<String, Vec<SemanticDiagnostic>> {
    let lhs = render_mapping_expr(snapshot, &flt.object_code, join_plan, emitter)?;
    match flt.op {
        FilterOp::IsNull => Ok(format!("{lhs} IS NULL")),
        FilterOp::IsNotNull => Ok(format!("{lhs} IS NOT NULL")),
        FilterOp::Eq
        | FilterOp::Neq
        | FilterOp::Gt
        | FilterOp::Gte
        | FilterOp::Lt
        | FilterOp::Lte
        | FilterOp::Like => {
            let val = flt.values.first().ok_or_else(|| {
                vec![SemanticDiagnostic::error(
                    "INVALID_FILTER_VALUES",
                    format!(
                        "Filter on `{}` requires at least one value",
                        flt.object_code
                    ),
                )
                .with_object(&flt.object_code)]
            })?;
            let op_sql = match flt.op {
                FilterOp::Eq => "=",
                FilterOp::Neq => "<>",
                FilterOp::Gt => ">",
                FilterOp::Gte => ">=",
                FilterOp::Lt => "<",
                FilterOp::Lte => "<=",
                FilterOp::Like => "LIKE",
                _ => unreachable!(),
            };
            Ok(format!("{lhs} {op_sql} {}", render_sql_value(val)))
        }
        FilterOp::In | FilterOp::NotIn => {
            if flt.values.is_empty() {
                return Err(vec![SemanticDiagnostic::error(
                    "INVALID_FILTER_VALUES",
                    format!(
                        "IN/NOT_IN filter on `{}` requires non-empty values",
                        flt.object_code
                    ),
                )
                .with_object(&flt.object_code)]);
            }
            let list: Vec<String> = flt.values.iter().map(render_sql_value).collect();
            let op_sql = if flt.op == FilterOp::In {
                "IN"
            } else {
                "NOT IN"
            };
            Ok(format!("{lhs} {op_sql} ({})", list.join(", ")))
        }
    }
}

fn render_sql_value(v: &Value) -> String {
    match v {
        Value::Null => "NULL".into(),
        Value::Bool(b) => {
            if *b {
                "TRUE".into()
            } else {
                "FALSE".into()
            }
        }
        Value::Number(n) => n.to_string(),
        Value::String(s) => sql_string_literal(s),
        other => sql_string_literal(&other.to_string()),
    }
}

fn compute_max_sensitivity(
    snapshot: &PreparedSemanticSnapshot,
    used_objects: &BTreeSet<String>,
) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for code in used_objects {
        if let Some(Some(level)) = snapshot.objects.get(code).map(|o| &o.max_sensitivity) {
            let rank = sensitivity_rank(level);
            match &best {
                None => best = Some((rank, level.clone())),
                Some((r, _)) if rank > *r => best = Some((rank, level.clone())),
                _ => {}
            }
        }
    }
    best.map(|(_, s)| s)
}

fn sensitivity_rank(label: &str) -> u32 {
    let up = label.trim().to_ascii_uppercase();
    if let Some(rest) = up.strip_prefix('L') {
        if let Ok(n) = rest.parse::<u32>() {
            return n * 10;
        }
    }
    match up.as_str() {
        "PUBLIC" => 1,
        "INTERNAL" => 20,
        "CONFIDENTIAL" => 30,
        "PII" | "PHI" | "RESTRICTED" => 40,
        _ => 15,
    }
}

fn collect_label_violations(
    policy: &PolicySnapshot,
    physical_columns: &[String],
) -> Vec<PolicyViolation> {
    if policy.denied_labels.is_empty() {
        return Vec::new();
    }
    let denied: BTreeSet<String> = policy
        .denied_labels
        .iter()
        .map(|l| l.trim().to_ascii_uppercase())
        .collect();
    let mut violations = Vec::new();

    for full_col in physical_columns {
        let Some((rel, col)) = full_col.rsplit_once('.') else {
            continue;
        };
        let rel_lower = rel.to_ascii_lowercase();
        let col_lower = col.to_ascii_lowercase();

        let Some(rel_meta) = policy
            .relations
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == rel_lower)
            .map(|(_, v)| v)
        else {
            continue;
        };

        if let Some(table_labels) = &rel_meta.sensitivity_labels {
            for lbl in table_labels {
                let up = lbl.trim().to_ascii_uppercase();
                if denied.contains(&up) {
                    violations.push(PolicyViolation {
                        code: "POLICY_DENIED_SENSITIVITY_LABEL".into(),
                        message: format!(
                            "Physical column `{full_col}` inherits denied table sensitivity label `{lbl}`"
                        ),
                        physical_column: Some(full_col.clone()),
                        label: Some(lbl.clone()),
                        policy_rule: Some(format!("{}:deniedLabels:{lbl}", policy.policy_id)),
                    });
                }
            }
        }

        if let Some(col_labels) = rel_meta
            .column_labels
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == col_lower)
            .map(|(_, v)| v)
        {
            for lbl in col_labels {
                let up = lbl.trim().to_ascii_uppercase();
                if denied.contains(&up) {
                    violations.push(PolicyViolation {
                        code: "POLICY_DENIED_COLUMN_LABEL".into(),
                        message: format!(
                            "Physical column `{full_col}` carries denied sensitivity label `{lbl}`"
                        ),
                        physical_column: Some(full_col.clone()),
                        label: Some(lbl.clone()),
                        policy_rule: Some(format!("{}:deniedLabels:{lbl}", policy.policy_id)),
                    });
                }
            }
        }
    }

    violations
}
