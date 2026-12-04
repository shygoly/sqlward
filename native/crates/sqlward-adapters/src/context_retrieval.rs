//! `semantic-context-retrieval/v1`: bounded deterministic context retrieval over
//! versioned catalog, column lineage, dbt DAG, and approved semantic annotations.
//!
//! Guarantees (C1–C10):
//! - Zero SQL execution, zero network I/O, deterministic ranking & canonical SHA-256 digests.
//! - Distinguishes `DECLARED`, `INFERRED`, and `UNKNOWN` semantics explicitly.
//! - Redacts inaccessible tables/columns (by `deniedLabels` or tenant mismatch) before ranking
//!   or generating structured repair hints.
//! - Tenant + catalog revision + policy digest scoped bounded cache; stale metadata never
//!   serves cached context (`NEED_CONTEXT`).

use crate::canonical_sha256;
use serde::{Deserialize, Serialize};
use sqlward_adapter_polyglot::{extract_policy_facts, parse_expressions_bounded};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const CONTEXT_RETRIEVAL_CONTRACT_VERSION: &str = "semantic-context-retrieval/v1";
pub const DEFAULT_MAX_TABLES: usize = 10;
pub const HARD_MAX_TABLES: usize = 100;
pub const DEFAULT_MAX_COLUMNS_PER_TABLE: usize = 32;
pub const HARD_MAX_COLUMNS_PER_TABLE: usize = 200;
pub const DEFAULT_MAX_TOKENS_BUDGET: usize = 2_048;
pub const HARD_MAX_TOKENS_BUDGET: usize = 16_384;
pub const DEFAULT_MAX_CACHE_ENTRIES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SemanticProvenance {
    Declared,
    Inferred,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextColumnMeta {
    pub name: String,
    #[serde(default)]
    pub data_type: Option<String>,
    #[serde(default)]
    pub semantic_tags: Vec<String>,
    #[serde(default)]
    pub semantic_provenance: SemanticProvenance,
    #[serde(default)]
    pub sensitivity_labels: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextTableMeta {
    pub table: String,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub columns: Vec<ContextColumnMeta>,
    #[serde(default)]
    pub semantic_tags: Vec<String>,
    #[serde(default)]
    pub semantic_provenance: SemanticProvenance,
    #[serde(default)]
    pub sensitivity_labels: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextLineageEdge {
    pub source_table: String,
    pub source_column: String,
    pub target_table: String,
    pub target_column: String,
    #[serde(default)]
    pub provenance: SemanticProvenance,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextDbtNode {
    pub unique_id: String,
    pub relation: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticContextRequest {
    pub tenant_id: String,
    #[serde(default)]
    pub principal_id: String,
    #[serde(default)]
    pub principal_roles: Vec<String>,
    pub query: String,
    #[serde(default)]
    pub draft_sql: Option<String>,
    #[serde(default)]
    pub dialect: Option<String>,
    #[serde(default = "default_catalog_ver")]
    pub catalog_version: String,
    #[serde(default = "default_catalog_rev")]
    pub catalog_revision: String,
    #[serde(default)]
    pub catalog_stale: bool,
    #[serde(default = "default_policy_digest")]
    pub policy_digest: String,
    #[serde(default)]
    pub denied_labels: Vec<String>,
    #[serde(default)]
    pub catalog_tables: Vec<ContextTableMeta>,
    #[serde(default)]
    pub lineage_edges: Vec<ContextLineageEdge>,
    #[serde(default)]
    pub dbt_nodes: Vec<ContextDbtNode>,
    #[serde(default = "default_max_tables")]
    pub max_tables: usize,
    #[serde(default = "default_max_cols")]
    pub max_columns_per_table: usize,
    #[serde(default = "default_max_tokens")]
    pub max_tokens_budget: usize,
}

fn default_catalog_ver() -> String {
    "v1".into()
}
fn default_catalog_rev() -> String {
    "rev-0".into()
}
fn default_policy_digest() -> String {
    "0".repeat(64)
}
fn default_max_tables() -> usize {
    DEFAULT_MAX_TABLES
}
fn default_max_cols() -> usize {
    DEFAULT_MAX_COLUMNS_PER_TABLE
}
fn default_max_tokens() -> usize {
    DEFAULT_MAX_TOKENS_BUDGET
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetrievalEvidenceItem {
    pub signal: String,
    pub provenance: SemanticProvenance,
    pub weight: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RankedColumnContext {
    pub name: String,
    pub semantic_provenance: SemanticProvenance,
    pub semantic_tags: Vec<String>,
    pub score: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RankedTableContext {
    pub table: String,
    pub score: u32,
    pub semantic_provenance: SemanticProvenance,
    pub semantic_tags: Vec<String>,
    pub columns: Vec<RankedColumnContext>,
    pub evidence: Vec<RetrievalEvidenceItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StructuredRepairHint {
    pub code: String,
    pub severity: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggested_tables: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggested_columns: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticContextResponse {
    pub contract_version: String,
    pub status: String,
    pub tenant_id: String,
    pub catalog_version: String,
    pub catalog_revision: String,
    pub policy_digest: String,
    pub cache_key: String,
    pub cache_hit: bool,
    pub estimated_tokens: usize,
    pub redacted_table_count: usize,
    pub redacted_column_count: usize,
    pub declared_semantics_count: usize,
    pub inferred_semantics_count: usize,
    pub unknown_semantics_count: usize,
    pub ranked_tables: Vec<RankedTableContext>,
    pub repair_hints: Vec<StructuredRepairHint>,
    pub reason_codes: Vec<String>,
    pub context_digest: String,
}

/// Bounded cache keyed strictly by `(tenant, catalog_version, catalog_revision, policy_digest, ...)`.
#[derive(Debug, Clone)]
pub struct ContextRetrievalCache {
    max_entries: usize,
    entries: BTreeMap<String, SemanticContextResponse>,
    order: VecDeque<String>,
}

impl Default for ContextRetrievalCache {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_CACHE_ENTRIES)
    }
}

impl ContextRetrievalCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.clamp(1, 4_096),
            entries: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn retrieve_or_compute(
        &mut self,
        req: &SemanticContextRequest,
    ) -> Result<SemanticContextResponse, String> {
        let key = compute_cache_key(req)?;
        if req.catalog_stale {
            // Stale catalog NEVER serves cached context.
            return retrieve_semantic_context(req);
        }
        if let Some(hit) = self.entries.get(&key) {
            // Double-check tenant & revision identity before returning.
            if hit.tenant_id == req.tenant_id
                && hit.catalog_version == req.catalog_version
                && hit.catalog_revision == req.catalog_revision
                && hit.policy_digest == req.policy_digest
            {
                let mut cloned = hit.clone();
                cloned.cache_hit = true;
                return Ok(cloned);
            }
        }
        let resp = retrieve_semantic_context(req)?;
        if resp.status == "OK" {
            if self.entries.len() >= self.max_entries {
                if let Some(oldest) = self.order.pop_front() {
                    self.entries.remove(&oldest);
                }
            }
            self.order.push_back(key.clone());
            self.entries.insert(key, resp.clone());
        }
        Ok(resp)
    }
}

pub fn compute_cache_key(req: &SemanticContextRequest) -> Result<String, String> {
    let mut roles = req.principal_roles.clone();
    roles.sort();
    roles.dedup();
    let mut denied = req.denied_labels.clone();
    denied.sort();
    denied.dedup();
    canonical_sha256(&serde_json::json!({
        "tenantId": req.tenant_id,
        "principalId": req.principal_id,
        "principalRoles": roles,
        "catalogVersion": req.catalog_version,
        "catalogRevision": req.catalog_revision,
        "policyDigest": req.policy_digest,
        "deniedLabels": denied,
        "query": req.query.trim(),
        "draftSql": req.draft_sql.as_deref().map(str::trim),
        "dialect": req.dialect.as_deref(),
        "maxTables": req.max_tables.clamp(1, HARD_MAX_TABLES),
        "maxColumnsPerTable": req.max_columns_per_table.clamp(1, HARD_MAX_COLUMNS_PER_TABLE),
        "maxTokensBudget": req.max_tokens_budget.clamp(64, HARD_MAX_TOKENS_BUDGET),
    }))
}

fn tokenize(text: &str) -> BTreeSet<String> {
    const STOP: &[&str] = &[
        "the", "and", "for", "from", "with", "into", "that", "this", "what", "which", "show",
        "find", "get", "select", "where", "table", "column", "sql", "all", "by", "of", "to", "in",
        "on", "as", "is", "are", "per",
    ];
    let stop: BTreeSet<&str> = STOP.iter().copied().collect();
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| s.len() >= 2 && !stop.contains(s.as_str()))
        .collect()
}

fn estimate_table_tokens(t: &RankedTableContext) -> usize {
    let base = 12 + t.table.len() / 4;
    let cols: usize = t
        .columns
        .iter()
        .map(|c| 4 + c.name.len() / 4 + c.semantic_tags.len() * 3)
        .sum();
    let ev = t.evidence.len() * 6;
    base + cols + ev
}

pub fn retrieve_semantic_context(
    req: &SemanticContextRequest,
) -> Result<SemanticContextResponse, String> {
    if req.tenant_id.trim().is_empty() {
        return Err("tenantId must be non-empty".into());
    }
    if req.query.trim().is_empty() && req.draft_sql.as_deref().unwrap_or("").trim().is_empty() {
        return Err("query or draftSql must be non-empty".into());
    }
    let cache_key = compute_cache_key(req)?;

    if req.catalog_stale {
        let mut resp = SemanticContextResponse {
            contract_version: CONTEXT_RETRIEVAL_CONTRACT_VERSION.into(),
            status: "NEED_CONTEXT".into(),
            tenant_id: req.tenant_id.clone(),
            catalog_version: req.catalog_version.clone(),
            catalog_revision: req.catalog_revision.clone(),
            policy_digest: req.policy_digest.clone(),
            cache_key,
            cache_hit: false,
            estimated_tokens: 0,
            redacted_table_count: 0,
            redacted_column_count: 0,
            declared_semantics_count: 0,
            inferred_semantics_count: 0,
            unknown_semantics_count: 0,
            ranked_tables: vec![],
            repair_hints: vec![],
            reason_codes: vec!["CONTEXT_STALE_CATALOG".into()],
            context_digest: String::new(),
        };
        resp.context_digest = canonical_sha256(&resp)?;
        return Ok(resp);
    }

    let max_tables = req.max_tables.clamp(1, HARD_MAX_TABLES);
    let max_cols = req
        .max_columns_per_table
        .clamp(1, HARD_MAX_COLUMNS_PER_TABLE);
    let max_tokens = req.max_tokens_budget.clamp(64, HARD_MAX_TOKENS_BUDGET);
    let denied_labels: BTreeSet<String> = req
        .denied_labels
        .iter()
        .map(|l| l.trim().to_ascii_uppercase())
        .collect();

    // 1. Redact inaccessible tables & columns BEFORE any ranking or hint generation.
    let mut redacted_tables = 0usize;
    let mut redacted_cols = 0usize;
    let mut accessible: BTreeMap<String, ContextTableMeta> = BTreeMap::new();
    let mut redacted_names: BTreeSet<String> = BTreeSet::new();

    for tbl in &req.catalog_tables {
        let wrong_tenant = tbl.tenant_id.as_deref().is_some_and(|t| t != req.tenant_id);
        let denied_tbl = tbl
            .sensitivity_labels
            .iter()
            .any(|l| denied_labels.contains(&l.trim().to_ascii_uppercase()));
        if wrong_tenant || denied_tbl {
            redacted_tables += 1;
            redacted_names.insert(tbl.table.to_ascii_lowercase());
            continue;
        }
        let mut clean_cols = Vec::new();
        for col in &tbl.columns {
            let denied_col = col
                .sensitivity_labels
                .iter()
                .any(|l| denied_labels.contains(&l.trim().to_ascii_uppercase()));
            if denied_col {
                redacted_cols += 1;
                continue;
            }
            clean_cols.push(col.clone());
        }
        let mut clean_tbl = tbl.clone();
        clean_tbl.columns = clean_cols;
        accessible.insert(clean_tbl.table.to_ascii_lowercase(), clean_tbl);
    }

    // 2. Analyze optional draft_sql statically (NEVER execute SQL) for referenced relations & repair hints.
    let mut draft_relations: BTreeSet<String> = BTreeSet::new();
    let mut repair_hints: Vec<StructuredRepairHint> = Vec::new();
    if let Some(draft) = req
        .draft_sql
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let dialect = req.dialect.as_deref().unwrap_or("postgres");
        let facts = extract_policy_facts(draft, dialect, None, 256_000, 20_000, true);
        if facts.has_dynamic_templates {
            repair_hints.push(StructuredRepairHint {
                code: "REPAIR_DYNAMIC_SQL".into(),
                severity: "ERROR".into(),
                message: "Remove unresolved dynamic template or executable fragment; use bound parameters.".into(),
                suggested_tables: vec![],
                suggested_columns: vec![],
            });
        } else if facts.parse_error.is_some()
            || parse_expressions_bounded(draft, dialect, 256_000, 20_000, 128).is_err()
        {
            repair_hints.push(StructuredRepairHint {
                code: "REPAIR_SYNTAX_ERROR".into(),
                severity: "ERROR".into(),
                message: "Draft SQL failed static syntax validation; no SQL was executed.".into(),
                suggested_tables: vec![],
                suggested_columns: vec![],
            });
        } else {
            let has_star = draft.contains('*');
            for stmt in &facts.statements {
                for r in &stmt.relations {
                    let key = r.canonical_key.to_ascii_lowercase();
                    draft_relations.insert(key.clone());
                    if redacted_names.contains(&key) {
                        repair_hints.push(StructuredRepairHint {
                            code: "REPAIR_INACCESSIBLE_RELATION".into(),
                            severity: "ERROR".into(),
                            message: "Referenced relation is restricted under the active policy snapshot.".into(),
                            suggested_tables: vec![],
                            suggested_columns: vec![],
                        });
                    } else if !accessible.contains_key(&key) {
                        let q_tokens = tokenize(&key);
                        let mut candidates: Vec<(usize, String)> = accessible
                            .values()
                            .map(|t| {
                                let tt = tokenize(&t.table);
                                (tt.intersection(&q_tokens).count(), t.table.clone())
                            })
                            .filter(|(overlap, _)| *overlap > 0)
                            .collect();
                        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                        let suggested: Vec<String> =
                            candidates.into_iter().take(3).map(|(_, n)| n).collect();
                        repair_hints.push(StructuredRepairHint {
                            code: "REPAIR_UNKNOWN_TABLE".into(),
                            severity: "WARN".into(),
                            message: "Referenced table was not found in accessible catalog.".into(),
                            suggested_tables: suggested,
                            suggested_columns: vec![],
                        });
                    } else if has_star {
                        if let Some(tbl) = accessible.get(&key) {
                            let safe_cols: Vec<String> =
                                tbl.columns.iter().take(8).map(|c| c.name.clone()).collect();
                            repair_hints.push(StructuredRepairHint {
                                code: "REPAIR_EXPAND_WILDCARD".into(),
                                severity: "INFO".into(),
                                message: "Replace SELECT * with explicit accessible columns for deterministic binding.".into(),
                                suggested_tables: vec![tbl.table.clone()],
                                suggested_columns: safe_cols,
                            });
                        }
                    }
                }
            }
        }
    }

    // 3. Deterministic primary scoring over accessible tables, columns & approved semantic annotations.
    let query_tokens = tokenize(&req.query);
    let mut table_scores: BTreeMap<String, u32> = BTreeMap::new();
    let mut table_evidence: BTreeMap<String, Vec<RetrievalEvidenceItem>> = BTreeMap::new();
    let mut col_scores: BTreeMap<(String, String), u32> = BTreeMap::new();

    for (key, tbl) in &accessible {
        let mut score = 0u32;
        let mut ev = Vec::new();
        let name_toks = tokenize(&tbl.table);
        let name_hits = name_toks.intersection(&query_tokens).count() as u32;
        if name_hits > 0 {
            let w = name_hits * 20;
            score += w;
            ev.push(RetrievalEvidenceItem {
                signal: "CATALOG_NAME_MATCH".into(),
                provenance: SemanticProvenance::Declared,
                weight: w,
            });
        }

        let sem_toks: BTreeSet<String> =
            tbl.semantic_tags.iter().flat_map(|t| tokenize(t)).collect();
        let sem_hits = sem_toks.intersection(&query_tokens).count() as u32;
        if sem_hits > 0 {
            let mult = match tbl.semantic_provenance {
                SemanticProvenance::Declared => 28,
                SemanticProvenance::Inferred => 16,
                SemanticProvenance::Unknown => 6,
            };
            let w = sem_hits * mult;
            score += w;
            ev.push(RetrievalEvidenceItem {
                signal: "SEMANTIC_ANNOTATION_MATCH".into(),
                provenance: tbl.semantic_provenance,
                weight: w,
            });
        }

        if draft_relations.contains(key) {
            score += 35;
            ev.push(RetrievalEvidenceItem {
                signal: "DRAFT_SQL_REFERENCE".into(),
                provenance: SemanticProvenance::Declared,
                weight: 35,
            });
        }

        let mut col_hit_total = 0u32;
        for col in &tbl.columns {
            let mut cs = 0u32;
            let ct = tokenize(&col.name);
            cs += (ct.intersection(&query_tokens).count() as u32) * 14;
            let st: BTreeSet<String> = col.semantic_tags.iter().flat_map(|s| tokenize(s)).collect();
            let sm = st.intersection(&query_tokens).count() as u32;
            if sm > 0 {
                let m = match col.semantic_provenance {
                    SemanticProvenance::Declared => 22,
                    SemanticProvenance::Inferred => 12,
                    SemanticProvenance::Unknown => 4,
                };
                cs += sm * m;
            }
            if cs > 0 {
                col_hit_total += cs;
                col_scores.insert((key.clone(), col.name.to_ascii_lowercase()), cs);
            }
        }
        if col_hit_total > 0 {
            let capped = col_hit_total.min(60);
            score += capped;
            ev.push(RetrievalEvidenceItem {
                signal: "COLUMN_MATCH".into(),
                provenance: SemanticProvenance::Declared,
                weight: capped,
            });
        }

        if score > 0 {
            table_scores.insert(key.clone(), score);
            table_evidence.insert(key.clone(), ev);
        }
    }

    // 4. Grounded 1-hop expansion via column lineage edges and dbt DAG (strictly over accessible tables).
    let seed_tables: Vec<(String, u32)> =
        table_scores.iter().map(|(k, v)| (k.clone(), *v)).collect();
    let seed_set: BTreeSet<String> = seed_tables.iter().map(|(k, _)| k.clone()).collect();

    for edge in &req.lineage_edges {
        let src = edge.source_table.to_ascii_lowercase();
        let tgt = edge.target_table.to_ascii_lowercase();
        if !accessible.contains_key(&src) || !accessible.contains_key(&tgt) {
            continue;
        }
        if seed_set.contains(&tgt) && !seed_set.contains(&src) {
            let bonus = 18u32;
            *table_scores.entry(src.clone()).or_insert(0) += bonus;
            table_evidence
                .entry(src.clone())
                .or_default()
                .push(RetrievalEvidenceItem {
                    signal: "LINEAGE_UPSTREAM_NEIGHBOR".into(),
                    provenance: edge.provenance,
                    weight: bonus,
                });
            *col_scores
                .entry((src, edge.source_column.to_ascii_lowercase()))
                .or_insert(0) += 12;
        } else if seed_set.contains(&src) && !seed_set.contains(&tgt) {
            let bonus = 14u32;
            *table_scores.entry(tgt.clone()).or_insert(0) += bonus;
            table_evidence
                .entry(tgt.clone())
                .or_default()
                .push(RetrievalEvidenceItem {
                    signal: "LINEAGE_DOWNSTREAM_NEIGHBOR".into(),
                    provenance: edge.provenance,
                    weight: bonus,
                });
            *col_scores
                .entry((tgt, edge.target_column.to_ascii_lowercase()))
                .or_insert(0) += 10;
        }
    }

    // dbt DAG expansion
    let id_to_rel: BTreeMap<String, String> = req
        .dbt_nodes
        .iter()
        .map(|n| (n.unique_id.clone(), n.relation.to_ascii_lowercase()))
        .collect();
    for node in &req.dbt_nodes {
        let rel = node.relation.to_ascii_lowercase();
        if !accessible.contains_key(&rel) {
            continue;
        }
        let tag_hits = node
            .tags
            .iter()
            .flat_map(|t| tokenize(t))
            .filter(|t| query_tokens.contains(t))
            .count() as u32;
        if tag_hits > 0 {
            let bonus = tag_hits * 16;
            *table_scores.entry(rel.clone()).or_insert(0) += bonus;
            table_evidence
                .entry(rel.clone())
                .or_default()
                .push(RetrievalEvidenceItem {
                    signal: "DBT_TAG_MATCH".into(),
                    provenance: SemanticProvenance::Declared,
                    weight: bonus,
                });
        }
        if seed_set.contains(&rel) {
            for dep in &node.depends_on {
                if let Some(dep_rel) = id_to_rel.get(dep) {
                    if accessible.contains_key(dep_rel) && !seed_set.contains(dep_rel) {
                        let bonus = 15u32;
                        *table_scores.entry(dep_rel.clone()).or_insert(0) += bonus;
                        table_evidence.entry(dep_rel.clone()).or_default().push(
                            RetrievalEvidenceItem {
                                signal: "DBT_DAG_DEPENDENCY".into(),
                                provenance: SemanticProvenance::Declared,
                                weight: bonus,
                            },
                        );
                    }
                }
            }
        }
    }

    // 5. Sort deterministically (`score DESC, table ASC`) and pack within `max_tables` and `max_tokens`.
    let mut ranked_keys: Vec<(String, u32)> = table_scores.into_iter().collect();
    ranked_keys.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut ranked_tables = Vec::new();
    let mut used_tokens = 0usize;
    let mut declared_cnt = 0usize;
    let mut inferred_cnt = 0usize;
    let mut unknown_cnt = 0usize;

    for (key, score) in ranked_keys {
        if ranked_tables.len() >= max_tables {
            break;
        }
        let Some(tbl) = accessible.get(&key) else {
            continue;
        };
        let mut cols: Vec<RankedColumnContext> = tbl
            .columns
            .iter()
            .map(|c| {
                let cs = *col_scores
                    .get(&(key.clone(), c.name.to_ascii_lowercase()))
                    .unwrap_or(&0);
                RankedColumnContext {
                    name: c.name.clone(),
                    semantic_provenance: c.semantic_provenance,
                    semantic_tags: c.semantic_tags.clone(),
                    score: cs,
                }
            })
            .collect();
        cols.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.name.cmp(&b.name)));
        cols.truncate(max_cols);

        let mut ev = table_evidence.remove(&key).unwrap_or_default();
        ev.sort_by(|a, b| {
            b.weight
                .cmp(&a.weight)
                .then_with(|| a.signal.cmp(&b.signal))
        });

        let candidate = RankedTableContext {
            table: tbl.table.clone(),
            score,
            semantic_provenance: tbl.semantic_provenance,
            semantic_tags: tbl.semantic_tags.clone(),
            columns: cols,
            evidence: ev,
        };
        let cost = estimate_table_tokens(&candidate);
        if used_tokens + cost > max_tokens && !ranked_tables.is_empty() {
            break;
        }
        used_tokens += cost;
        match candidate.semantic_provenance {
            SemanticProvenance::Declared => declared_cnt += 1,
            SemanticProvenance::Inferred => inferred_cnt += 1,
            SemanticProvenance::Unknown => unknown_cnt += 1,
        }
        for c in &candidate.columns {
            match c.semantic_provenance {
                SemanticProvenance::Declared => declared_cnt += 1,
                SemanticProvenance::Inferred => inferred_cnt += 1,
                SemanticProvenance::Unknown => unknown_cnt += 1,
            }
        }
        ranked_tables.push(candidate);
    }

    let mut reason_codes = Vec::new();
    if ranked_tables.is_empty() {
        reason_codes.push("CONTEXT_NO_ACCESSIBLE_MATCH".into());
    } else {
        reason_codes.push("CONTEXT_RETRIEVED".into());
    }
    if redacted_tables > 0 || redacted_cols > 0 {
        reason_codes.push("CONTEXT_METADATA_REDACTED".into());
    }
    if unknown_cnt > 0 {
        reason_codes.push("CONTEXT_CONTAINS_UNKNOWN_SEMANTICS".into());
    }

    let mut resp = SemanticContextResponse {
        contract_version: CONTEXT_RETRIEVAL_CONTRACT_VERSION.into(),
        status: "OK".into(),
        tenant_id: req.tenant_id.clone(),
        catalog_version: req.catalog_version.clone(),
        catalog_revision: req.catalog_revision.clone(),
        policy_digest: req.policy_digest.clone(),
        cache_key,
        cache_hit: false,
        estimated_tokens: used_tokens,
        redacted_table_count: redacted_tables,
        redacted_column_count: redacted_cols,
        declared_semantics_count: declared_cnt,
        inferred_semantics_count: inferred_cnt,
        unknown_semantics_count: unknown_cnt,
        ranked_tables,
        repair_hints,
        reason_codes,
        context_digest: String::new(),
    };
    resp.context_digest = canonical_sha256(&resp)?;
    Ok(resp)
}
