//! Deterministic local policy decisions and replayable evidence digests.
//!
//! Full M6 semantics remain owned by guardrail child changes; this crate ports
//! the open-core decision/evidence envelope for native promotion later.

pub mod m6_policy;
pub mod m6_receipt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlward_ir::{BoundGraph, ColumnEdge, DependencyType};
use sqlward_lineage::canonical_graph_digest;
use std::collections::BTreeMap;
use thiserror::Error;

pub const POLICY_VERSION: &str = "0.3.0";
pub const EVIDENCE_VERSION: &str = "0.3.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Decision {
    Pass,
    Block,
    Inconclusive,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("missing evidence")]
    MissingEvidence,
    #[error("same revision compare is invalid")]
    SameRevision,
    #[error("evidence tamper detected")]
    Tamper,
    #[error("evidence decision mismatch on replay")]
    ReplayMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceBundle {
    pub evidence_version: String,
    pub policy_version: String,
    pub input_sha256: String,
    pub graph_digest: String,
    pub decision: Decision,
    pub reason_codes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyRequest {
    pub base_revision: String,
    pub head_revision: String,
    pub protected: bool,
    pub base_edges: Vec<ColumnEdge>,
    pub head_edges: Vec<ColumnEdge>,
    pub unknowns_present: bool,
    /// When true, any lineage change on a protected path fails closed as BLOCK.
    #[serde(default)]
    pub protected_lineage_change_blocks: bool,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn sort_json_value(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut ordered = BTreeMap::new();
            for (k, v) in map {
                ordered.insert(k.clone(), sort_json_value(v));
            }
            serde_json::Value::Object(ordered.into_iter().collect())
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(sort_json_value).collect())
        }
        other => other.clone(),
    }
}

/// Engine-compatible canonical JSON bytes (`sort_keys`, compact separators, UTF-8).
pub fn canonical_json_bytes(value: &serde_json::Value) -> Result<Vec<u8>, serde_json::Error> {
    let sorted = sort_json_value(value);
    serde_json::to_vec(&sorted)
}

/// Engine-compatible canonical JSON SHA-256 (`sort_keys`, compact separators, UTF-8).
pub fn canonical_json_sha256(value: &serde_json::Value) -> Result<String, serde_json::Error> {
    let payload = canonical_json_bytes(value)?;
    Ok(sha256_hex(&payload))
}

fn escape_non_ascii_json(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii() {
            out.push(ch);
        } else {
            let mut buf = [0u16; 2];
            for code_unit in ch.encode_utf16(&mut buf) {
                out.push_str(&format!("\\u{code_unit:04x}"));
            }
        }
    }
    out
}

/// Canonical JSON SHA-256 matching Python `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
pub fn canonical_ascii_json_sha256(value: &serde_json::Value) -> Result<String, serde_json::Error> {
    let sorted = sort_json_value(value);
    let s = serde_json::to_string(&sorted)?;
    let ascii = escape_non_ascii_json(&s);
    Ok(sha256_hex(ascii.as_bytes()))
}

/// Offline verification of a `workflow-evidence/v1` bundle exported by `polyglot-workflow-security`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkflowEvidenceBundleV1 {
    pub schema_version: String,
    pub base_revision: String,
    pub head_revision: String,
    pub input_digest: String,
    pub catalog_digest: String,
    pub base_graph_digest: String,
    pub head_graph_digest: String,
    pub parser_backend: String,
    pub parser_version: String,
    pub ir_version: String,
    pub policy_version: String,
    pub protected: bool,
    pub catalog_completeness: String,
    #[serde(default)]
    pub affected_paths: Vec<serde_json::Value>,
    #[serde(default)]
    pub reason_codes: Vec<String>,
    pub decision: String,
    #[serde(default)]
    pub bundle_digest: String,
}

impl WorkflowEvidenceBundleV1 {
    pub fn compute_bundle_digest(&self) -> Result<String, serde_json::Error> {
        let mut dedup_reasons: Vec<String> = self.reason_codes.clone();
        dedup_reasons.sort();
        dedup_reasons.dedup();
        let payload = serde_json::json!({
            "schemaVersion": self.schema_version,
            "baseRevision": self.base_revision,
            "headRevision": self.head_revision,
            "inputDigest": self.input_digest,
            "catalogDigest": self.catalog_digest,
            "baseGraphDigest": self.base_graph_digest,
            "headGraphDigest": self.head_graph_digest,
            "parserBackend": self.parser_backend,
            "parserVersion": self.parser_version,
            "irVersion": self.ir_version,
            "policyVersion": self.policy_version,
            "protected": self.protected,
            "catalogCompleteness": self.catalog_completeness,
            "affectedPaths": self.affected_paths,
            "reasonCodes": dedup_reasons,
            "decision": self.decision,
        });
        canonical_ascii_json_sha256(&payload)
    }

    pub fn verify(&self) -> Result<(), PolicyError> {
        if self.bundle_digest.is_empty()
            || self.input_digest.is_empty()
            || self.base_graph_digest.is_empty()
            || self.head_graph_digest.is_empty()
        {
            return Err(PolicyError::MissingEvidence);
        }
        let expected = self
            .compute_bundle_digest()
            .map_err(|_| PolicyError::Tamper)?;
        if expected != self.bundle_digest {
            return Err(PolicyError::Tamper);
        }
        Ok(())
    }
}

/// Inputs that feed ParseEvidence.contextSha256 (aligned with engine `build_evidence` payload).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParseContextFingerprint {
    pub evidence_version: String,
    pub contract_version: String,
    pub parser_version: String,
    pub sqlglot_version: String,
    pub dependency_lock_digest: String,
    pub build_source_identity: String,
    pub dialect_context: Option<serde_json::Value>,
    pub dialect: String,
    pub identifier_policy: String,
    pub default_schema_state: String,
    pub default_schema_sha256: Option<String>,
    pub catalog_schema_state: String,
    pub schema_sha256: Option<String>,
    pub effective_limits_sha256: String,
    pub input_sha256: String,
}

pub fn context_sha256(fp: &ParseContextFingerprint) -> Result<String, serde_json::Error> {
    let value = serde_json::to_value(fp)?;
    canonical_json_sha256(&value)
}

pub fn decide(req: &PolicyRequest) -> Result<(Decision, Vec<String>), PolicyError> {
    if req.base_revision == req.head_revision {
        return Err(PolicyError::SameRevision);
    }
    let mut reasons = Vec::new();
    if req.unknowns_present {
        reasons.push("UNKNOWN_PRESENT".into());
        if req.protected {
            return Ok((Decision::Block, reasons));
        }
        return Ok((Decision::Inconclusive, reasons));
    }
    let changed = edges_changed(&req.base_edges, &req.head_edges);
    if changed {
        reasons.push("LINEAGE_CHANGED".into());
        if req.protected && req.protected_lineage_change_blocks {
            return Ok((Decision::Block, reasons));
        }
        Ok((Decision::Pass, reasons))
    } else {
        reasons.push("NO_LINEAGE_CHANGE".into());
        Ok((Decision::Pass, reasons))
    }
}

/// Replay: sealed evidence must still verify against the same graph and decision.
pub fn replay_evidence(
    bundle: &EvidenceBundle,
    graph: &BoundGraph,
    expected_decision: Decision,
) -> Result<(), PolicyError> {
    require_evidence(Some(bundle))?;
    verify_evidence(bundle, graph)?;
    if bundle.decision != expected_decision {
        return Err(PolicyError::ReplayMismatch);
    }
    Ok(())
}

fn edges_changed(base: &[ColumnEdge], head: &[ColumnEdge]) -> bool {
    let mut b: Vec<_> = base.iter().map(edge_key).collect();
    let mut h: Vec<_> = head.iter().map(edge_key).collect();
    b.sort();
    h.sort();
    b != h
}

fn edge_key(e: &ColumnEdge) -> String {
    format!(
        "{}|{}|{}|{}|{:?}|{}",
        e.source_table,
        e.source_column,
        e.target_table,
        e.target_column,
        e.dependency_type,
        e.relation
    )
}

pub fn seal_evidence(
    input_fingerprint: &str,
    graph: &BoundGraph,
    decision: Decision,
    reasons: Vec<String>,
) -> EvidenceBundle {
    // Must match worker/CLI `canonical_graph_digest` — never raw serde_json dumps.
    let graph_digest = canonical_graph_digest(graph).unwrap_or_default();
    EvidenceBundle {
        evidence_version: EVIDENCE_VERSION.into(),
        policy_version: POLICY_VERSION.into(),
        input_sha256: input_fingerprint.into(),
        graph_digest,
        decision,
        reason_codes: reasons,
    }
}

pub fn verify_evidence(bundle: &EvidenceBundle, graph: &BoundGraph) -> Result<(), PolicyError> {
    if bundle.input_sha256.is_empty() || bundle.graph_digest.is_empty() {
        return Err(PolicyError::MissingEvidence);
    }
    let expected = canonical_graph_digest(graph).unwrap_or_default();
    if expected != bundle.graph_digest {
        return Err(PolicyError::Tamper);
    }
    Ok(())
}

/// Require an evidence bundle before treating a decision as replayable.
pub fn require_evidence(bundle: Option<&EvidenceBundle>) -> Result<(), PolicyError> {
    match bundle {
        Some(b) if !b.input_sha256.is_empty() && !b.graph_digest.is_empty() => Ok(()),
        _ => Err(PolicyError::MissingEvidence),
    }
}

pub fn has_unknown_dependency(edges: &[ColumnEdge]) -> bool {
    edges
        .iter()
        .any(|e| matches!(e.dependency_type, DependencyType::Unknown))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlward_ir::{CatalogCompleteness, IR_SCHEMA_VERSION};

    fn edge(rel: &str) -> ColumnEdge {
        ColumnEdge {
            source_table: "s.t".into(),
            source_column: "a".into(),
            target_table: "d.t".into(),
            target_column: "a".into(),
            dependency_type: DependencyType::Direct,
            relation: rel.into(),
            transform_expr: None,
            masking_applied: false,
            source_table_as_written: None,
            target_table_as_written: None,
        }
    }

    #[test]
    fn protected_unknown_blocks() {
        let req = PolicyRequest {
            base_revision: "aaa".into(),
            head_revision: "bbb".into(),
            protected: true,
            base_edges: vec![],
            head_edges: vec![edge("COPY")],
            unknowns_present: true,
            protected_lineage_change_blocks: false,
        };
        let (d, reasons) = decide(&req).unwrap();
        assert_eq!(d, Decision::Block);
        assert!(reasons.contains(&"UNKNOWN_PRESENT".into()));
    }

    #[test]
    fn same_revision_rejected() {
        let req = PolicyRequest {
            base_revision: "aaa".into(),
            head_revision: "aaa".into(),
            protected: false,
            base_edges: vec![],
            head_edges: vec![],
            unknowns_present: false,
            protected_lineage_change_blocks: false,
        };
        assert_eq!(decide(&req).unwrap_err(), PolicyError::SameRevision);
    }

    #[test]
    fn protected_lineage_change_blocks() {
        let req = PolicyRequest {
            base_revision: "aaa".into(),
            head_revision: "bbb".into(),
            protected: true,
            base_edges: vec![edge("COPY")],
            head_edges: vec![edge("TRANSFORM")],
            unknowns_present: false,
            protected_lineage_change_blocks: true,
        };
        let (d, reasons) = decide(&req).unwrap();
        assert_eq!(d, Decision::Block);
        assert!(reasons.contains(&"LINEAGE_CHANGED".into()));
    }

    #[test]
    fn replay_evidence_checks_decision() {
        let graph = BoundGraph {
            schema_version: IR_SCHEMA_VERSION.into(),
            completeness: CatalogCompleteness::Absent,
            edges: vec![edge("COPY")],
            unknowns: vec![],
        };
        let bundle = seal_evidence("deadbeef", &graph, Decision::Pass, vec![]);
        replay_evidence(&bundle, &graph, Decision::Pass).unwrap();
        assert_eq!(
            replay_evidence(&bundle, &graph, Decision::Block).unwrap_err(),
            PolicyError::ReplayMismatch
        );
    }

    #[test]
    fn tamper_detection() {
        let graph = BoundGraph {
            schema_version: IR_SCHEMA_VERSION.into(),
            completeness: CatalogCompleteness::Absent,
            edges: vec![edge("COPY")],
            unknowns: vec![],
        };
        let bundle = seal_evidence("deadbeef", &graph, Decision::Pass, vec![]);
        verify_evidence(&bundle, &graph).unwrap();
        let mut tampered = graph.clone();
        tampered.edges[0].relation = "TRANSFORM".into();
        assert_eq!(
            verify_evidence(&bundle, &tampered).unwrap_err(),
            PolicyError::Tamper
        );
    }

    #[test]
    fn seal_digest_matches_canonical_graph_digest() {
        let graph = BoundGraph {
            schema_version: IR_SCHEMA_VERSION.into(),
            completeness: CatalogCompleteness::Absent,
            edges: vec![edge("COPY")],
            unknowns: vec![],
        };
        let bundle = seal_evidence("deadbeef", &graph, Decision::Pass, vec![]);
        assert_eq!(bundle.graph_digest, canonical_graph_digest(&graph).unwrap());
    }

    #[test]
    fn context_sha_stable_and_sensitive_to_dialect() {
        let mut a = ParseContextFingerprint {
            evidence_version: EVIDENCE_VERSION.into(),
            contract_version: "1.0.0".into(),
            parser_version: "0.1.0".into(),
            sqlglot_version: "n/a-native-polyglot".into(),
            dependency_lock_digest: "polyglot-sql@0.14.4".into(),
            build_source_identity: "native-cli:0.1.0".into(),
            dialect_context: None,
            dialect: "postgres".into(),
            identifier_policy: "postgres:unquoted-lower,quoted-case-sensitive".into(),
            default_schema_state: "absent".into(),
            default_schema_sha256: None,
            catalog_schema_state: "absent".into(),
            schema_sha256: None,
            effective_limits_sha256: "abc".into(),
            input_sha256: "deadbeef".into(),
        };
        let h1 = context_sha256(&a).unwrap();
        let h2 = context_sha256(&a).unwrap();
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
        a.dialect = "mysql".into();
        let h3 = context_sha256(&a).unwrap();
        assert_ne!(h1, h3);
    }

    #[test]
    fn missing_evidence_rejected() {
        assert_eq!(
            require_evidence(None).unwrap_err(),
            PolicyError::MissingEvidence
        );
        let empty = EvidenceBundle {
            evidence_version: EVIDENCE_VERSION.into(),
            policy_version: POLICY_VERSION.into(),
            input_sha256: String::new(),
            graph_digest: String::new(),
            decision: Decision::Pass,
            reason_codes: vec![],
        };
        assert_eq!(
            require_evidence(Some(&empty)).unwrap_err(),
            PolicyError::MissingEvidence
        );
        assert_eq!(
            verify_evidence(
                &empty,
                &BoundGraph {
                    schema_version: IR_SCHEMA_VERSION.into(),
                    completeness: CatalogCompleteness::Absent,
                    edges: vec![],
                    unknowns: vec![],
                }
            )
            .unwrap_err(),
            PolicyError::MissingEvidence
        );
    }

    #[test]
    fn property_policy_snapshot_digest_permutation_invariant() {
        let mut s1 = m6_policy::PolicySnapshot::new("pol-prop", "1.0.0");
        s1.allowed_functions = vec!["sum".into(), "avg".into(), "count".into()];
        s1.denied_labels = vec!["SECRET".into(), "PII".into()];
        s1.allowed_roles = vec!["analyst".into(), "auditor".into()];

        let mut s2 = m6_policy::PolicySnapshot::new("pol-prop", "1.0.0");
        s2.allowed_functions = vec!["COUNT".into(), "SUM".into(), "AVG".into(), "sum".into()];
        s2.denied_labels = vec!["PII".into(), "SECRET".into()];
        s2.allowed_roles = vec!["auditor".into(), "analyst".into()];

        assert_eq!(s1.digest().unwrap(), s2.digest().unwrap());
    }

    #[test]
    fn property_workflow_evidence_v1_roundtrip_and_tamper_rejected() {
        let mut bundle = WorkflowEvidenceBundleV1 {
            schema_version: "workflow-evidence/v1".into(),
            base_revision: "rev-1".into(),
            head_revision: "rev-2".into(),
            input_digest: "1".repeat(64),
            catalog_digest: "2".repeat(64),
            base_graph_digest: "3".repeat(64),
            head_graph_digest: "4".repeat(64),
            parser_backend: "polyglot-sql".into(),
            parser_version: "0.14.4".into(),
            ir_version: "workflow-graph/v1".into(),
            policy_version: "impact-policy/v1".into(),
            protected: true,
            catalog_completeness: "COMPLETE".into(),
            affected_paths: vec![],
            reason_codes: vec!["EDGES_ADDED".into()],
            decision: "PASS".into(),
            bundle_digest: String::new(),
        };
        bundle.bundle_digest = bundle.compute_bundle_digest().unwrap();
        bundle.verify().unwrap();

        let mut tampered = bundle.clone();
        tampered.decision = "BLOCK".into();
        assert_eq!(tampered.verify().unwrap_err(), PolicyError::Tamper);
    }
}
