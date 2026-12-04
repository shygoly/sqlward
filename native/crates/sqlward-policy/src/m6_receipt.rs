//! M6 `decision-receipt/v1` canonical HMAC-SHA256 receipt emission, offline verification,
//! and deterministic replay (native port).
//!
//! Mirrors `engine/lineage_agent/receipt.py` (8/8 independent technical PASS at `d2a1c1d`,
//! Owner Approval pending). Uses pure-Rust RFC 2104 HMAC-SHA256 over the already-locked
//! `sha2` crate (zero new `Cargo.lock` dependencies).
//!
//! Assurance boundary: HMAC-SHA256 with a caller-supplied trusted key registry is local
//! integrity evidence only; it is not production PKI signing.

use crate::m6_policy::{
    evaluate_policy_v1, PolicyDecision, PolicyDecisionReport, PolicyEvaluationInput,
    PolicySnapshot, PolicySnapshotIdentity, StatementPolicyResult, TrustedPrincipal,
    POLICY_CONTRACT_VERSION, POLICY_FUNCTION_REGISTRY_VERSION, POLICY_REASON_VERSION,
};
use crate::{canonical_json_bytes, canonical_json_sha256};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const RECEIPT_CONTRACT_VERSION: &str = "decision-receipt/v1";
pub const DECISION_DIGEST_VERSION: &str = "decision-digest/v1";
pub const DECISION_IR_VERSION: &str = "typed-ast-ir/v1";
pub const RECEIPT_SIGNATURE_ALGORITHM: &str = "HMAC-SHA256";
pub const RECEIPT_ASSURANCE_SCOPE: &str = "local-integrity-evidence";
pub const RECEIPT_PRODUCTION_SIGNING: &str = "not-implemented";
pub const MIN_KEY_SECRET_CHARS: usize = 32;

const RECEIPT_ASSURANCE_NOTE: &str = "HMAC-SHA256 with a caller-supplied trusted key registry proves local integrity only; it is not production PKI signing. Ed25519/PKI signing and key custody are a follow-up. Digests are reproducibility fingerprints, not anonymization.";

/// Pure-Rust RFC 2104 HMAC-SHA256 using workspace-locked `sha2::Sha256`.
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut i_pad = [0x36u8; BLOCK_SIZE];
    let mut o_pad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        i_pad[i] ^= k_block[i];
        o_pad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(i_pad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_pad);
    outer.update(inner_digest);
    format!("{:x}", outer.finalize())
}

/// Constant-time byte slice comparison for signature/digest verification.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn receipt_reason_message(code: &str) -> &'static str {
    match code {
        "RECEIPT_VERIFIED" => {
            "receipt content, evidence reference, tenant and signature are verified"
        }
        "RECEIPT_SIGNATURE_INVALID" => "HMAC-SHA256 signature does not match the trusted key",
        "RECEIPT_KEY_UNKNOWN" => "receipt key id is not present in the trusted key registry",
        "RECEIPT_KEY_NOT_ACTIVE" => "key id is retired and must not issue new receipts",
        "RECEIPT_TENANT_MISMATCH" => "receipt tenant does not match the authorized tenant",
        "RECEIPT_TARGET_MISMATCH" => "receipt target does not match the authorized target",
        "RECEIPT_PRINCIPAL_MISMATCH" => "trusted principal does not match the receipt principal",
        "RECEIPT_CONTRACT_UNSUPPORTED" => "receipt contract or digest version is not supported",
        "RECEIPT_CONTENT_DIGEST_MISMATCH" => {
            "deterministic decision digest does not match the receipt content"
        }
        "RECEIPT_EVIDENCE_DIGEST_MISMATCH" => {
            "referenced ParseEvidence does not match its recorded digest"
        }
        "RECEIPT_REFERENCE_MISMATCH" => {
            "receipt references disagree with the embedded ParseEvidence"
        }
        "RECEIPT_EVIDENCE_UNAVAILABLE" => {
            "parse evidence is unavailable; a receipt cannot reference it"
        }
        "RECEIPT_ISSUE_FAILED" => "receipt issuance inputs are inconsistent",
        "RECEIPT_NOT_REPLAYABLE" => {
            "authorized original request, policy snapshot, principal and target are required"
        }
        "RECEIPT_REPLAY_MATCH" => "authorized inputs reproduce the receipt decision and digests",
        "RECEIPT_REPLAY_MISMATCH" => {
            "authorized inputs do not reproduce the receipt decision digest"
        }
        "RECEIPT_REPLAY_REQUEST_MISMATCH" => "exact request/parameter digest does not reproduce",
        "RECEIPT_REPLAY_EVIDENCE_MISMATCH" => "parse evidence digest does not reproduce",
        "RECEIPT_REPLAY_POLICY_MISMATCH" => "policy snapshot identity does not reproduce",
        "RECEIPT_REPLAY_DECISION_MISMATCH" => "decision or reason codes do not reproduce",
        "RECEIPT_REPLAY_GRAPH_MISMATCH" => "lineage graph digest does not reproduce",
        _ => "receipt verification failed closed",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptError {
    pub code: String,
    pub message: String,
}

impl ReceiptError {
    pub fn new(code: &str) -> Self {
        Self {
            code: code.into(),
            message: receipt_reason_message(code).into(),
        }
    }
}

impl fmt::Display for ReceiptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ReceiptError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReceiptKeyState {
    Active,
    Retired,
}

/// One trusted HMAC key. `Retired` keys verify historical receipts but never issue new ones.
#[derive(Clone, PartialEq, Eq)]
pub struct ReceiptKey {
    pub key_id: String,
    secret: String,
    pub state: ReceiptKeyState,
}

impl fmt::Debug for ReceiptKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiptKey")
            .field("key_id", &self.key_id)
            .field("secret", &"<redacted>")
            .field("state", &self.state)
            .finish()
    }
}

impl ReceiptKey {
    pub fn new(
        key_id: impl Into<String>,
        secret: impl Into<String>,
        state: ReceiptKeyState,
    ) -> Result<Self, String> {
        let key_id = key_id.into();
        let secret = secret.into();
        if key_id.is_empty()
            || key_id.len() > 64
            || !key_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err("invalid keyId format".into());
        }
        if secret.len() < MIN_KEY_SECRET_CHARS {
            return Err(format!(
                "key secret must be at least {MIN_KEY_SECRET_CHARS} characters"
            ));
        }
        Ok(Self {
            key_id,
            secret,
            state,
        })
    }

    fn sign(&self, message: &[u8]) -> String {
        hmac_sha256_hex(self.secret.as_bytes(), message)
    }

    fn verify(&self, message: &[u8], expected_hex: &str) -> bool {
        let actual = self.sign(message);
        constant_time_eq(actual.as_bytes(), expected_hex.as_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptKeyRegistry {
    keys: Vec<ReceiptKey>,
}

impl ReceiptKeyRegistry {
    pub fn new(keys: Vec<ReceiptKey>) -> Result<Self, String> {
        if keys.is_empty() || keys.len() > 64 {
            return Err("key registry must contain 1 to 64 keys".into());
        }
        let mut seen = BTreeSet::new();
        for k in &keys {
            if !seen.insert(k.key_id.clone()) {
                return Err("key registry contains duplicate key ids".into());
            }
        }
        Ok(Self { keys })
    }

    pub fn verification_key(&self, key_id: &str) -> Option<&ReceiptKey> {
        self.keys.iter().find(|k| k.key_id == key_id)
    }

    pub fn signing_key(&self, key_id: &str) -> Result<&ReceiptKey, ReceiptError> {
        let key = self
            .verification_key(key_id)
            .ok_or_else(|| ReceiptError::new("RECEIPT_KEY_UNKNOWN"))?;
        if key.state != ReceiptKeyState::Active {
            return Err(ReceiptError::new("RECEIPT_KEY_NOT_ACTIVE"));
        }
        Ok(key)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptSubject {
    pub tenant: String,
    pub target: String,
    pub principal: TrustedPrincipal,
}

impl ReceiptSubject {
    pub fn validate(&self) -> Result<(), ReceiptError> {
        if !bounded_identity(&self.tenant, 128) || !bounded_identity(&self.target, 256) {
            return Err(ReceiptError::new("RECEIPT_ISSUE_FAILED"));
        }
        if let Some(pt) = &self.principal.tenant_id {
            if pt != &self.tenant {
                return Err(ReceiptError::new("RECEIPT_TENANT_MISMATCH"));
            }
        }
        Ok(())
    }
}

fn bounded_identity(val: &str, max_len: usize) -> bool {
    !val.is_empty()
        && val.len() <= max_len
        && val == val.trim()
        && !val.chars().any(|c| (c as u32) < 32)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptVersions {
    pub receipt: String,
    pub decision_digest: String,
    pub ir: String,
    pub parser: String,
    pub parse_contract: String,
    pub evidence: String,
    pub schema_state: String,
    #[serde(default)]
    pub schema_sha256: Option<String>,
    pub policy: String,
    pub policy_reason: String,
    pub policy_function_registry: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptAssurance {
    pub integrity: String,
    pub scope: String,
    pub production_signing: String,
    pub note: String,
}

impl Default for ReceiptAssurance {
    fn default() -> Self {
        Self {
            integrity: RECEIPT_SIGNATURE_ALGORITHM.into(),
            scope: RECEIPT_ASSURANCE_SCOPE.into(),
            production_signing: RECEIPT_PRODUCTION_SIGNING.into(),
            note: RECEIPT_ASSURANCE_NOTE.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptSignature {
    pub algorithm: String,
    pub key_id: String,
    pub value: String,
}

/// Embedded `ParseEvidence` snapshot referenced by a `DecisionReceipt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptParseEvidence {
    pub evidence_version: String,
    pub contract_version: String,
    pub parser_version: String,
    pub sqlglot_version: String,
    pub dependency_lock_digest: String,
    pub build_source_identity: String,
    pub dialect: String,
    pub identifier_policy: String,
    #[serde(default)]
    pub dialect_context: Option<serde_json::Value>,
    pub profile: String,
    pub default_schema_state: String,
    #[serde(default)]
    pub default_schema_sha256: Option<String>,
    pub catalog_schema_state: String,
    #[serde(default)]
    pub schema_sha256: Option<String>,
    pub input_sha256: String,
    pub effective_limits: serde_json::Value,
    pub effective_limits_sha256: String,
    pub context_sha256: String,
    pub statement_count: usize,
    #[serde(default)]
    pub diagnostic_codes: Vec<String>,
    #[serde(default)]
    pub runtime_environment: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionReceipt {
    pub contract_version: String,
    pub decision_digest_version: String,
    pub subject: ReceiptSubject,
    pub versions: ReceiptVersions,
    pub policy: PolicySnapshotIdentity,
    pub request_digest: String,
    pub parse_evidence: ReceiptParseEvidence,
    pub parse_evidence_sha256: String,
    pub sql_hash: String,
    pub parse_status: String,
    pub statement_count: usize,
    pub decision: PolicyDecision,
    pub reason_codes: Vec<String>,
    pub statements: Vec<StatementPolicyResult>,
    pub graph_digest: String,
    pub decision_digest: String,
    pub issued_at: String,
    pub nonce: String,
    pub signature: ReceiptSignature,
    pub assurance: ReceiptAssurance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReceiptVerificationStatus {
    Verified,
    Rejected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SignatureCheckStatus {
    Verified,
    Rejected,
    UnknownKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DigestMatchStatus {
    Match,
    Mismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptVerification {
    pub contract_version: String,
    pub status: ReceiptVerificationStatus,
    pub signature: SignatureCheckStatus,
    pub content_digest: DigestMatchStatus,
    pub evidence_digest: DigestMatchStatus,
    pub tenant: String,
    pub key_id: String,
    pub reason_codes: Vec<String>,
    pub reason_details: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReceiptReplayStatus {
    ReplayMatch,
    NotReplayable,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptReplay {
    pub contract_version: String,
    pub status: ReceiptReplayStatus,
    pub signature: SignatureCheckStatus,
    #[serde(default)]
    pub decision: Option<PolicyDecision>,
    pub receipt_decision: PolicyDecision,
    #[serde(default)]
    pub decision_digest: Option<String>,
    pub receipt_decision_digest: String,
    pub reason_codes: Vec<String>,
    pub reason_details: Vec<String>,
}

pub fn compute_parse_evidence_digest(
    evidence: &ReceiptParseEvidence,
) -> Result<String, serde_json::Error> {
    let val = serde_json::to_value(evidence)?;
    canonical_json_sha256(&val)
}

pub fn compute_request_digest(
    evidence: &ReceiptParseEvidence,
) -> Result<String, serde_json::Error> {
    let val = serde_json::json!({
        "dialect": evidence.dialect,
        "identifierPolicy": evidence.identifier_policy,
        "dialectContext": evidence.dialect_context,
        "profile": evidence.profile,
        "defaultSchemaState": evidence.default_schema_state,
        "defaultSchemaSha256": evidence.default_schema_sha256,
        "catalogSchemaState": evidence.catalog_schema_state,
        "schemaSha256": evidence.schema_sha256,
        "inputSha256": evidence.input_sha256,
        "effectiveLimitsSha256": evidence.effective_limits_sha256,
    });
    canonical_json_sha256(&val)
}

/// Recompute the deterministic decision digest (excludes `issuedAt`, `nonce`, and `signature`).
pub fn compute_decision_digest(receipt: &DecisionReceipt) -> Result<String, serde_json::Error> {
    let val = serde_json::json!({
        "contractVersion": receipt.contract_version,
        "decisionDigestVersion": receipt.decision_digest_version,
        "assurance": receipt.assurance,
        "subject": receipt.subject,
        "versions": receipt.versions,
        "policy": receipt.policy,
        "requestDigest": receipt.request_digest,
        "parseEvidence": receipt.parse_evidence,
        "parseEvidenceSha256": receipt.parse_evidence_sha256,
        "sqlHash": receipt.sql_hash,
        "parseStatus": receipt.parse_status,
        "statementCount": receipt.statement_count,
        "decision": receipt.decision,
        "reasonCodes": receipt.reason_codes,
        "statements": receipt.statements,
        "graphDigest": receipt.graph_digest,
    });
    canonical_json_sha256(&val)
}

fn normalize_iso_utc(issued_at: &str) -> String {
    let trimmed = issued_at.trim();
    if let Some(prefix) = trimmed
        .strip_suffix('Z')
        .or_else(|| trimmed.strip_suffix('z'))
    {
        format!("{prefix}+00:00")
    } else {
        trimmed.to_string()
    }
}

fn canonical_signature_message(
    contract_version: &str,
    decision_digest: &str,
    issued_at: &str,
    nonce: &str,
    key_id: &str,
) -> Result<Vec<u8>, serde_json::Error> {
    let val = serde_json::json!({
        "contractVersion": contract_version,
        "decisionDigest": decision_digest,
        "issuedAt": normalize_iso_utc(issued_at),
        "keyId": key_id,
        "nonce": nonce,
    });
    canonical_json_bytes(&val)
}

fn validate_nonce(nonce: &str) -> bool {
    (8..=128).contains(&nonce.len()) && !nonce.chars().any(|c| c.is_whitespace() || (c as u32) < 32)
}

fn assemble_unsigned_receipt(
    parse_evidence: Option<&ReceiptParseEvidence>,
    graph_digest: &str,
    report: &PolicyDecisionReport,
    subject: ReceiptSubject,
    issued_at: &str,
    nonce: &str,
) -> Result<DecisionReceipt, ReceiptError> {
    let evidence =
        parse_evidence.ok_or_else(|| ReceiptError::new("RECEIPT_EVIDENCE_UNAVAILABLE"))?;
    if evidence.input_sha256.is_empty()
        || graph_digest.is_empty()
        || report.sql_hash != evidence.input_sha256
    {
        return Err(ReceiptError::new("RECEIPT_ISSUE_FAILED"));
    }
    if issued_at.is_empty() || !validate_nonce(nonce) {
        return Err(ReceiptError::new("RECEIPT_ISSUE_FAILED"));
    }
    subject.validate()?;

    let request_digest =
        compute_request_digest(evidence).map_err(|_| ReceiptError::new("RECEIPT_ISSUE_FAILED"))?;
    let parse_evidence_sha256 = compute_parse_evidence_digest(evidence)
        .map_err(|_| ReceiptError::new("RECEIPT_ISSUE_FAILED"))?;

    let mut draft = DecisionReceipt {
        contract_version: RECEIPT_CONTRACT_VERSION.into(),
        decision_digest_version: DECISION_DIGEST_VERSION.into(),
        subject,
        versions: ReceiptVersions {
            receipt: RECEIPT_CONTRACT_VERSION.into(),
            decision_digest: DECISION_DIGEST_VERSION.into(),
            ir: DECISION_IR_VERSION.into(),
            parser: evidence.parser_version.clone(),
            parse_contract: evidence.contract_version.clone(),
            evidence: evidence.evidence_version.clone(),
            schema_state: evidence.catalog_schema_state.clone(),
            schema_sha256: evidence.schema_sha256.clone(),
            policy: POLICY_CONTRACT_VERSION.into(),
            policy_reason: POLICY_REASON_VERSION.into(),
            policy_function_registry: POLICY_FUNCTION_REGISTRY_VERSION.into(),
        },
        policy: report.policy_snapshot.clone(),
        request_digest,
        parse_evidence: evidence.clone(),
        parse_evidence_sha256,
        sql_hash: evidence.input_sha256.clone(),
        parse_status: report.parse_status.clone(),
        statement_count: report.statement_count,
        decision: report.decision,
        reason_codes: report.reason_codes.clone(),
        statements: report.statements.clone(),
        graph_digest: graph_digest.into(),
        decision_digest: "0".repeat(64),
        issued_at: issued_at.into(),
        nonce: nonce.into(),
        signature: ReceiptSignature {
            algorithm: RECEIPT_SIGNATURE_ALGORITHM.into(),
            key_id: "unissued".into(),
            value: "0".repeat(64),
        },
        assurance: ReceiptAssurance::default(),
    };

    let digest =
        compute_decision_digest(&draft).map_err(|_| ReceiptError::new("RECEIPT_ISSUE_FAILED"))?;
    draft.decision_digest = digest;
    Ok(draft)
}

/// Issue a signed `decision-receipt/v1` envelope from authorized parse evidence and policy decision.
#[allow(clippy::too_many_arguments)]
pub fn issue_decision_receipt_v1(
    parse_evidence: Option<&ReceiptParseEvidence>,
    graph_digest: &str,
    report: &PolicyDecisionReport,
    subject: ReceiptSubject,
    keys: &ReceiptKeyRegistry,
    key_id: &str,
    issued_at: &str,
    nonce: &str,
) -> Result<DecisionReceipt, ReceiptError> {
    let key = keys.signing_key(key_id)?;
    let mut receipt = assemble_unsigned_receipt(
        parse_evidence,
        graph_digest,
        report,
        subject,
        issued_at,
        nonce,
    )?;
    let msg = canonical_signature_message(
        &receipt.contract_version,
        &receipt.decision_digest,
        &receipt.issued_at,
        &receipt.nonce,
        &key.key_id,
    )
    .map_err(|_| ReceiptError::new("RECEIPT_ISSUE_FAILED"))?;
    receipt.signature = ReceiptSignature {
        algorithm: RECEIPT_SIGNATURE_ALGORITHM.into(),
        key_id: key.key_id.clone(),
        value: key.sign(&msg),
    };
    Ok(receipt)
}

fn references_consistent(receipt: &DecisionReceipt) -> bool {
    let ev = &receipt.parse_evidence;
    let req_digest = compute_request_digest(ev).unwrap_or_default();
    receipt.versions.evidence == ev.evidence_version
        && receipt.versions.parse_contract == ev.contract_version
        && receipt.versions.parser == ev.parser_version
        && receipt.versions.schema_state == ev.catalog_schema_state
        && receipt.versions.schema_sha256 == ev.schema_sha256
        && receipt.sql_hash == ev.input_sha256
        && constant_time_eq(receipt.request_digest.as_bytes(), req_digest.as_bytes())
}

fn details(codes: &[String]) -> Vec<String> {
    codes
        .iter()
        .map(|c| receipt_reason_message(c).to_string())
        .collect()
}

/// Offline verification of signature, content digest, evidence reference and tenant binding.
pub fn verify_decision_receipt_v1(
    receipt: &DecisionReceipt,
    keys: &ReceiptKeyRegistry,
    authorized_tenant: &str,
) -> ReceiptVerification {
    if receipt.contract_version != RECEIPT_CONTRACT_VERSION
        || receipt.decision_digest_version != DECISION_DIGEST_VERSION
        || receipt.versions.receipt != RECEIPT_CONTRACT_VERSION
    {
        let codes = vec!["RECEIPT_CONTRACT_UNSUPPORTED".into()];
        return ReceiptVerification {
            contract_version: RECEIPT_CONTRACT_VERSION.into(),
            status: ReceiptVerificationStatus::Rejected,
            signature: SignatureCheckStatus::Rejected,
            content_digest: DigestMatchStatus::Mismatch,
            evidence_digest: DigestMatchStatus::Mismatch,
            tenant: authorized_tenant.into(),
            key_id: receipt.signature.key_id.clone(),
            reason_details: details(&codes),
            reason_codes: codes,
        };
    }

    let expected_digest = compute_decision_digest(receipt).unwrap_or_default();
    let content_digest = if constant_time_eq(
        expected_digest.as_bytes(),
        receipt.decision_digest.as_bytes(),
    ) {
        DigestMatchStatus::Match
    } else {
        DigestMatchStatus::Mismatch
    };

    let expected_ev = compute_parse_evidence_digest(&receipt.parse_evidence).unwrap_or_default();
    let evidence_digest = if constant_time_eq(
        expected_ev.as_bytes(),
        receipt.parse_evidence_sha256.as_bytes(),
    ) {
        DigestMatchStatus::Match
    } else {
        DigestMatchStatus::Mismatch
    };

    let mut codes = Vec::new();
    if content_digest == DigestMatchStatus::Mismatch {
        codes.push("RECEIPT_CONTENT_DIGEST_MISMATCH".into());
    }
    if evidence_digest == DigestMatchStatus::Mismatch {
        codes.push("RECEIPT_EVIDENCE_DIGEST_MISMATCH".into());
    }
    if !references_consistent(receipt) {
        codes.push("RECEIPT_REFERENCE_MISMATCH".into());
    }
    if !constant_time_eq(
        receipt.subject.tenant.as_bytes(),
        authorized_tenant.as_bytes(),
    ) {
        codes.push("RECEIPT_TENANT_MISMATCH".into());
    }

    let signature = match keys.verification_key(&receipt.signature.key_id) {
        None => {
            codes.push("RECEIPT_KEY_UNKNOWN".into());
            SignatureCheckStatus::UnknownKey
        }
        Some(key) => {
            let msg = canonical_signature_message(
                &receipt.contract_version,
                &expected_digest,
                &receipt.issued_at,
                &receipt.nonce,
                &receipt.signature.key_id,
            )
            .unwrap_or_default();
            if receipt.signature.algorithm == RECEIPT_SIGNATURE_ALGORITHM
                && key.verify(&msg, &receipt.signature.value)
            {
                SignatureCheckStatus::Verified
            } else {
                codes.push("RECEIPT_SIGNATURE_INVALID".into());
                SignatureCheckStatus::Rejected
            }
        }
    };

    let verified = signature == SignatureCheckStatus::Verified
        && content_digest == DigestMatchStatus::Match
        && evidence_digest == DigestMatchStatus::Match
        && codes.is_empty();
    if verified {
        codes.push("RECEIPT_VERIFIED".into());
    }
    ReceiptVerification {
        contract_version: RECEIPT_CONTRACT_VERSION.into(),
        status: if verified {
            ReceiptVerificationStatus::Verified
        } else {
            ReceiptVerificationStatus::Rejected
        },
        signature,
        content_digest,
        evidence_digest,
        tenant: authorized_tenant.into(),
        key_id: receipt.signature.key_id.clone(),
        reason_details: details(&codes),
        reason_codes: codes,
    }
}

/// Authorized inputs required to deterministically replay a `DecisionReceipt`.
pub struct ReplayAuthorizedInputs<'a> {
    pub target: &'a str,
    pub parse_evidence: &'a ReceiptParseEvidence,
    pub graph_digest: &'a str,
    pub evaluation_input: &'a PolicyEvaluationInput,
    pub snapshot: &'a PolicySnapshot,
    pub principal: &'a TrustedPrincipal,
}

/// Deterministically replay a receipt from authorized original inputs.
/// Missing authorized inputs return `NOT_REPLAYABLE`; never fabricates missing data.
pub fn replay_decision_receipt_v1(
    receipt: &DecisionReceipt,
    keys: &ReceiptKeyRegistry,
    authorized_tenant: &str,
    authorized_inputs: Option<ReplayAuthorizedInputs<'_>>,
) -> ReceiptReplay {
    let verification = verify_decision_receipt_v1(receipt, keys, authorized_tenant);
    if verification.status != ReceiptVerificationStatus::Verified {
        let codes = verification.reason_codes;
        return ReceiptReplay {
            contract_version: RECEIPT_CONTRACT_VERSION.into(),
            status: ReceiptReplayStatus::Rejected,
            signature: verification.signature,
            decision: None,
            receipt_decision: receipt.decision,
            decision_digest: None,
            receipt_decision_digest: receipt.decision_digest.clone(),
            reason_details: details(&codes),
            reason_codes: codes,
        };
    }

    let Some(inputs) = authorized_inputs else {
        let codes = vec!["RECEIPT_NOT_REPLAYABLE".into()];
        return ReceiptReplay {
            contract_version: RECEIPT_CONTRACT_VERSION.into(),
            status: ReceiptReplayStatus::NotReplayable,
            signature: verification.signature,
            decision: None,
            receipt_decision: receipt.decision,
            decision_digest: None,
            receipt_decision_digest: receipt.decision_digest.clone(),
            reason_details: details(&codes),
            reason_codes: codes,
        };
    };

    let mut codes = Vec::new();
    if inputs.target != receipt.subject.target {
        codes.push("RECEIPT_TARGET_MISMATCH".into());
    }
    if let Some(pt) = &inputs.principal.tenant_id {
        if pt != authorized_tenant {
            codes.push("RECEIPT_TENANT_MISMATCH".into());
        }
    }
    if inputs.principal != &receipt.subject.principal {
        codes.push("RECEIPT_PRINCIPAL_MISMATCH".into());
    }
    if !codes.is_empty() {
        return ReceiptReplay {
            contract_version: RECEIPT_CONTRACT_VERSION.into(),
            status: ReceiptReplayStatus::Rejected,
            signature: verification.signature,
            decision: None,
            receipt_decision: receipt.decision,
            decision_digest: None,
            receipt_decision_digest: receipt.decision_digest.clone(),
            reason_details: details(&codes),
            reason_codes: codes,
        };
    }

    let report = evaluate_policy_v1(
        inputs.evaluation_input,
        inputs.snapshot,
        Some(inputs.principal),
    );
    let subject = ReceiptSubject {
        tenant: authorized_tenant.into(),
        target: inputs.target.into(),
        principal: inputs.principal.clone(),
    };
    let replayed = match assemble_unsigned_receipt(
        Some(inputs.parse_evidence),
        inputs.graph_digest,
        &report,
        subject,
        &receipt.issued_at,
        &receipt.nonce,
    ) {
        Ok(r) => r,
        Err(err) => {
            let codes = vec![err.code];
            return ReceiptReplay {
                contract_version: RECEIPT_CONTRACT_VERSION.into(),
                status: ReceiptReplayStatus::Rejected,
                signature: verification.signature,
                decision: Some(report.decision),
                receipt_decision: receipt.decision,
                decision_digest: None,
                receipt_decision_digest: receipt.decision_digest.clone(),
                reason_details: details(&codes),
                reason_codes: codes,
            };
        }
    };

    if replayed.request_digest != receipt.request_digest {
        codes.push("RECEIPT_REPLAY_REQUEST_MISMATCH".into());
    }
    if replayed.parse_evidence_sha256 != receipt.parse_evidence_sha256 {
        codes.push("RECEIPT_REPLAY_EVIDENCE_MISMATCH".into());
    }
    if replayed.policy != receipt.policy {
        codes.push("RECEIPT_REPLAY_POLICY_MISMATCH".into());
    }
    if replayed.decision != receipt.decision || replayed.reason_codes != receipt.reason_codes {
        codes.push("RECEIPT_REPLAY_DECISION_MISMATCH".into());
    }
    if replayed.graph_digest != receipt.graph_digest {
        codes.push("RECEIPT_REPLAY_GRAPH_MISMATCH".into());
    }
    if replayed.decision_digest != receipt.decision_digest {
        codes.push("RECEIPT_REPLAY_MISMATCH".into());
    }

    let matched = codes.is_empty();
    if matched {
        codes.push("RECEIPT_REPLAY_MATCH".into());
    }
    ReceiptReplay {
        contract_version: RECEIPT_CONTRACT_VERSION.into(),
        status: if matched {
            ReceiptReplayStatus::ReplayMatch
        } else {
            ReceiptReplayStatus::Rejected
        },
        signature: verification.signature,
        decision: Some(replayed.decision),
        receipt_decision: receipt.decision,
        decision_digest: Some(replayed.decision_digest),
        receipt_decision_digest: receipt.decision_digest.clone(),
        reason_details: details(&codes),
        reason_codes: codes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::m6_policy::TrustedRelation;
    use sqlward_ir::{PolicyRelationRef, PolicyStatementFacts, StatementShape};

    fn sample_key_registry() -> ReceiptKeyRegistry {
        let active = ReceiptKey::new(
            "k-active-1",
            "0123456789abcdef0123456789abcdef",
            ReceiptKeyState::Active,
        )
        .unwrap();
        let retired = ReceiptKey::new(
            "k-retired-0",
            "fedcba9876543210fedcba9876543210",
            ReceiptKeyState::Retired,
        )
        .unwrap();
        ReceiptKeyRegistry::new(vec![active, retired]).unwrap()
    }

    fn sample_principal() -> TrustedPrincipal {
        TrustedPrincipal {
            principal_id: "svc-analytics".into(),
            tenant_id: Some("tenant-alpha".into()),
            roles: vec!["reader".into()],
        }
    }

    fn sample_snapshot() -> PolicySnapshot {
        let mut s = PolicySnapshot::new("pol-m6", "1.0.0");
        s.allowed_tenants = vec!["tenant-alpha".into()];
        s.allowed_roles = vec!["reader".into()];
        s.relations.insert(
            "ods.orders".into(),
            TrustedRelation {
                kind: "table".into(),
                sensitivity_labels: Some(vec![]),
                ..Default::default()
            },
        );
        s.denied_labels = vec!["PII".into()];
        s
    }

    fn sample_evidence(sql_hash: &str) -> ReceiptParseEvidence {
        ReceiptParseEvidence {
            evidence_version: "1.2".into(),
            contract_version: "1.0.0".into(),
            parser_version: "0.2.0".into(),
            sqlglot_version: "n/a-native-polyglot".into(),
            dependency_lock_digest: "polyglot-sql@0.14.4".into(),
            build_source_identity: "native-cli:0.2.0".into(),
            dialect: "postgres".into(),
            identifier_policy: "postgres:unquoted-lower,quoted-case-sensitive".into(),
            dialect_context: None,
            profile: "private".into(),
            default_schema_state: "absent".into(),
            default_schema_sha256: None,
            catalog_schema_state: "absent".into(),
            schema_sha256: None,
            input_sha256: sql_hash.into(),
            effective_limits: serde_json::json!({"maxSqlBytes": 2_000_000}),
            effective_limits_sha256: "e".repeat(64),
            context_sha256: "c".repeat(64),
            statement_count: 1,
            diagnostic_codes: vec![],
            runtime_environment: None,
        }
    }

    fn sample_eval_input(sql_hash: &str) -> PolicyEvaluationInput {
        PolicyEvaluationInput {
            dialect: "postgres".into(),
            sql_hash: sql_hash.into(),
            has_dynamic_templates: false,
            statements: vec![PolicyStatementFacts {
                statement_index: 0,
                operation: "SELECT".into(),
                shape: StatementShape::Read,
                analyzable_write: false,
                relations: vec![PolicyRelationRef {
                    canonical_key: "ods.orders".into(),
                    qualified: true,
                    is_write_target: false,
                }],
                functions: vec!["COUNT".into()],
                function_calls: vec![],
                column_refs: vec![],
                unsupported_relation: false,
                has_locks: false,
                has_nested_write_cte: false,
                has_dynamic_sql: false,
                has_procedural_block: false,
                has_table_function: false,
                has_bind_parameters: false,
                has_unresolved_column: false,
                has_unresolved_view: false,
                has_view_cycle: false,
            }],
            parse_error: None,
            input_bounds_violation: None,
            ast_limit_violation: None,
            dialect_setting_required: false,
        }
    }

    #[test]
    fn rfc4231_hmac_sha256_test_vector_2() {
        // RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
        let mac = hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn rfc4231_hmac_sha256_long_key_vector_6() {
        // RFC 4231 Test Case 6: Key = 131 bytes of 0xaa (> 64-byte block size)
        let key = vec![0xaa_u8; 131];
        let data = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let mac = hmac_sha256_hex(&key, data);
        assert_eq!(
            mac,
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn receipt_issue_verify_replay_and_determinism() {
        let keys = sample_key_registry();
        let snap = sample_snapshot();
        let principal = sample_principal();
        let sql_hash = "a".repeat(64);
        let graph_digest = "b".repeat(64);
        let evidence = sample_evidence(&sql_hash);
        let eval_input = sample_eval_input(&sql_hash);
        let report = evaluate_policy_v1(&eval_input, &snap, Some(&principal));
        assert_eq!(report.decision, PolicyDecision::Allow);

        let subject = ReceiptSubject {
            tenant: "tenant-alpha".into(),
            target: "warehouse-readonly".into(),
            principal: principal.clone(),
        };
        let r1 = issue_decision_receipt_v1(
            Some(&evidence),
            &graph_digest,
            &report,
            subject.clone(),
            &keys,
            "k-active-1",
            "2026-12-02T00:00:00+00:00",
            "nonce-11111111",
        )
        .unwrap();
        let r2 = issue_decision_receipt_v1(
            Some(&evidence),
            &graph_digest,
            &report,
            subject,
            &keys,
            "k-active-1",
            "2026-12-02T01:00:00+00:00",
            "nonce-22222222",
        )
        .unwrap();

        // Deterministic decision digest ignores issuedAt & nonce; signatures differ!
        assert_eq!(r1.decision_digest, r2.decision_digest);
        assert_ne!(r1.signature.value, r2.signature.value);

        let v = verify_decision_receipt_v1(&r1, &keys, "tenant-alpha");
        assert_eq!(v.status, ReceiptVerificationStatus::Verified);
        assert_eq!(v.signature, SignatureCheckStatus::Verified);
        assert_eq!(v.reason_codes, vec!["RECEIPT_VERIFIED"]);

        // Replay with authorized inputs matches
        let rep = replay_decision_receipt_v1(
            &r1,
            &keys,
            "tenant-alpha",
            Some(ReplayAuthorizedInputs {
                target: "warehouse-readonly",
                parse_evidence: &evidence,
                graph_digest: &graph_digest,
                evaluation_input: &eval_input,
                snapshot: &snap,
                principal: &principal,
            }),
        );
        assert_eq!(rep.status, ReceiptReplayStatus::ReplayMatch);
        assert_eq!(rep.reason_codes, vec!["RECEIPT_REPLAY_MATCH"]);

        // Missing replay inputs -> NOT_REPLAYABLE
        let missing = replay_decision_receipt_v1(&r1, &keys, "tenant-alpha", None);
        assert_eq!(missing.status, ReceiptReplayStatus::NotReplayable);
        assert_eq!(missing.reason_codes, vec!["RECEIPT_NOT_REPLAYABLE"]);
    }

    #[test]
    fn receipt_rejects_missing_evidence_retired_key_tamper_and_wrong_tenant() {
        let keys = sample_key_registry();
        let snap = sample_snapshot();
        let principal = sample_principal();
        let sql_hash = "a".repeat(64);
        let graph_digest = "b".repeat(64);
        let evidence = sample_evidence(&sql_hash);
        let eval_input = sample_eval_input(&sql_hash);
        let report = evaluate_policy_v1(&eval_input, &snap, Some(&principal));
        let subject = ReceiptSubject {
            tenant: "tenant-alpha".into(),
            target: "warehouse-readonly".into(),
            principal: principal.clone(),
        };

        // Missing evidence rejected
        let err = issue_decision_receipt_v1(
            None,
            &graph_digest,
            &report,
            subject.clone(),
            &keys,
            "k-active-1",
            "2026-12-02T00:00:00+00:00",
            "nonce-11111111",
        )
        .unwrap_err();
        assert_eq!(err.code, "RECEIPT_EVIDENCE_UNAVAILABLE");

        // Retired key cannot issue
        let err = issue_decision_receipt_v1(
            Some(&evidence),
            &graph_digest,
            &report,
            subject.clone(),
            &keys,
            "k-retired-0",
            "2026-12-02T00:00:00+00:00",
            "nonce-11111111",
        )
        .unwrap_err();
        assert_eq!(err.code, "RECEIPT_KEY_NOT_ACTIVE");

        // Issue with active key, then rotate to retired key -> still verifies!
        let receipt = issue_decision_receipt_v1(
            Some(&evidence),
            &graph_digest,
            &report,
            subject,
            &keys,
            "k-active-1",
            "2026-12-02T00:00:00+00:00",
            "nonce-11111111",
        )
        .unwrap();
        let rotated_registry = ReceiptKeyRegistry::new(vec![ReceiptKey::new(
            "k-active-1",
            "0123456789abcdef0123456789abcdef",
            ReceiptKeyState::Retired,
        )
        .unwrap()])
        .unwrap();
        let v_rot = verify_decision_receipt_v1(&receipt, &rotated_registry, "tenant-alpha");
        assert_eq!(v_rot.status, ReceiptVerificationStatus::Verified);

        // Wrong tenant rejected
        let v_tenant = verify_decision_receipt_v1(&receipt, &keys, "tenant-other");
        assert_eq!(v_tenant.status, ReceiptVerificationStatus::Rejected);
        assert!(v_tenant
            .reason_codes
            .contains(&"RECEIPT_TENANT_MISMATCH".into()));

        // Tampered decision rejected
        let mut tampered = receipt.clone();
        tampered.decision = PolicyDecision::Deny;
        let v_tamper = verify_decision_receipt_v1(&tampered, &keys, "tenant-alpha");
        assert_eq!(v_tamper.status, ReceiptVerificationStatus::Rejected);
        assert_eq!(v_tamper.content_digest, DigestMatchStatus::Mismatch);
        assert!(v_tamper
            .reason_codes
            .contains(&"RECEIPT_CONTENT_DIGEST_MISMATCH".into()));

        // Tampered nonce invalidates HMAC signature even though contentDigest still matches
        let mut tampered_nonce = receipt.clone();
        tampered_nonce.nonce = "nonce-tampered".into();
        let v_sig = verify_decision_receipt_v1(&tampered_nonce, &keys, "tenant-alpha");
        assert_eq!(v_sig.status, ReceiptVerificationStatus::Rejected);
        assert_eq!(v_sig.signature, SignatureCheckStatus::Rejected);
        assert!(v_sig
            .reason_codes
            .contains(&"RECEIPT_SIGNATURE_INVALID".into()));

        // Replay with modified policy snapshot fails closed with policy/digest mismatch
        let mut alt_snap = snap.clone();
        alt_snap.policy_version = "2.0.0".into();
        let rep_bad = replay_decision_receipt_v1(
            &receipt,
            &keys,
            "tenant-alpha",
            Some(ReplayAuthorizedInputs {
                target: "warehouse-readonly",
                parse_evidence: &evidence,
                graph_digest: &graph_digest,
                evaluation_input: &eval_input,
                snapshot: &alt_snap,
                principal: &principal,
            }),
        );
        assert_eq!(rep_bad.status, ReceiptReplayStatus::Rejected);
        assert!(rep_bad
            .reason_codes
            .contains(&"RECEIPT_REPLAY_POLICY_MISMATCH".into()));
    }
}
