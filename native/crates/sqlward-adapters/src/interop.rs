//! `control-plane-interop/v1`: opt-in sanitized usage telemetry & offline HMAC entitlement.
//!
//! Open-core invariant: local SQL lineage, policy, evidence, and MCP workflows always run
//! 100% offline without any entitlement token or commercial control plane.

use crate::canonical_sha256;
use serde::{Deserialize, Serialize};
use sqlward_binding::normalize_dialect;
use sqlward_policy::m6_receipt::hmac_sha256_hex;

pub const INTEROP_CONTRACT_VERSION: &str = "control-plane-interop/v1";
pub const MIN_KEY_CHARS: usize = 32;

const ALLOWED_EVENT_TYPES: &[&str] = &[
    "parse_column",
    "policy_eval",
    "receipt_verify",
    "workflow_verify",
    "dbt_analyze",
    "omop_impact",
    "robot_impact",
];

const ALLOWED_STATUSES: &[&str] = &["OK", "INCONCLUSIVE", "ERROR", "ALLOW", "DENY", "BLOCK"];

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OptInUsageEventInput {
    pub event_type: String,
    pub dialect: String,
    pub status: String,
    pub statement_count: usize,
    pub edge_count: usize,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SanitizedUsageEvent {
    pub contract_version: String,
    pub event_type: String,
    pub dialect: String,
    pub status: String,
    pub statement_count: usize,
    pub edge_count: usize,
    pub duration_ms: u64,
    pub contains_raw_sql_or_identifiers: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntitlementToken {
    pub contract_version: String,
    pub tenant_id: String,
    pub tier: String,
    pub features: Vec<String>,
    pub expires_at_epoch_sec: u64,
    pub key_id: String,
    pub signature_hmac_sha256: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntitlementVerifyRequest {
    pub token: EntitlementToken,
    pub key_secret: String,
    pub now_epoch_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntitlementVerificationResult {
    pub contract_version: String,
    pub valid: bool,
    pub reason: String,
    pub offline_core_independent: bool,
}

pub fn build_sanitized_usage_event(
    input: &OptInUsageEventInput,
) -> Result<SanitizedUsageEvent, String> {
    if !ALLOWED_EVENT_TYPES.contains(&input.event_type.as_str()) {
        return Err("unsupported eventType".into());
    }
    let Some(norm_dialect) = normalize_dialect(&input.dialect) else {
        return Err("unsupported dialect".into());
    };
    if !ALLOWED_STATUSES.contains(&input.status.as_str()) {
        return Err("unsupported status".into());
    }
    Ok(SanitizedUsageEvent {
        contract_version: INTEROP_CONTRACT_VERSION.into(),
        event_type: input.event_type.clone(),
        dialect: norm_dialect.into(),
        status: input.status.clone(),
        statement_count: input.statement_count,
        edge_count: input.edge_count,
        duration_ms: input.duration_ms,
        contains_raw_sql_or_identifiers: false,
    })
}

fn entitlement_signing_input(token: &EntitlementToken) -> Result<String, String> {
    let mut feats = token.features.clone();
    feats.sort();
    canonical_sha256(&(
        &token.contract_version,
        &token.tenant_id,
        &token.tier,
        &feats,
        token.expires_at_epoch_sec,
        &token.key_id,
    ))
}

pub fn issue_local_entitlement(
    tenant_id: &str,
    tier: &str,
    mut features: Vec<String>,
    expires_at_epoch_sec: u64,
    key_id: &str,
    key_secret: &str,
) -> Result<EntitlementToken, String> {
    if key_secret.len() < MIN_KEY_CHARS {
        return Err(format!("key_secret must be at least {MIN_KEY_CHARS} chars"));
    }
    features.sort();
    features.dedup();
    let mut tok = EntitlementToken {
        contract_version: INTEROP_CONTRACT_VERSION.into(),
        tenant_id: tenant_id.into(),
        tier: tier.into(),
        features,
        expires_at_epoch_sec,
        key_id: key_id.into(),
        signature_hmac_sha256: String::new(),
    };
    let digest = entitlement_signing_input(&tok)?;
    tok.signature_hmac_sha256 = hmac_sha256_hex(key_secret.as_bytes(), digest.as_bytes());
    Ok(tok)
}

pub fn verify_local_entitlement(
    req: &EntitlementVerifyRequest,
) -> Result<EntitlementVerificationResult, String> {
    if req.key_secret.len() < MIN_KEY_CHARS {
        return Ok(EntitlementVerificationResult {
            contract_version: INTEROP_CONTRACT_VERSION.into(),
            valid: false,
            reason: "INVALID_KEY_MATERIAL".into(),
            offline_core_independent: true,
        });
    }
    if req.token.contract_version != INTEROP_CONTRACT_VERSION {
        return Ok(EntitlementVerificationResult {
            contract_version: INTEROP_CONTRACT_VERSION.into(),
            valid: false,
            reason: "CONTRACT_VERSION_MISMATCH".into(),
            offline_core_independent: true,
        });
    }
    let digest = entitlement_signing_input(&req.token)?;
    let expected = hmac_sha256_hex(req.key_secret.as_bytes(), digest.as_bytes());
    // Constant-time byte comparison
    let sig_ok = expected.len() == req.token.signature_hmac_sha256.len()
        && expected
            .as_bytes()
            .iter()
            .zip(req.token.signature_hmac_sha256.as_bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0;
    if !sig_ok {
        return Ok(EntitlementVerificationResult {
            contract_version: INTEROP_CONTRACT_VERSION.into(),
            valid: false,
            reason: "SIGNATURE_MISMATCH".into(),
            offline_core_independent: true,
        });
    }
    if req.now_epoch_sec > req.token.expires_at_epoch_sec {
        return Ok(EntitlementVerificationResult {
            contract_version: INTEROP_CONTRACT_VERSION.into(),
            valid: false,
            reason: "EXPIRED".into(),
            offline_core_independent: true,
        });
    }
    Ok(EntitlementVerificationResult {
        contract_version: INTEROP_CONTRACT_VERSION.into(),
        valid: true,
        reason: "VERIFIED".into(),
        offline_core_independent: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitized_event_and_offline_entitlement_roundtrip() {
        let ev = build_sanitized_usage_event(&OptInUsageEventInput {
            event_type: "parse_column".into(),
            dialect: "postgres".into(),
            status: "OK".into(),
            statement_count: 1,
            edge_count: 3,
            duration_ms: 12,
        })
        .unwrap();
        assert!(!ev.contains_raw_sql_or_identifiers);

        let secret = "0123456789abcdef0123456789abcdef";
        let tok = issue_local_entitlement(
            "tenant-1",
            "enterprise",
            vec!["sso".into()],
            2_000_000_000,
            "k1",
            secret,
        )
        .unwrap();
        let ok = verify_local_entitlement(&EntitlementVerifyRequest {
            token: tok.clone(),
            key_secret: secret.into(),
            now_epoch_sec: 1_900_000_000,
        })
        .unwrap();
        assert!(ok.valid && ok.offline_core_independent);

        let expired = verify_local_entitlement(&EntitlementVerifyRequest {
            token: tok,
            key_secret: secret.into(),
            now_epoch_sec: 2_100_000_000,
        })
        .unwrap();
        assert!(!expired.valid && expired.reason == "EXPIRED" && expired.offline_core_independent);
    }
}
