//! M6 `policy-decision/v1` deterministic AST security policy engine (native port).
//!
//! Mirrors the accepted Python contract in `engine/lineage_agent/policy.py` (8/8 independent
//! technical PASS at `d2a1c1d`, Owner Approval pending). Never executes SQL, never connects
//! to a database, and never interpolates raw SQL or identifiers into reason details.

use crate::canonical_json_sha256;
use serde::{Deserialize, Serialize};
use sqlward_ir::{FunctionKind, PolicyStatementFacts, StatementShape};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

pub const POLICY_CONTRACT_VERSION: &str = "policy-decision/v1";
pub const POLICY_REASON_VERSION: &str = "policy-reasons/v1";
pub const POLICY_FUNCTION_REGISTRY_VERSION: &str = "policy-functions/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyDecision {
    Allow,
    Deny,
    NeedContext,
}

impl PolicyDecision {
    fn rank(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::NeedContext => 1,
            Self::Deny => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PolicyProfile {
    #[default]
    #[serde(rename = "read-only")]
    ReadOnly,
    #[serde(rename = "analysis")]
    Analysis,
}

/// Sanitized diagnostic attached to a `PolicyDecisionReport`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDiagnostic {
    pub code: String,
    pub severity: String,
    pub message: String,
    #[serde(default)]
    pub statement_index: Option<usize>,
}

/// Trusted metadata entry for one relation identity (table or view).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TrustedRelation {
    #[serde(default = "default_relation_kind")]
    pub kind: String,
    /// `None` means labels are unknown (fails closed to `NEED_CONTEXT` when policy has
    /// `deniedLabels`); `Some(vec![])` explicitly asserts zero sensitivity labels.
    #[serde(default)]
    pub sensitivity_labels: Option<Vec<String>>,
    /// Complete column list for wildcard expansion and unqualified column binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub columns: Option<Vec<String>>,
    /// Per-column sensitivity labels (e.g. `{"ssn": ["PII"], "salary": ["COMPENSATION"]}`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub column_labels: BTreeMap<String, Vec<String>>,
    /// Trusted SQL definition when `kind == "view"` for transitive view penetration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_sql: Option<String>,
}

/// Column-level ACL grant effect (`Deny` always overrides `Allow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GrantEffect {
    Allow,
    Deny,
}

/// Column-level principal or role grant (no row-level enforcement claim).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ColumnGrant {
    pub principal_or_role: String,
    pub relation: String,
    pub column: String,
    pub effect: GrantEffect,
}

fn default_relation_kind() -> String {
    "table".into()
}

/// Authenticated principal supplied by a trusted adapter boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedPrincipal {
    pub principal_id: String,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub roles: Vec<String>,
}

/// Volatility / side-effect classification for versioned trusted function metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FunctionVolatility {
    Immutable,
    Stable,
    Volatile,
    SideEffect,
    #[default]
    Unknown,
}

/// Versioned trusted metadata entry for a SQL function or UDF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedFunctionMetadata {
    #[serde(default)]
    pub volatility: FunctionVolatility,
    #[serde(default)]
    pub kind: FunctionKind,
    #[serde(default)]
    pub allow_in_read_only: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dialects: Vec<String>,
}

/// Versioned trusted policy snapshot. Defaults are fail-closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicySnapshot {
    pub policy_id: String,
    pub policy_version: String,
    #[serde(default)]
    pub profile: PolicyProfile,
    #[serde(default)]
    pub allow_multiple_statements: bool,
    #[serde(default)]
    pub allow_write_statements: bool,
    #[serde(default)]
    pub allowed_functions: Vec<String>,
    #[serde(default)]
    pub denied_functions: Vec<String>,
    #[serde(default)]
    pub allow_unknown_functions: bool,
    #[serde(default)]
    pub allow_unknown_relations: bool,
    #[serde(default)]
    pub relations: BTreeMap<String, TrustedRelation>,
    #[serde(default)]
    pub denied_labels: Vec<String>,
    #[serde(default)]
    pub allowed_roles: Vec<String>,
    #[serde(default)]
    pub allowed_tenants: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub trusted_function_metadata: BTreeMap<String, TrustedFunctionMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_metadata_version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub column_grants: Vec<ColumnGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_version: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub catalog_stale: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub enforce_column_acl: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl PolicySnapshot {
    pub fn new(policy_id: impl Into<String>, policy_version: impl Into<String>) -> Self {
        Self {
            policy_id: policy_id.into(),
            policy_version: policy_version.into(),
            profile: PolicyProfile::ReadOnly,
            allow_multiple_statements: false,
            allow_write_statements: false,
            allowed_functions: Vec::new(),
            denied_functions: Vec::new(),
            allow_unknown_functions: false,
            allow_unknown_relations: false,
            relations: BTreeMap::new(),
            denied_labels: Vec::new(),
            allowed_roles: Vec::new(),
            allowed_tenants: Vec::new(),
            description: None,
            trusted_function_metadata: BTreeMap::new(),
            function_metadata_version: None,
            column_grants: Vec::new(),
            catalog_version: None,
            catalog_stale: false,
            enforce_column_acl: false,
        }
    }

    pub fn requires_column_acl(&self) -> bool {
        self.enforce_column_acl
            || self.catalog_stale
            || !self.column_grants.is_empty()
            || self.relations.values().any(|r| {
                !r.column_labels.is_empty()
                    || r.view_sql.is_some()
                    || r.kind.eq_ignore_ascii_case("view")
            })
    }

    /// Normalize function/term lists and enforce profile consistency invariants.
    pub fn validate(&self) -> Result<(), String> {
        if self.policy_id.is_empty() || self.policy_id.len() > 128 {
            return Err("policyId must be between 1 and 128 characters".into());
        }
        if !self
            .policy_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err("policyId contains unsupported characters".into());
        }
        if self.policy_version.is_empty() || self.policy_version.len() > 64 {
            return Err("policyVersion must be between 1 and 64 characters".into());
        }
        if self.allow_write_statements && self.profile != PolicyProfile::Analysis {
            return Err("allowWriteStatements requires the analysis profile".into());
        }
        let allowed: BTreeSet<String> = self
            .allowed_functions
            .iter()
            .map(|s| s.trim().to_ascii_uppercase())
            .collect();
        let denied: BTreeSet<String> = self
            .denied_functions
            .iter()
            .map(|s| s.trim().to_ascii_uppercase())
            .collect();
        if allowed.iter().any(|s| s.is_empty() || s.len() > 128)
            || denied.iter().any(|s| s.is_empty() || s.len() > 128)
        {
            return Err("function names must be non-empty and at most 128 characters".into());
        }
        if !allowed.is_disjoint(&denied) {
            return Err("allowedFunctions and deniedFunctions overlap".into());
        }
        Ok(())
    }

    pub fn canonical_normalized(&self) -> Self {
        let mut copy = self.clone();
        copy.allowed_functions = normalize_upper_set(&self.allowed_functions);
        copy.denied_functions = normalize_upper_set(&self.denied_functions);
        copy.denied_labels = normalize_trim_set(&self.denied_labels);
        copy.allowed_roles = normalize_trim_set(&self.allowed_roles);
        copy.allowed_tenants = normalize_trim_set(&self.allowed_tenants);
        copy
    }

    /// Canonical SHA-256 of the trusted policy snapshot (reproducibility digest, not anonymization).
    pub fn digest(&self) -> Result<String, serde_json::Error> {
        let normalized = self.canonical_normalized();
        let val = serde_json::to_value(normalized)?;
        canonical_json_sha256(&val)
    }

    pub fn identity(&self) -> PolicySnapshotIdentity {
        PolicySnapshotIdentity {
            policy_id: self.policy_id.clone(),
            policy_version: self.policy_version.clone(),
            profile: self.profile,
            digest: self.digest().unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicySnapshotIdentity {
    pub policy_id: String,
    pub policy_version: String,
    pub profile: PolicyProfile,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatementPolicyResult {
    pub statement_index: usize,
    pub operation: String,
    pub decision: PolicyDecision,
    pub reason_codes: Vec<String>,
    pub reason_details: Vec<String>,
    pub relation_count: usize,
    pub function_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDecisionReport {
    pub contract_version: String,
    pub reason_code_version: String,
    pub function_registry_version: String,
    pub decision: PolicyDecision,
    pub parse_status: String,
    pub sql_hash: String,
    pub statement_count: usize,
    pub policy_snapshot: PolicySnapshotIdentity,
    #[serde(default)]
    pub principal: Option<TrustedPrincipal>,
    #[serde(default)]
    pub statements: Vec<StatementPolicyResult>,
    #[serde(default)]
    pub reason_codes: Vec<String>,
    #[serde(default)]
    pub reason_details: Vec<String>,
    #[serde(default)]
    pub diagnostics: Vec<PolicyDiagnostic>,
}

/// Parser-independent input to `evaluate_policy_v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyEvaluationInput {
    pub dialect: String,
    pub sql_hash: String,
    #[serde(default)]
    pub has_dynamic_templates: bool,
    #[serde(default)]
    pub statements: Vec<PolicyStatementFacts>,
    #[serde(default)]
    pub parse_error: Option<String>,
    #[serde(default)]
    pub input_bounds_violation: Option<String>,
    #[serde(default)]
    pub ast_limit_violation: Option<String>,
    #[serde(default)]
    pub dialect_setting_required: bool,
}

const SUPPORTED_DIALECTS: &[&str] = &[
    "postgres",
    "duckdb",
    "postgresql",
    "pg",
    "mysql",
    "doris",
    "starrocks",
    "oracle",
    "spark",
    "sparksql",
    "hive",
    "tsql",
    "mssql",
    "sqlserver",
];

/// Deterministic built-in allowlist of side-effect-free SQL functions (mirrors M6 `policy.py`).
pub const BUILTIN_SAFE_FUNCTIONS: &[&str] = &[
    "ABS",
    "ADD_MONTHS",
    "ANY_VALUE",
    "APPROX_COUNT_DISTINCT",
    "ARRAY_AGG",
    "ASCII",
    "AVG",
    "BOOL_AND",
    "BOOL_OR",
    "CEIL",
    "CEILING",
    "CHAR_LENGTH",
    "CHARACTER_LENGTH",
    "COALESCE",
    "CONCAT",
    "CONCAT_WS",
    "CONVERT",
    "COUNT",
    "CURRENT_DATE",
    "CURRENT_TIME",
    "CURRENT_TIMESTAMP",
    "DATE",
    "DATE_ADD",
    "DATE_DIFF",
    "DATE_PART",
    "DATE_SUB",
    "DATE_TRUNC",
    "DATEPART",
    "DATETRUNC",
    "DAY",
    "DECODE",
    "DENSE_RANK",
    "ENCODE",
    "EVERY",
    "EXP",
    "EXTRACT",
    "FIRST_VALUE",
    "FLOOR",
    "FROM_BASE64",
    "FROM_UNIXTIME",
    "GET_JSON_OBJECT",
    "GREATEST",
    "GROUP_CONCAT",
    "HASH",
    "HOUR",
    "IF",
    "IFNULL",
    "IIF",
    "INITCAP",
    "INSTR",
    "ISNULL",
    "JSON_AGG",
    "JSONB_AGG",
    "JSON_BUILD_OBJECT",
    "JSON_EXTRACT",
    "JSON_EXTRACT_SCALAR",
    "JSON_QUERY",
    "JSON_VALUE",
    "LAG",
    "LAST_DAY",
    "LAST_VALUE",
    "LEAD",
    "LEAST",
    "LEFT",
    "LENGTH",
    "LISTAGG",
    "LN",
    "LOG",
    "LOG10",
    "LOG2",
    "LOWER",
    "LPAD",
    "LTRIM",
    "MAX",
    "MD5",
    "MEDIAN",
    "MIN",
    "MINUTE",
    "MOD",
    "MONTH",
    "MONTHS_BETWEEN",
    "NOW",
    "NTILE",
    "NTH_VALUE",
    "NULLIF",
    "NVL",
    "OCTET_LENGTH",
    "PARSE_JSON",
    "PERCENTILE_CONT",
    "PERCENTILE_DISC",
    "POSITION",
    "POW",
    "POWER",
    "RAND",
    "RANDOM",
    "RANK",
    "REGEXP_EXTRACT",
    "REGEXP_LIKE",
    "REGEXP_REPLACE",
    "REPLACE",
    "RIGHT",
    "ROUND",
    "ROW_NUMBER",
    "RPAD",
    "RTRIM",
    "SECOND",
    "SHA",
    "SHA1",
    "SHA2",
    "SHA256",
    "SIGN",
    "SPLIT",
    "SPLIT_PART",
    "SQRT",
    "STDDEV",
    "STDDEV_POP",
    "STDDEV_SAMP",
    "STRFTIME",
    "STRPOS",
    "STRPTIME",
    "STR_TO_TIME",
    "SUBSTR",
    "SUBSTRING",
    "SUM",
    "TIME_TO_STR",
    "TIMESTAMP_TRUNC",
    "TIMESTAMPADD",
    "TIMESTAMPDIFF",
    "TO_BASE64",
    "TO_CHAR",
    "TO_DATE",
    "TO_HEX",
    "TO_JSON",
    "TO_NUMBER",
    "TO_TIMESTAMP",
    "TO_VARCHAR",
    "TRIM",
    "TRUNC",
    "TRY_CAST",
    "UNIX_TIMESTAMP",
    "UPPER",
    "VAR_POP",
    "VAR_SAMP",
    "VARIANCE",
    "YEAR",
];

/// Side-effecting, external-I/O, dynamic-execution, or unbounded-resource functions
/// always denied regardless of profile or allowlist.
pub const SIDE_EFFECT_FUNCTIONS: &[&str] = &[
    "BENCHMARK",
    "COPY_TO",
    "DBLINK",
    "DBLINK_CONNECT",
    "DBLINK_EXEC",
    "DBLINK_SEND_QUERY",
    "DBMS_LDAP",
    "DBMS_LOCK",
    "DBMS_SCHEDULER",
    "DBMS_SQL",
    "DBMS_XMLGEN",
    "EVAL",
    "GET_LOCK",
    "JAVA_METHOD",
    "LOAD_FILE",
    "LO_EXPORT",
    "LO_IMPORT",
    "LO_UNLINK",
    "NEXTVAL",
    "OPENDATASOURCE",
    "OPENQUERY",
    "OPENROWSET",
    "OPENXML",
    "PG_ADVISORY_LOCK",
    "PG_ADVISORY_XACT_LOCK",
    "PG_CANCEL_BACKEND",
    "PG_EXECUTE_SERVER_PROGRAM",
    "PG_LS_DIR",
    "PG_READ_BINARY_FILE",
    "PG_READ_FILE",
    "PG_RELOAD_CONF",
    "PG_ROTATE_LOGFILE",
    "PG_SLEEP",
    "PG_STAT_FILE",
    "PG_TERMINATE_BACKEND",
    "QUERY_TO_XML",
    "REFLECT",
    "RELEASE_LOCK",
    "SETVAL",
    "SLEEP",
    "SP_EXECUTESQL",
    "SP_OACREATE",
    "SP_OAMETHOD",
    "SYS_EVAL",
    "SYS_EXEC",
    "UTL_FILE",
    "UTL_HTTP",
    "UTL_INADDR",
    "UTL_TCP",
    "WAITFOR",
    "XP_CMDSHELL",
    "XPATH",
    "XPATH_STRING",
];

/// Pre-parse dynamic template check (never grants authorization; only rejects dynamic SQL).
pub fn has_dynamic_sql_template(sql: &str) -> bool {
    sql.contains("{{")
        || sql.contains("}}")
        || sql.contains("${")
        || sql.contains("%{")
        || sql.contains("<%")
        || sql.contains("%>")
}

pub fn policy_reason_decision(code: &str) -> PolicyDecision {
    match code {
        "POLICY_ALLOWED_READ" | "POLICY_ALLOWED_ANALYSIS_WRITE" => PolicyDecision::Allow,
        "POLICY_CONTEXT_MISSING_PRINCIPAL"
        | "POLICY_CONTEXT_MISSING_LABELS"
        | "POLICY_CONTEXT_DIALECT_SETTING"
        | "POLICY_CONTEXT_UNREPRESENTABLE_IDENTITY"
        | "POLICY_CONTEXT_INVALID_SNAPSHOT"
        | "POLICY_CONTEXT_UNRESOLVED_COLUMN"
        | "POLICY_CONTEXT_UNRESOLVED_VIEW"
        | "POLICY_CONTEXT_STALE_CATALOG" => PolicyDecision::NeedContext,
        _ => PolicyDecision::Deny,
    }
}

pub fn policy_reason_message(code: &str) -> &'static str {
    match code {
        "POLICY_ALLOWED_READ" => "read-only statement is permitted by the trusted policy snapshot",
        "POLICY_ALLOWED_ANALYSIS_WRITE" => {
            "write-shaped statement is permitted for static analysis only; it is never executed"
        }
        "POLICY_DENIED_WRITE_STATEMENT" => {
            "write statement is denied by the trusted policy snapshot"
        }
        "POLICY_DENIED_SIDE_EFFECT" => "side-effecting construct or DDL statement is denied",
        "POLICY_DENIED_UNSUPPORTED_AST" => {
            "AST construct is not supported for authorization; denied by default"
        }
        "POLICY_DENIED_UNRESOLVED_FUNCTION" => {
            "function is not resolved by the trusted function registry"
        }
        "POLICY_DENIED_FUNCTION" => "function is explicitly denied by the trusted policy snapshot",
        "POLICY_DENIED_UNRESOLVED_RELATION" => {
            "referenced table or view is not resolved by trusted metadata"
        }
        "POLICY_DENIED_SENSITIVITY_LABEL" => {
            "referenced data carries a sensitivity label denied by the policy"
        }
        "POLICY_DENIED_COLUMN_ACL" => "referenced column is denied by column-level access control",
        "POLICY_CONTEXT_UNRESOLVED_COLUMN" => {
            "column reference or wildcard cannot be resolved unambiguously against trusted catalog"
        }
        "POLICY_CONTEXT_UNRESOLVED_VIEW" => {
            "referenced view definition is missing, cyclic, or cannot be resolved"
        }
        "POLICY_CONTEXT_STALE_CATALOG" => {
            "trusted catalog metadata is stale and cannot authorize column-level access"
        }
        "POLICY_DENIED_PRINCIPAL" => "trusted principal is not authorized by the policy",
        "POLICY_DENIED_PARSE_ERROR" => "SQL could not be parsed for authorization; failing closed",
        "POLICY_DENIED_DYNAMIC_SQL" => {
            "unresolved template placeholders make static authorization impossible"
        }
        "POLICY_DENIED_INPUT_BOUNDS" => {
            "input exceeds the configured static-analysis resource bounds"
        }
        "POLICY_DENIED_AST_LIMIT" => "parsed AST exceeds the configured node limit",
        "POLICY_DENIED_UNSUPPORTED_DIALECT" => "dialect is not supported by the identifier policy",
        "POLICY_DENIED_MULTI_STATEMENT" => {
            "multi-statement scripts are denied unless the policy supports them"
        }
        "POLICY_DENIED_MIXED_STATEMENTS" => {
            "mixed read/write scripts are denied by the policy profile"
        }
        "POLICY_CONTEXT_MISSING_PRINCIPAL" => "trusted principal was not supplied",
        "POLICY_CONTEXT_MISSING_LABELS" => {
            "the policy depends on sensitivity labels that trusted metadata lacks"
        }
        "POLICY_CONTEXT_DIALECT_SETTING" => {
            "dialect identifier settings are required to evaluate identifiers"
        }
        "POLICY_CONTEXT_UNREPRESENTABLE_IDENTITY" => {
            "an identifier path cannot be represented losslessly"
        }
        "POLICY_CONTEXT_INVALID_SNAPSHOT" => {
            "the trusted policy snapshot cannot be applied to this request"
        }
        _ => "policy evaluation failed closed",
    }
}

fn normalize_upper_set(items: &[String]) -> Vec<String> {
    let set: BTreeSet<String> = items
        .iter()
        .map(|s| s.trim().to_ascii_uppercase())
        .collect();
    set.into_iter().collect()
}

fn normalize_trim_set(items: &[String]) -> Vec<String> {
    let set: BTreeSet<String> = items.iter().map(|s| s.trim().to_string()).collect();
    set.into_iter().collect()
}

fn dedupe_ordered(codes: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for c in codes {
        if seen.insert(c.clone()) {
            out.push(c);
        }
    }
    out
}

fn decision_for_codes(codes: &[String]) -> PolicyDecision {
    let mut decision = PolicyDecision::Allow;
    for code in codes {
        let candidate = policy_reason_decision(code);
        if candidate.rank() > decision.rank() {
            decision = candidate;
        }
    }
    decision
}

fn details_for_codes(codes: &[String]) -> Vec<String> {
    codes
        .iter()
        .map(|c| policy_reason_message(c).to_string())
        .collect()
}

fn is_supported_dialect(dialect: &str) -> bool {
    let key = dialect.trim().to_ascii_lowercase();
    SUPPORTED_DIALECTS.contains(&key.as_str())
}

fn normalize_relation_lookup_key(raw: &str, dialect: &str) -> String {
    let d = dialect.trim().to_ascii_lowercase();
    let canonical_dialect = match d.as_str() {
        "postgresql" | "pg" => "postgres",
        "sparksql" => "spark",
        "mssql" | "sqlserver" => "tsql",
        other => other,
    };
    raw.split('.')
        .map(|part| {
            let trimmed = part.trim();
            let quoted = (trimmed.starts_with('"') && trimmed.ends_with('"'))
                || (trimmed.starts_with('`') && trimmed.ends_with('`'))
                || (trimmed.starts_with('[') && trimmed.ends_with(']'));
            let inner = if quoted && trimmed.len() >= 2 {
                &trimmed[1..trimmed.len() - 1]
            } else {
                trimmed
            };
            if quoted && matches!(canonical_dialect, "postgres" | "oracle") {
                inner.to_string()
            } else if canonical_dialect == "oracle" {
                inner.to_ascii_uppercase()
            } else {
                inner.to_ascii_lowercase()
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

#[allow(clippy::too_many_arguments)]
fn terminal_report(
    decision: PolicyDecision,
    codes: Vec<String>,
    parse_status: &str,
    sql_hash: &str,
    identity: PolicySnapshotIdentity,
    principal: Option<TrustedPrincipal>,
    diagnostics: Vec<PolicyDiagnostic>,
    statement_count: usize,
) -> PolicyDecisionReport {
    let ordered = dedupe_ordered(codes);
    let reason_details = details_for_codes(&ordered);
    PolicyDecisionReport {
        contract_version: POLICY_CONTRACT_VERSION.into(),
        reason_code_version: POLICY_REASON_VERSION.into(),
        function_registry_version: POLICY_FUNCTION_REGISTRY_VERSION.into(),
        decision,
        parse_status: parse_status.into(),
        sql_hash: sql_hash.into(),
        statement_count,
        policy_snapshot: identity,
        principal,
        statements: Vec::new(),
        reason_codes: ordered,
        reason_details,
        diagnostics,
    }
}

/// Pre-validated, pre-normalized, and pre-digested `PolicySnapshot` for fast O(1) warm evaluation
/// over large catalogs (100/1000/5000+ tables) without re-cloning or re-hashing every query.
#[derive(Debug)]
pub struct PreparedPolicySnapshot {
    pub normalized: PolicySnapshot,
    pub identity: PolicySnapshotIdentity,
    pub valid: bool,
    pub requires_column_acl: bool,
    pub trusted_functions: BTreeSet<String>,
    pub denied_functions: BTreeSet<String>,
    relations_postgres: OnceLock<Result<HashMap<String, String>, ()>>,
    relations_oracle: OnceLock<Result<HashMap<String, String>, ()>>,
    relations_other: OnceLock<Result<HashMap<String, String>, ()>>,
}

impl Clone for PreparedPolicySnapshot {
    fn clone(&self) -> Self {
        Self {
            normalized: self.normalized.clone(),
            identity: self.identity.clone(),
            valid: self.valid,
            requires_column_acl: self.requires_column_acl,
            trusted_functions: self.trusted_functions.clone(),
            denied_functions: self.denied_functions.clone(),
            relations_postgres: OnceLock::new(),
            relations_oracle: OnceLock::new(),
            relations_other: OnceLock::new(),
        }
    }
}

impl PreparedPolicySnapshot {
    pub fn prepare(snapshot: &PolicySnapshot) -> Self {
        let normalized = snapshot.canonical_normalized();
        let identity = normalized.identity();
        let valid = snapshot.validate().is_ok();
        let requires_column_acl = normalized.requires_column_acl();
        let mut trusted_functions: BTreeSet<String> = BUILTIN_SAFE_FUNCTIONS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        for f in &normalized.allowed_functions {
            trusted_functions.insert(f.clone());
        }
        let denied_functions: BTreeSet<String> =
            normalized.denied_functions.iter().cloned().collect();
        for f in &denied_functions {
            trusted_functions.remove(f);
        }
        Self {
            normalized,
            identity,
            valid,
            requires_column_acl,
            trusted_functions,
            denied_functions,
            relations_postgres: OnceLock::new(),
            relations_oracle: OnceLock::new(),
            relations_other: OnceLock::new(),
        }
    }

    fn relation_index_for_dialect(&self, dialect: &str) -> &Result<HashMap<String, String>, ()> {
        let lowered = dialect.trim().to_ascii_lowercase();
        let canonical_dialect = match lowered.as_str() {
            "postgresql" | "pg" => "postgres",
            "sparksql" => "spark",
            "mssql" | "sqlserver" => "tsql",
            other => other,
        };
        let (cell, bucket_dialect) = match canonical_dialect {
            "postgres" => (&self.relations_postgres, "postgres"),
            "oracle" => (&self.relations_oracle, "oracle"),
            _ => (&self.relations_other, "mysql"),
        };
        cell.get_or_init(|| {
            let mut idx = HashMap::with_capacity(self.normalized.relations.len());
            for raw_key in self.normalized.relations.keys() {
                let norm = normalize_relation_lookup_key(raw_key, bucket_dialect);
                if idx.insert(norm, raw_key.clone()).is_some() {
                    return Err(());
                }
            }
            Ok(idx)
        })
    }
}

/// Evaluate an M6 `policy-decision/v1` trusted snapshot against extracted statement AST facts.
pub fn evaluate_policy_v1(
    input: &PolicyEvaluationInput,
    snapshot: &PolicySnapshot,
    principal: Option<&TrustedPrincipal>,
) -> PolicyDecisionReport {
    let prepared = PreparedPolicySnapshot::prepare(snapshot);
    evaluate_policy_v1_prepared(input, &prepared, principal)
}

/// Evaluate an M6 `policy-decision/v1` pre-prepared snapshot against extracted statement AST facts.
/// Produces 100% identical decisions and digests to `evaluate_policy_v1`.
pub fn evaluate_policy_v1_prepared(
    input: &PolicyEvaluationInput,
    prepared: &PreparedPolicySnapshot,
    principal: Option<&TrustedPrincipal>,
) -> PolicyDecisionReport {
    let norm_snapshot = &prepared.normalized;
    let identity = prepared.identity.clone();
    let principal_owned = principal.cloned();

    if !prepared.valid {
        return terminal_report(
            PolicyDecision::NeedContext,
            vec!["POLICY_CONTEXT_INVALID_SNAPSHOT".into()],
            "INCONCLUSIVE",
            &input.sql_hash,
            identity,
            principal_owned,
            vec![PolicyDiagnostic {
                code: "POLICY_INVALID_SNAPSHOT".into(),
                severity: "INCONCLUSIVE".into(),
                message: policy_reason_message("POLICY_CONTEXT_INVALID_SNAPSHOT").into(),
                statement_index: None,
            }],
            input.statements.len(),
        );
    }

    if !is_supported_dialect(&input.dialect) {
        return terminal_report(
            PolicyDecision::Deny,
            vec!["POLICY_DENIED_UNSUPPORTED_DIALECT".into()],
            "ERROR",
            &input.sql_hash,
            identity,
            principal_owned,
            vec![PolicyDiagnostic {
                code: "POLICY_UNSUPPORTED_DIALECT".into(),
                severity: "ERROR".into(),
                message: policy_reason_message("POLICY_DENIED_UNSUPPORTED_DIALECT").into(),
                statement_index: None,
            }],
            0,
        );
    }

    if let Some(msg) = &input.input_bounds_violation {
        return terminal_report(
            PolicyDecision::Deny,
            vec!["POLICY_DENIED_INPUT_BOUNDS".into()],
            "ERROR",
            &input.sql_hash,
            identity,
            principal_owned,
            vec![PolicyDiagnostic {
                code: "INPUT_BOUNDS_EXCEEDED".into(),
                severity: "ERROR".into(),
                message: msg.clone(),
                statement_index: None,
            }],
            input.statements.len(),
        );
    }

    if input.has_dynamic_templates {
        return terminal_report(
            PolicyDecision::Deny,
            vec!["POLICY_DENIED_DYNAMIC_SQL".into()],
            "INCONCLUSIVE",
            &input.sql_hash,
            identity,
            principal_owned,
            vec![PolicyDiagnostic {
                code: "POLICY_DYNAMIC_SQL".into(),
                severity: "INCONCLUSIVE".into(),
                message: policy_reason_message("POLICY_DENIED_DYNAMIC_SQL").into(),
                statement_index: None,
            }],
            0,
        );
    }

    if input.dialect_setting_required {
        return terminal_report(
            PolicyDecision::NeedContext,
            vec!["POLICY_CONTEXT_DIALECT_SETTING".into()],
            "INCONCLUSIVE",
            &input.sql_hash,
            identity,
            principal_owned,
            vec![PolicyDiagnostic {
                code: "POLICY_DIALECT_SETTING_REQUIRED".into(),
                severity: "INCONCLUSIVE".into(),
                message: policy_reason_message("POLICY_CONTEXT_DIALECT_SETTING").into(),
                statement_index: None,
            }],
            input.statements.len(),
        );
    }

    if let Some(msg) = &input.ast_limit_violation {
        return terminal_report(
            PolicyDecision::Deny,
            vec!["POLICY_DENIED_AST_LIMIT".into()],
            "ERROR",
            &input.sql_hash,
            identity,
            principal_owned,
            vec![PolicyDiagnostic {
                code: "AST_LIMIT_EXCEEDED".into(),
                severity: "ERROR".into(),
                message: msg.clone(),
                statement_index: None,
            }],
            input.statements.len(),
        );
    }

    if input.parse_error.is_some() || input.statements.is_empty() {
        return terminal_report(
            PolicyDecision::Deny,
            vec!["POLICY_DENIED_PARSE_ERROR".into()],
            "ERROR",
            &input.sql_hash,
            identity,
            principal_owned,
            vec![PolicyDiagnostic {
                code: "POLICY_PARSE_ERROR".into(),
                severity: "ERROR".into(),
                message: policy_reason_message("POLICY_DENIED_PARSE_ERROR").into(),
                statement_index: None,
            }],
            0,
        );
    }

    // Look up dialect-normalized trusted relations map (cached O(1) on PreparedPolicySnapshot);
    // reject case collisions fail-closed.
    let trusted_relations_idx = match prepared.relation_index_for_dialect(&input.dialect) {
        Ok(idx) => idx,
        Err(()) => {
            return terminal_report(
                PolicyDecision::NeedContext,
                vec!["POLICY_CONTEXT_INVALID_SNAPSHOT".into()],
                "INCONCLUSIVE",
                &input.sql_hash,
                identity,
                principal_owned,
                vec![PolicyDiagnostic {
                    code: "POLICY_CATALOG_CASE_COLLISION".into(),
                    severity: "INCONCLUSIVE".into(),
                    message: policy_reason_message("POLICY_CONTEXT_INVALID_SNAPSHOT").into(),
                    statement_index: None,
                }],
                input.statements.len(),
            );
        }
    };

    let principal_codes = evaluate_principal(norm_snapshot, principal);

    let trusted_functions = &prepared.trusted_functions;
    let denied_functions = &prepared.denied_functions;
    let side_effect_functions: BTreeSet<&str> = SIDE_EFFECT_FUNCTIONS.iter().copied().collect();
    let trusted_fn_meta: BTreeMap<String, &TrustedFunctionMetadata> = norm_snapshot
        .trusted_function_metadata
        .iter()
        .map(|(k, v)| (k.trim().to_ascii_uppercase(), v))
        .collect();
    let norm_input_dialect = match input.dialect.trim().to_ascii_lowercase().as_str() {
        "postgresql" | "pg" => "postgres",
        "sparksql" => "spark",
        "mssql" | "sqlserver" => "tsql",
        other => other,
    }
    .to_string();
    let denied_labels: BTreeSet<&str> = norm_snapshot
        .denied_labels
        .iter()
        .map(String::as_str)
        .collect();
    let labels_required = !denied_labels.is_empty();
    let column_acl_active = prepared.requires_column_acl;

    if column_acl_active && norm_snapshot.catalog_stale {
        return terminal_report(
            PolicyDecision::NeedContext,
            vec!["POLICY_CONTEXT_STALE_CATALOG".into()],
            "INCONCLUSIVE",
            &input.sql_hash,
            identity,
            principal_owned,
            vec![PolicyDiagnostic {
                code: "POLICY_STALE_CATALOG".into(),
                severity: "INCONCLUSIVE".into(),
                message: policy_reason_message("POLICY_CONTEXT_STALE_CATALOG").into(),
                statement_index: None,
            }],
            input.statements.len(),
        );
    }

    let mut has_read = false;
    let mut has_write_or_effect = false;
    for stmt in &input.statements {
        match stmt.shape {
            StatementShape::Read => has_read = true,
            StatementShape::Write | StatementShape::SideEffect => has_write_or_effect = true,
            StatementShape::Unsupported => {}
        }
    }

    let mut script_codes: Vec<String> = Vec::new();
    if input.statements.len() > 1 && !norm_snapshot.allow_multiple_statements {
        script_codes.push("POLICY_DENIED_MULTI_STATEMENT".into());
    }
    if has_read
        && has_write_or_effect
        && !(norm_snapshot.profile == PolicyProfile::Analysis
            && norm_snapshot.allow_write_statements)
    {
        script_codes.push("POLICY_DENIED_MIXED_STATEMENTS".into());
    }

    let mut stmt_results = Vec::with_capacity(input.statements.len());
    for stmt in &input.statements {
        let mut codes: Vec<String> = Vec::new();
        if stmt.unsupported_relation {
            codes.push("POLICY_DENIED_UNSUPPORTED_AST".into());
        }
        if stmt.has_dynamic_sql {
            codes.push("POLICY_DENIED_DYNAMIC_SQL".into());
        }
        if stmt.has_locks || stmt.has_procedural_block {
            codes.push("POLICY_DENIED_SIDE_EFFECT".into());
        }

        match stmt.shape {
            StatementShape::Read => {}
            StatementShape::Write => {
                if norm_snapshot.profile == PolicyProfile::Analysis
                    && norm_snapshot.allow_write_statements
                {
                    if !stmt.analyzable_write || stmt.has_nested_write_cte {
                        codes.push("POLICY_DENIED_UNSUPPORTED_AST".into());
                    }
                } else {
                    codes.push("POLICY_DENIED_WRITE_STATEMENT".into());
                }
            }
            StatementShape::SideEffect => {
                codes.push("POLICY_DENIED_SIDE_EFFECT".into());
            }
            StatementShape::Unsupported => {
                codes.push("POLICY_DENIED_UNSUPPORTED_AST".into());
            }
        }

        // Build lookup map of structured function calls (for kind/table-valued inspection).
        let mut tvf_names: BTreeSet<String> = BTreeSet::new();
        for fc in &stmt.function_calls {
            if fc.kind == FunctionKind::TableValued {
                tvf_names.insert(fc.name.trim().to_ascii_uppercase());
            } else if fc.kind == FunctionKind::Procedure {
                codes.push("POLICY_DENIED_SIDE_EFFECT".into());
            }
        }

        for func in &stmt.functions {
            let up = func.trim().to_ascii_uppercase();
            let tail = up.rsplit('.').next().unwrap_or(&up);
            let head = up.split('.').next().unwrap_or(&up);
            if side_effect_functions.contains(up.as_str())
                || side_effect_functions.contains(tail)
                || side_effect_functions.contains(head)
            {
                codes.push("POLICY_DENIED_SIDE_EFFECT".into());
                continue;
            }
            if denied_functions.contains(&up) || denied_functions.contains(tail) {
                codes.push("POLICY_DENIED_FUNCTION".into());
                continue;
            }
            if let Some(meta) = trusted_fn_meta.get(&up).or_else(|| {
                if !up.contains('.') {
                    trusted_fn_meta.get(tail)
                } else {
                    None
                }
            }) {
                let dialect_ok = meta.dialects.is_empty()
                    || meta
                        .dialects
                        .iter()
                        .any(|d| d.trim().eq_ignore_ascii_case(&norm_input_dialect));
                if !dialect_ok {
                    codes.push("POLICY_DENIED_UNRESOLVED_FUNCTION".into());
                } else {
                    match meta.volatility {
                        FunctionVolatility::SideEffect => {
                            codes.push("POLICY_DENIED_SIDE_EFFECT".into());
                        }
                        FunctionVolatility::Volatile => {
                            if norm_snapshot.profile == PolicyProfile::ReadOnly
                                && !meta.allow_in_read_only
                            {
                                codes.push("POLICY_DENIED_FUNCTION".into());
                            }
                        }
                        FunctionVolatility::Unknown => {
                            codes.push("POLICY_DENIED_UNRESOLVED_FUNCTION".into());
                        }
                        FunctionVolatility::Immutable | FunctionVolatility::Stable => {
                            if norm_snapshot.profile == PolicyProfile::ReadOnly
                                && !meta.allow_in_read_only
                            {
                                codes.push("POLICY_DENIED_FUNCTION".into());
                            } else if tvf_names.contains(&up)
                                && meta.kind != FunctionKind::TableValued
                            {
                                codes.push("POLICY_DENIED_UNRESOLVED_FUNCTION".into());
                            }
                        }
                    }
                }
                continue;
            }
            // Table-valued functions cannot be implicitly allowed via allow_unknown_functions;
            // they require explicit entry in trustedFunctionMetadata or allowedFunctions.
            if tvf_names.contains(&up) {
                if !norm_snapshot.allowed_functions.contains(&up) {
                    codes.push("POLICY_DENIED_UNRESOLVED_FUNCTION".into());
                }
                continue;
            }
            if !norm_snapshot.allow_unknown_functions && !trusted_functions.contains(&up) {
                codes.push("POLICY_DENIED_UNRESOLVED_FUNCTION".into());
            }
        }

        for rel in &stmt.relations {
            let key = normalize_relation_lookup_key(&rel.canonical_key, &input.dialect);
            match trusted_relations_idx
                .get(&key)
                .and_then(|raw| norm_snapshot.relations.get(raw))
            {
                None => {
                    if !norm_snapshot.allow_unknown_relations {
                        codes.push("POLICY_DENIED_UNRESOLVED_RELATION".into());
                    } else if labels_required {
                        codes.push("POLICY_CONTEXT_MISSING_LABELS".into());
                    }
                }
                Some(trusted) => {
                    if labels_required {
                        match &trusted.sensitivity_labels {
                            None => codes.push("POLICY_CONTEXT_MISSING_LABELS".into()),
                            Some(labels) => {
                                if labels.iter().any(|l| denied_labels.contains(l.as_str())) {
                                    codes.push("POLICY_DENIED_SENSITIVITY_LABEL".into());
                                }
                            }
                        }
                    }
                }
            }
        }

        // Transitive column ACL & view resolution enforcement.
        if column_acl_active
            || stmt.has_unresolved_view
            || stmt.has_view_cycle
            || stmt.has_unresolved_column
        {
            if stmt.has_unresolved_view || stmt.has_view_cycle {
                codes.push("POLICY_CONTEXT_UNRESOLVED_VIEW".into());
            }
            if stmt.has_unresolved_column {
                codes.push("POLICY_CONTEXT_UNRESOLVED_COLUMN".into());
            }
            for cref in &stmt.column_refs {
                let rel_key = normalize_relation_lookup_key(&cref.relation, &input.dialect);
                let col_lower = cref.column.trim().to_ascii_lowercase();

                // Evaluate explicit column grants for principal & roles; DENY always overrides ALLOW.
                let mut explicit_allow = false;
                let mut explicit_deny = false;
                if let Some(p) = principal {
                    for g in &norm_snapshot.column_grants {
                        let g_rel = normalize_relation_lookup_key(&g.relation, &input.dialect);
                        let g_col = g.column.trim().to_ascii_lowercase();
                        let target_match = g_rel == rel_key && (g_col == "*" || g_col == col_lower);
                        if !target_match {
                            continue;
                        }
                        let subj_match = g.principal_or_role == "*"
                            || g.principal_or_role == p.principal_id
                            || p.roles.iter().any(|r| r == &g.principal_or_role);
                        if subj_match {
                            match g.effect {
                                GrantEffect::Deny => explicit_deny = true,
                                GrantEffect::Allow => explicit_allow = true,
                            }
                        }
                    }
                }
                if explicit_deny {
                    codes.push("POLICY_DENIED_COLUMN_ACL".into());
                    continue;
                }

                if let Some(trusted) = trusted_relations_idx
                    .get(&rel_key)
                    .and_then(|raw| norm_snapshot.relations.get(raw))
                {
                    if labels_required && !trusted.column_labels.is_empty() {
                        let col_labels = trusted
                            .column_labels
                            .iter()
                            .find(|(k, _)| k.trim().to_ascii_lowercase() == col_lower)
                            .map(|(_, v)| v);
                        if let Some(labels) = col_labels {
                            if labels.iter().any(|l| denied_labels.contains(l.as_str()))
                                && !explicit_allow
                            {
                                codes.push("POLICY_DENIED_SENSITIVITY_LABEL".into());
                            }
                        }
                    }
                }
            }
        }

        codes.extend(principal_codes.iter().cloned());
        codes.extend(script_codes.iter().cloned());
        let mut codes = dedupe_ordered(codes);
        let decision = if codes.is_empty() {
            PolicyDecision::Allow
        } else {
            decision_for_codes(&codes)
        };
        if decision == PolicyDecision::Allow {
            codes = vec![if stmt.shape == StatementShape::Write {
                "POLICY_ALLOWED_ANALYSIS_WRITE".into()
            } else {
                "POLICY_ALLOWED_READ".into()
            }];
        }
        let reason_details = details_for_codes(&codes);
        stmt_results.push(StatementPolicyResult {
            statement_index: stmt.statement_index,
            operation: stmt.operation.clone(),
            decision,
            reason_codes: codes,
            reason_details,
            relation_count: stmt.relations.len(),
            function_count: stmt.functions.len(),
        });
    }

    let mut report_decision = PolicyDecision::Allow;
    let mut all_codes = script_codes;
    for res in &stmt_results {
        if res.decision.rank() > report_decision.rank() {
            report_decision = res.decision;
        }
        all_codes.extend(res.reason_codes.iter().cloned());
    }
    let reason_codes = dedupe_ordered(all_codes);
    let reason_details = details_for_codes(&reason_codes);

    PolicyDecisionReport {
        contract_version: POLICY_CONTRACT_VERSION.into(),
        reason_code_version: POLICY_REASON_VERSION.into(),
        function_registry_version: POLICY_FUNCTION_REGISTRY_VERSION.into(),
        decision: report_decision,
        parse_status: "OK".into(),
        sql_hash: input.sql_hash.clone(),
        statement_count: input.statements.len(),
        policy_snapshot: identity,
        principal: principal_owned,
        statements: stmt_results,
        reason_codes,
        reason_details,
        diagnostics: Vec::new(),
    }
}

fn evaluate_principal(
    snapshot: &PolicySnapshot,
    principal: Option<&TrustedPrincipal>,
) -> Vec<String> {
    let Some(p) = principal else {
        return vec!["POLICY_CONTEXT_MISSING_PRINCIPAL".into()];
    };
    let mut codes = Vec::new();
    if !snapshot.allowed_tenants.is_empty() {
        let tenant = p.tenant_id.as_deref().unwrap_or("");
        if !snapshot.allowed_tenants.iter().any(|t| t == tenant) {
            codes.push("POLICY_DENIED_PRINCIPAL".into());
        }
    }
    if !snapshot.allowed_roles.is_empty()
        && !p
            .roles
            .iter()
            .any(|r| snapshot.allowed_roles.iter().any(|a| a == r))
    {
        codes.push("POLICY_DENIED_PRINCIPAL".into());
    }
    codes
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlward_ir::PolicyRelationRef;

    fn principal() -> TrustedPrincipal {
        TrustedPrincipal {
            principal_id: "analyst-1".into(),
            tenant_id: Some("tenant-a".into()),
            roles: vec!["analyst".into()],
        }
    }

    fn base_read_snapshot() -> PolicySnapshot {
        let mut s = PolicySnapshot::new("pol-read", "1.0.0");
        s.allowed_tenants = vec!["tenant-a".into()];
        s.allowed_roles = vec!["analyst".into()];
        s.relations.insert(
            "ods.orders".into(),
            TrustedRelation {
                kind: "table".into(),
                sensitivity_labels: Some(vec![]),
                ..Default::default()
            },
        );
        s.relations.insert(
            "hr.payroll".into(),
            TrustedRelation {
                kind: "table".into(),
                sensitivity_labels: Some(vec!["PII".into()]),
                ..Default::default()
            },
        );
        s.relations.insert(
            "ods.unlabeled".into(),
            TrustedRelation {
                kind: "table".into(),
                sensitivity_labels: None,
                ..Default::default()
            },
        );
        s.denied_labels = vec!["PII".into()];
        s
    }

    fn select_stmt(table: &str, funcs: Vec<&str>) -> PolicyStatementFacts {
        PolicyStatementFacts {
            statement_index: 0,
            operation: "SELECT".into(),
            shape: StatementShape::Read,
            analyzable_write: false,
            relations: vec![PolicyRelationRef {
                canonical_key: table.into(),
                qualified: table.contains('.'),
                is_write_target: false,
            }],
            functions: funcs.into_iter().map(str::to_string).collect(),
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
        }
    }

    #[test]
    fn read_only_allows_clean_select_with_safe_functions() {
        let snap = base_read_snapshot();
        let input = PolicyEvaluationInput {
            dialect: "postgres".into(),
            sql_hash: "a".repeat(64),
            has_dynamic_templates: false,
            statements: vec![select_stmt("ods.orders", vec!["SUM", "COALESCE"])],
            parse_error: None,
            input_bounds_violation: None,
            ast_limit_violation: None,
            dialect_setting_required: false,
        };
        let report = evaluate_policy_v1(&input, &snap, Some(&principal()));
        assert_eq!(report.contract_version, POLICY_CONTRACT_VERSION);
        assert_eq!(report.decision, PolicyDecision::Allow);
        assert_eq!(report.reason_codes, vec!["POLICY_ALLOWED_READ"]);
    }

    #[test]
    fn read_only_denies_write_and_analysis_allows_analyzable_write() {
        let mut snap = base_read_snapshot();
        snap.relations.insert(
            "dws.summary".into(),
            TrustedRelation {
                kind: "table".into(),
                sensitivity_labels: Some(vec![]),
                ..Default::default()
            },
        );
        let insert_stmt = PolicyStatementFacts {
            statement_index: 0,
            operation: "INSERT".into(),
            shape: StatementShape::Write,
            analyzable_write: true,
            relations: vec![
                PolicyRelationRef {
                    canonical_key: "dws.summary".into(),
                    qualified: true,
                    is_write_target: true,
                },
                PolicyRelationRef {
                    canonical_key: "ods.orders".into(),
                    qualified: true,
                    is_write_target: false,
                },
            ],
            functions: vec![],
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
        };
        let input = PolicyEvaluationInput {
            dialect: "postgres".into(),
            sql_hash: "b".repeat(64),
            has_dynamic_templates: false,
            statements: vec![insert_stmt],
            parse_error: None,
            input_bounds_violation: None,
            ast_limit_violation: None,
            dialect_setting_required: false,
        };
        // Denied in read-only profile
        let ro = evaluate_policy_v1(&input, &snap, Some(&principal()));
        assert_eq!(ro.decision, PolicyDecision::Deny);
        assert!(ro
            .reason_codes
            .contains(&"POLICY_DENIED_WRITE_STATEMENT".into()));

        // Allowed in analysis profile with allowWriteStatements=true
        snap.profile = PolicyProfile::Analysis;
        snap.allow_write_statements = true;
        let an = evaluate_policy_v1(&input, &snap, Some(&principal()));
        assert_eq!(an.decision, PolicyDecision::Allow);
        assert_eq!(an.reason_codes, vec!["POLICY_ALLOWED_ANALYSIS_WRITE"]);
    }

    #[test]
    fn data_modifying_cte_denied_even_in_analysis_profile() {
        let mut snap = base_read_snapshot();
        snap.profile = PolicyProfile::Analysis;
        snap.allow_write_statements = true;
        let wcte = PolicyStatementFacts {
            statement_index: 0,
            operation: "DELETE".into(),
            shape: StatementShape::Write,
            analyzable_write: false,
            relations: vec![PolicyRelationRef {
                canonical_key: "ods.orders".into(),
                qualified: true,
                is_write_target: true,
            }],
            functions: vec![],
            function_calls: vec![],
            column_refs: vec![],
            unsupported_relation: false,
            has_locks: false,
            has_nested_write_cte: true,
            has_dynamic_sql: false,
            has_procedural_block: false,
            has_table_function: false,
            has_bind_parameters: false,
            has_unresolved_column: false,
            has_unresolved_view: false,
            has_view_cycle: false,
        };
        let input = PolicyEvaluationInput {
            dialect: "postgres".into(),
            sql_hash: "c".repeat(64),
            has_dynamic_templates: false,
            statements: vec![wcte],
            parse_error: None,
            input_bounds_violation: None,
            ast_limit_violation: None,
            dialect_setting_required: false,
        };
        let rep = evaluate_policy_v1(&input, &snap, Some(&principal()));
        assert_eq!(rep.decision, PolicyDecision::Deny);
        assert!(rep
            .reason_codes
            .contains(&"POLICY_DENIED_UNSUPPORTED_AST".into()));
    }

    #[test]
    fn locks_side_effect_functions_dynamic_sql_and_labels_fail_closed() {
        let snap = base_read_snapshot();

        // Locking SELECT denied
        let mut locked = select_stmt("ods.orders", vec![]);
        locked.has_locks = true;
        locked.shape = StatementShape::SideEffect;
        let rep_lock = evaluate_policy_v1(
            &PolicyEvaluationInput {
                dialect: "tsql".into(),
                sql_hash: "d".repeat(64),
                has_dynamic_templates: false,
                statements: vec![locked],
                parse_error: None,
                input_bounds_violation: None,
                ast_limit_violation: None,
                dialect_setting_required: false,
            },
            &snap,
            Some(&principal()),
        );
        assert_eq!(rep_lock.decision, PolicyDecision::Deny);
        assert!(rep_lock
            .reason_codes
            .contains(&"POLICY_DENIED_SIDE_EFFECT".into()));

        // Side-effect function denied even when schema-qualified
        let rep_fn = evaluate_policy_v1(
            &PolicyEvaluationInput {
                dialect: "postgres".into(),
                sql_hash: "e".repeat(64),
                has_dynamic_templates: false,
                statements: vec![select_stmt("ods.orders", vec!["pg_catalog.pg_sleep"])],
                parse_error: None,
                input_bounds_violation: None,
                ast_limit_violation: None,
                dialect_setting_required: false,
            },
            &snap,
            Some(&principal()),
        );
        assert_eq!(rep_fn.decision, PolicyDecision::Deny);
        assert!(rep_fn
            .reason_codes
            .contains(&"POLICY_DENIED_SIDE_EFFECT".into()));

        // Dynamic SQL template denied
        assert!(has_dynamic_sql_template("SELECT * FROM {{ table }}"));
        let rep_dyn = evaluate_policy_v1(
            &PolicyEvaluationInput {
                dialect: "postgres".into(),
                sql_hash: "f".repeat(64),
                has_dynamic_templates: true,
                statements: vec![],
                parse_error: None,
                input_bounds_violation: None,
                ast_limit_violation: None,
                dialect_setting_required: false,
            },
            &snap,
            Some(&principal()),
        );
        assert_eq!(rep_dyn.decision, PolicyDecision::Deny);
        assert!(rep_dyn
            .reason_codes
            .contains(&"POLICY_DENIED_DYNAMIC_SQL".into()));

        // Denied sensitivity label -> DENY
        let rep_pii = evaluate_policy_v1(
            &PolicyEvaluationInput {
                dialect: "postgres".into(),
                sql_hash: "1".repeat(64),
                has_dynamic_templates: false,
                statements: vec![select_stmt("hr.payroll", vec![])],
                parse_error: None,
                input_bounds_violation: None,
                ast_limit_violation: None,
                dialect_setting_required: false,
            },
            &snap,
            Some(&principal()),
        );
        assert_eq!(rep_pii.decision, PolicyDecision::Deny);
        assert!(rep_pii
            .reason_codes
            .contains(&"POLICY_DENIED_SENSITIVITY_LABEL".into()));

        // Missing sensitivity labels -> NEED_CONTEXT (fail closed)
        let rep_missing_labels = evaluate_policy_v1(
            &PolicyEvaluationInput {
                dialect: "postgres".into(),
                sql_hash: "2".repeat(64),
                has_dynamic_templates: false,
                statements: vec![select_stmt("ods.unlabeled", vec![])],
                parse_error: None,
                input_bounds_violation: None,
                ast_limit_violation: None,
                dialect_setting_required: false,
            },
            &snap,
            Some(&principal()),
        );
        assert_eq!(rep_missing_labels.decision, PolicyDecision::NeedContext);
        assert!(rep_missing_labels
            .reason_codes
            .contains(&"POLICY_CONTEXT_MISSING_LABELS".into()));

        // Unknown relation -> DENY
        let rep_unknown_rel = evaluate_policy_v1(
            &PolicyEvaluationInput {
                dialect: "postgres".into(),
                sql_hash: "3".repeat(64),
                has_dynamic_templates: false,
                statements: vec![select_stmt("unknown.secret", vec![])],
                parse_error: None,
                input_bounds_violation: None,
                ast_limit_violation: None,
                dialect_setting_required: false,
            },
            &snap,
            Some(&principal()),
        );
        assert_eq!(rep_unknown_rel.decision, PolicyDecision::Deny);
        assert!(rep_unknown_rel
            .reason_codes
            .contains(&"POLICY_DENIED_UNRESOLVED_RELATION".into()));
    }

    #[test]
    fn invalid_snapshot_read_only_with_writes_rejected() {
        let mut snap = base_read_snapshot();
        snap.allow_write_statements = true;
        assert!(snap.validate().is_err());
        let rep = evaluate_policy_v1(
            &PolicyEvaluationInput {
                dialect: "postgres".into(),
                sql_hash: "4".repeat(64),
                has_dynamic_templates: false,
                statements: vec![select_stmt("ods.orders", vec![])],
                parse_error: None,
                input_bounds_violation: None,
                ast_limit_violation: None,
                dialect_setting_required: false,
            },
            &snap,
            Some(&principal()),
        );
        assert_eq!(rep.decision, PolicyDecision::NeedContext);
        assert!(rep
            .reason_codes
            .contains(&"POLICY_CONTEXT_INVALID_SNAPSHOT".into()));
    }
}
