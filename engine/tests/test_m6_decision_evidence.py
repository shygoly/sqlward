"""M6 replayable decision evidence acceptance tests (``decision-receipt/v1``).

Coverage:
* the receipt references the existing ParseEvidence envelope instead of duplicating it;
* canonical deterministic decision digest is stable across issue time/nonce while the
  signature still binds time, nonce and key id;
* tampered decision / referenced evidence / versions / signature / timestamp rejected;
* wrong tenant, wrong key, unknown key and substituted key id rejected;
* key rotation: retired keys verify history but never issue;
* replay requires the authorized original request/policy/principal/target and is
  ``NOT_REPLAYABLE`` (never invented) when any of them is missing;
* replay mismatch (request, evidence, policy, decision, graph) rejected with reasons;
* frozen replay case table with 100% expected decisions and digests;
* no raw SQL, catalog identifiers or key material in receipts or CLI output;
* additive CLI ``receipt issue|verify|replay``; legacy parse/bind/policy unchanged.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from lineage_agent import (
    BindingReportRequest,
    DecisionReceipt,
    ExecutionLimits,
    ParseColumnRequest,
    ParseColumnResponse,
    ParseEvidence,
    PolicyDecisionReport,
    PolicyEvaluationRequest,
    PolicySnapshot,
    ReceiptKey,
    ReceiptKeyRegistry,
    ReceiptSubject,
    TrustedPrincipal,
    TrustedRelation,
    build_binding_report,
    build_contract_metadata,
    compute_decision_digest,
    compute_graph_digest,
    compute_parse_evidence_digest,
    compute_request_digest,
    describe_receipt_contract,
    evaluate_policy,
    issue_decision_receipt,
    parse_column_lineage,
    replay_decision_receipt,
    verify_decision_receipt,
)
from lineage_agent.receipt import (
    DECISION_DIGEST_VERSION,
    DECISION_IR_VERSION,
    RECEIPT_CONTRACT_VERSION,
    RECEIPT_REASON_CODES,
    ReceiptError,
)

ENGINE_ROOT = Path(__file__).resolve().parents[1]
ISSUED_AT = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
KEY_SECRET = "local-integrity-key-material-0001"
ROTATED_SECRET = "local-integrity-key-material-0002"
OTHER_SECRET = "untrusted-key-material-0000000003"

ANALYST = TrustedPrincipal(principalId="alice", tenantId="tenant-a", roles=["analyst"])
TENANT = "tenant-a"
TARGET = "warehouse"


# --------------------------------------------------------------------------------------
# Trusted inputs and helpers
# --------------------------------------------------------------------------------------


def _relations() -> dict[str, TrustedRelation]:
    return {
        "ods.orders": TrustedRelation(kind="table", sensitivityLabels=[]),
        "ods.restricted": TrustedRelation(kind="table", sensitivityLabels=["restricted"]),
        "ods.unlabeled": TrustedRelation(kind="table", sensitivityLabels=None),
    }


def read_only_policy(**overrides: object) -> PolicySnapshot:
    base: dict[str, object] = {
        "policyId": "m6-receipt-read-only",
        "policyVersion": "1.0.0",
        "profile": "read-only",
        "relations": _relations(),
    }
    base.update(overrides)
    return PolicySnapshot.model_validate(base)


def label_policy(**overrides: object) -> PolicySnapshot:
    base: dict[str, object] = {
        "policyId": "m6-receipt-label",
        "policyVersion": "1.0.0",
        "profile": "read-only",
        "allowMultipleStatements": True,
        "deniedLabels": ["restricted"],
        "relations": _relations(),
    }
    base.update(overrides)
    return PolicySnapshot.model_validate(base)


def analysis_policy(**overrides: object) -> PolicySnapshot:
    base: dict[str, object] = {
        "policyId": "m6-receipt-analysis",
        "policyVersion": "1.0.0",
        "profile": "analysis",
        "allowWriteStatements": True,
        "allowMultipleStatements": True,
        "allowUnknownRelations": True,
        "relations": _relations(),
    }
    base.update(overrides)
    return PolicySnapshot.model_validate(base)


def registry(*keys: tuple[str, str, str]) -> ReceiptKeyRegistry:
    return ReceiptKeyRegistry(
        keys=[ReceiptKey(keyId=key_id, secret=secret, state=state) for key_id, secret, state in keys]
    )


def primary_keys() -> ReceiptKeyRegistry:
    return registry(("local-1", KEY_SECRET, "active"))


def request(
    sql: str = "SELECT t.id FROM ods.orders t WHERE t.status = 'PAID'",
    *,
    dialect: str = "postgres",
    default_schema: str | None = None,
) -> ParseColumnRequest:
    return ParseColumnRequest(dialect=dialect, sql=sql, defaultSchema=default_schema)


def issue(
    *,
    sql: str = "SELECT t.id FROM ods.orders t WHERE t.status = 'PAID'",
    policy: PolicySnapshot | None = None,
    principal: TrustedPrincipal = ANALYST,
    tenant: str = TENANT,
    target: str = TARGET,
    keys: ReceiptKeyRegistry | None = None,
    key_id: str = "local-1",
    issued_at: datetime = ISSUED_AT,
    nonce: str = "nonce-0000000001",
    dialect: str = "postgres",
    default_schema: str | None = None,
    limits: ExecutionLimits | None = None,
) -> DecisionReceipt:
    return issue_decision_receipt(
        request(sql, dialect=dialect, default_schema=default_schema),
        policy or read_only_policy(),
        principal,
        tenant=tenant,
        target=target,
        keys=keys or primary_keys(),
        key_id=key_id,
        issued_at=issued_at,
        nonce=nonce,
        limits=limits,
    )


def verify(receipt: DecisionReceipt, *, tenant: str = TENANT, keys: ReceiptKeyRegistry | None = None):
    return verify_decision_receipt(receipt, keys=keys or primary_keys(), authorized_tenant=tenant)


def replay(
    receipt: DecisionReceipt,
    *,
    keys: ReceiptKeyRegistry | None = None,
    tenant: str = TENANT,
    target: str | None = TARGET,
    parse_request: ParseColumnRequest | None = None,
    snapshot: PolicySnapshot | None = None,
    principal: TrustedPrincipal | None = ANALYST,
):
    return replay_decision_receipt(
        receipt,
        keys=keys or primary_keys(),
        tenant=tenant,
        target=target,
        request=parse_request if parse_request is not None else request(),
        snapshot=snapshot or read_only_policy(),
        principal=principal,
    )


def _assert_codes(result, *expected: str) -> None:
    for code in expected:
        assert code in result.reasonCodes, (code, result.reasonCodes)


# --------------------------------------------------------------------------------------
# Contract: references ParseEvidence instead of duplicating it
# --------------------------------------------------------------------------------------


def test_receipt_references_existing_parse_evidence_envelope() -> None:
    receipt = issue()

    assert receipt.contractVersion == RECEIPT_CONTRACT_VERSION
    assert receipt.decisionDigestVersion == DECISION_DIGEST_VERSION
    assert receipt.versions.ir == DECISION_IR_VERSION
    assert isinstance(receipt.parseEvidence, ParseEvidence)
    assert receipt.parseEvidence.evidenceVersion == "1.2"
    assert receipt.parseEvidenceSha256 == compute_parse_evidence_digest(receipt.parseEvidence)
    assert receipt.requestDigest == compute_request_digest(receipt.parseEvidence)

    # The referenced envelope is the real accepted evidence, not a re-declaration.
    fresh = parse_column_lineage(request())
    assert receipt.parseEvidence == fresh.evidence
    assert receipt.graphDigest == compute_graph_digest(fresh)

    # No duplicated evidence fields at the receipt top level.
    top_level = set(DecisionReceipt.model_fields)
    assert not top_level & {
        "inputSha256",
        "schemaSha256",
        "contextSha256",
        "effectiveLimits",
        "effectiveLimitsSha256",
        "parserVersion",
        "sqlglotVersion",
        "dependencyLockDigest",
        "buildSourceIdentity",
    }
    # Versions are read from the evidence, so they cannot disagree with it.
    assert receipt.versions.parser == receipt.parseEvidence.parserVersion
    assert receipt.versions.evidence == receipt.parseEvidence.evidenceVersion
    assert receipt.versions.schemaSha256 == receipt.parseEvidence.schemaSha256
    assert receipt.versions.policy == "policy-decision/v1"


def test_receipt_contract_discovery_records_local_hmac_only() -> None:
    contract = describe_receipt_contract()
    assert contract["contractVersion"] == RECEIPT_CONTRACT_VERSION
    assert contract["signature"]["algorithm"] == "HMAC-SHA256"
    assert contract["signature"]["assurance"] == "local-integrity-evidence"
    assert contract["signature"]["productionSigning"] == "not-implemented"
    assert "Ed25519/PKI" in contract["signature"]["note"]
    assert contract["referencedEvidence"]["evidenceVersion"] == "1.2"

    assurance = issue().assurance
    assert assurance.integrity == "HMAC-SHA256"
    assert assurance.scope == "local-integrity-evidence"
    assert assurance.productionSigning == "not-implemented"


def test_decision_digest_excludes_time_and_nonce_but_signature_binds_them() -> None:
    first = issue(issued_at=ISSUED_AT, nonce="nonce-0000000001")
    second = issue(issued_at=ISSUED_AT + timedelta(hours=5), nonce="nonce-0000000002")

    assert first.decisionDigest == second.decisionDigest
    assert first.decisionDigest == compute_decision_digest(first)
    assert first.requestDigest == second.requestDigest
    assert first.graphDigest == second.graphDigest
    assert first.decision == second.decision == "ALLOW"
    assert first.signature.value != second.signature.value

    # Re-signing the same digest at the same instant is byte-for-byte deterministic.
    repeat = issue(issued_at=ISSUED_AT, nonce="nonce-0000000001")
    assert repeat.signature.value == first.signature.value
    assert repeat.decisionDigest == first.decisionDigest

    # The timestamp is outside the decision digest but inside the signature.
    shifted = first.model_copy(update={"issuedAt": ISSUED_AT + timedelta(seconds=1)})
    shifted_verification = verify(shifted)
    assert shifted_verification.contentDigest == "MATCH"
    assert shifted_verification.signature == "REJECTED"
    assert shifted_verification.status == "REJECTED"
    _assert_codes(shifted_verification, "RECEIPT_SIGNATURE_INVALID")


# --------------------------------------------------------------------------------------
# Tamper rejection
# --------------------------------------------------------------------------------------


def test_tampered_decision_is_rejected_with_reason() -> None:
    receipt = issue(sql="INSERT INTO dws.daily (a) SELECT id FROM ods.orders")
    assert receipt.decision == "DENY"

    tampered = receipt.model_copy(update={"decision": "ALLOW"})
    result = verify(tampered)

    assert result.status == "REJECTED"
    assert result.signature == "REJECTED"
    assert result.contentDigest == "MISMATCH"
    _assert_codes(result, "RECEIPT_CONTENT_DIGEST_MISMATCH", "RECEIPT_SIGNATURE_INVALID")


def test_tampered_decision_context_and_versions_are_rejected() -> None:
    receipt = issue()

    evidence = receipt.parseEvidence.model_copy(update={"schemaSha256": "a" * 64})
    tampered_evidence = receipt.model_copy(update={"parseEvidence": evidence})
    evidence_result = verify(tampered_evidence)
    assert evidence_result.status == "REJECTED"
    assert evidence_result.evidenceDigest == "MISMATCH"
    _assert_codes(
        evidence_result,
        "RECEIPT_EVIDENCE_DIGEST_MISMATCH",
        "RECEIPT_CONTENT_DIGEST_MISMATCH",
        "RECEIPT_SIGNATURE_INVALID",
    )

    versions = receipt.versions.model_copy(update={"schemaSha256": "b" * 64})
    tampered_versions = receipt.model_copy(update={"versions": versions})
    versions_result = verify(tampered_versions)
    assert versions_result.status == "REJECTED"
    _assert_codes(
        versions_result,
        "RECEIPT_CONTENT_DIGEST_MISMATCH",
        "RECEIPT_REFERENCE_MISMATCH",
        "RECEIPT_SIGNATURE_INVALID",
    )

    graph = receipt.model_copy(update={"graphDigest": "c" * 64})
    graph_result = verify(graph)
    assert graph_result.status == "REJECTED"
    _assert_codes(graph_result, "RECEIPT_CONTENT_DIGEST_MISMATCH")


def test_tampered_signature_is_rejected() -> None:
    receipt = issue()
    flipped = ("f" if receipt.signature.value[0] != "f" else "0") + receipt.signature.value[1:]
    tampered = receipt.model_copy(
        update={"signature": receipt.signature.model_copy(update={"value": flipped})}
    )

    result = verify(tampered)
    assert result.status == "REJECTED"
    assert result.signature == "REJECTED"
    assert result.contentDigest == "MATCH"
    _assert_codes(result, "RECEIPT_SIGNATURE_INVALID")


def test_unsupported_contract_version_is_rejected() -> None:
    receipt = issue()
    older = receipt.model_copy(update={"contractVersion": "decision-receipt/v0"})
    result = verify(older)
    assert result.status == "REJECTED"
    assert result.signature == "REJECTED"
    _assert_codes(result, "RECEIPT_CONTRACT_UNSUPPORTED")


# --------------------------------------------------------------------------------------
# Tenant / key identity
# --------------------------------------------------------------------------------------


def test_wrong_tenant_is_rejected() -> None:
    receipt = issue()
    result = verify(receipt, tenant="tenant-b")
    assert result.status == "REJECTED"
    # The signature is still intact: the tenant binding is checked separately.
    assert result.signature == "VERIFIED"
    assert result.contentDigest == "MATCH"
    _assert_codes(result, "RECEIPT_TENANT_MISMATCH")

    with pytest.raises(ValidationError):
        ReceiptSubject(
            tenant="tenant-b",
            target=TARGET,
            principal=ANALYST,  # principal is bound to tenant-a
        )


def test_wrong_key_and_unknown_key_are_rejected() -> None:
    receipt = issue()

    wrong_material = registry(("local-1", OTHER_SECRET, "active"))
    wrong = verify(receipt, keys=wrong_material)
    assert wrong.status == "REJECTED"
    assert wrong.signature == "REJECTED"
    _assert_codes(wrong, "RECEIPT_SIGNATURE_INVALID")

    untrusted = registry(("attacker-key", OTHER_SECRET, "active"))
    unknown = verify(receipt, keys=untrusted)
    assert unknown.status == "REJECTED"
    assert unknown.signature == "UNKNOWN_KEY"
    _assert_codes(unknown, "RECEIPT_KEY_UNKNOWN")

    # Substituting the key id for another trusted key is rejected.
    substituted = receipt.model_copy(
        update={"signature": receipt.signature.model_copy(update={"keyId": "attacker-key"})}
    )
    both_keys = registry(
        ("local-1", KEY_SECRET, "active"),
        ("attacker-key", OTHER_SECRET, "active"),
    )
    result = verify(substituted, keys=both_keys)
    assert result.status == "REJECTED"
    assert result.signature == "REJECTED"
    _assert_codes(result, "RECEIPT_SIGNATURE_INVALID")


def test_key_rotation_accepts_only_trusted_keys() -> None:
    rotated = registry(
        ("local-1", KEY_SECRET, "retired"),
        ("local-2", ROTATED_SECRET, "active"),
    )
    original = issue(keys=registry(("local-1", KEY_SECRET, "active")))

    # A retired key still verifies historical receipts.
    assert verify(original, keys=rotated).status == "VERIFIED"

    # It must never issue a new receipt.
    with pytest.raises(ReceiptError) as error:
        issue(keys=rotated, key_id="local-1")
    assert error.value.code == "RECEIPT_KEY_NOT_ACTIVE"

    # The rotated-in key issues and verifies.
    current = issue(keys=rotated, key_id="local-2")
    assert current.signature.keyId == "local-2"
    assert verify(current, keys=rotated).status == "VERIFIED"

    # The pre-rotation registry cannot verify the post-rotation receipt.
    assert verify(current).signature == "UNKNOWN_KEY"

    # Duplicate key ids are rejected outright.
    with pytest.raises(ValidationError):
        registry(("local-1", KEY_SECRET, "active"), ("local-1", ROTATED_SECRET, "active"))

    # Short key material is rejected.
    with pytest.raises(ValidationError):
        registry(("local-1", "short", "active"))


# --------------------------------------------------------------------------------------
# Replay: authorized inputs only
# --------------------------------------------------------------------------------------


def test_replay_matches_from_authorized_original_inputs() -> None:
    receipt = issue()
    result = replay(receipt)

    assert result.status == "REPLAY_MATCH"
    assert result.signature == "VERIFIED"
    assert result.decision == "ALLOW"
    assert result.decisionDigest == receipt.decisionDigest
    assert result.receiptDecisionDigest == receipt.decisionDigest
    _assert_codes(result, "RECEIPT_REPLAY_MATCH")


@pytest.mark.parametrize(
    "missing",
    ["request", "snapshot", "principal", "target"],
)
def test_missing_authorized_input_is_not_replayable(missing: str) -> None:
    receipt = issue()
    kwargs: dict[str, object] = {
        "request": request(),
        "snapshot": read_only_policy(),
        "principal": ANALYST,
        "target": TARGET,
    }
    kwargs[missing] = None

    result = replay_decision_receipt(
        receipt,
        keys=primary_keys(),
        tenant=TENANT,
        target=kwargs["target"],  # type: ignore[arg-type]
        request=kwargs["request"],  # type: ignore[arg-type]
        snapshot=kwargs["snapshot"],  # type: ignore[arg-type]
        principal=kwargs["principal"],  # type: ignore[arg-type]
    )

    assert result.status == "NOT_REPLAYABLE"
    assert result.signature == "VERIFIED"
    assert result.decisionDigest is None
    _assert_codes(result, "RECEIPT_NOT_REPLAYABLE")


def test_replay_rejects_tampered_receipt_before_replaying() -> None:
    receipt = issue()
    tampered = receipt.model_copy(update={"decision": "DENY"})
    result = replay(tampered)
    assert result.status == "REJECTED"
    assert result.decision is None
    _assert_codes(result, "RECEIPT_CONTENT_DIGEST_MISMATCH")


def test_replay_rejects_request_evidence_and_graph_mismatch() -> None:
    receipt = issue()
    other_sql = request("SELECT t.id FROM ods.orders t WHERE t.status = 'OPEN'")
    result = replay(receipt, parse_request=other_sql)

    assert result.status == "REJECTED"
    _assert_codes(
        result,
        "RECEIPT_REPLAY_REQUEST_MISMATCH",
        "RECEIPT_REPLAY_EVIDENCE_MISMATCH",
        "RECEIPT_REPLAY_GRAPH_MISMATCH",
        "RECEIPT_REPLAY_MISMATCH",
    )


def test_replay_rejects_policy_decision_and_principal_mismatch() -> None:
    receipt = issue()
    rotated_policy = read_only_policy(policyVersion="1.0.1")
    policy_result = replay(receipt, snapshot=rotated_policy)
    assert policy_result.status == "REJECTED"
    _assert_codes(policy_result, "RECEIPT_REPLAY_POLICY_MISMATCH")

    other_principal = TrustedPrincipal(principalId="alice", tenantId=TENANT, roles=["viewer"])
    principal_result = replay(receipt, principal=other_principal)
    assert principal_result.status == "REJECTED"
    _assert_codes(principal_result, "RECEIPT_PRINCIPAL_MISMATCH")

    wrong_target = replay(receipt, target="other-warehouse")
    assert wrong_target.status == "REJECTED"
    _assert_codes(wrong_target, "RECEIPT_TARGET_MISMATCH")


def test_replay_rejects_changed_decision_semantics() -> None:
    receipt = issue()
    label = label_policy()
    # Same statement, but the policy now denies a label => the decision changes.
    denial = issue(
        sql="SELECT id FROM ods.restricted",
        policy=label,
        nonce="nonce-0000000009",
    )
    assert denial.decision == "DENY"
    result = replay(denial, snapshot=label_policy(deniedLabels=[]), parse_request=request("SELECT id FROM ods.restricted"))
    assert result.status == "REJECTED"
    _assert_codes(result, "RECEIPT_REPLAY_POLICY_MISMATCH", "RECEIPT_REPLAY_DECISION_MISMATCH")


# --------------------------------------------------------------------------------------
# Frozen replay cases (expected decisions are frozen, not adjusted to output)
# --------------------------------------------------------------------------------------

POLICY_READ_ONLY = read_only_policy()
POLICY_LABEL = label_policy()
POLICY_ANALYSIS = analysis_policy()

# (name, sql, default_schema, policy, expected decision, expected reason code)
FROZEN_REPLAY_CASES: tuple[tuple[str, str, str | None, PolicySnapshot, str, str], ...] = (
    (
        "allow_read",
        "SELECT t.id FROM ods.orders t WHERE t.status = 'PAID'",
        None,
        POLICY_READ_ONLY,
        "ALLOW",
        "POLICY_ALLOWED_READ",
    ),
    (
        "allow_quoted_identity",
        'SELECT "t"."id" FROM ods.orders "t"',
        None,
        POLICY_READ_ONLY,
        "ALLOW",
        "POLICY_ALLOWED_READ",
    ),
    (
        "allow_default_schema",
        "SELECT id FROM orders",
        "ods",
        POLICY_READ_ONLY,
        "ALLOW",
        "POLICY_ALLOWED_READ",
    ),
    (
        "allow_known_empty_labels",
        "SELECT id FROM ods.orders",
        None,
        POLICY_LABEL,
        "ALLOW",
        "POLICY_ALLOWED_READ",
    ),
    (
        "deny_restricted_label",
        "SELECT id FROM ods.restricted",
        None,
        POLICY_LABEL,
        "DENY",
        "POLICY_DENIED_SENSITIVITY_LABEL",
    ),
    (
        "need_context_unknown_labels",
        "SELECT id FROM ods.unlabeled",
        None,
        POLICY_LABEL,
        "NEED_CONTEXT",
        "POLICY_CONTEXT_MISSING_LABELS",
    ),
    (
        "deny_unknown_relation",
        "SELECT id FROM ods.unknown",
        None,
        POLICY_READ_ONLY,
        "DENY",
        "POLICY_DENIED_UNRESOLVED_RELATION",
    ),
    (
        "deny_write_statement",
        "INSERT INTO dws.daily (a) SELECT id FROM ods.orders",
        None,
        POLICY_READ_ONLY,
        "DENY",
        "POLICY_DENIED_WRITE_STATEMENT",
    ),
    (
        "deny_side_effect",
        "DROP TABLE ods.orders",
        None,
        POLICY_READ_ONLY,
        "DENY",
        "POLICY_DENIED_SIDE_EFFECT",
    ),
    (
        "deny_unresolved_function",
        "SELECT mystery_fn(id) FROM ods.orders",
        None,
        POLICY_READ_ONLY,
        "DENY",
        "POLICY_DENIED_UNRESOLVED_FUNCTION",
    ),
    (
        "deny_dynamic_sql",
        "SELECT * FROM ${table}",
        None,
        POLICY_READ_ONLY,
        "DENY",
        "POLICY_DENIED_DYNAMIC_SQL",
    ),
    (
        "deny_multi_statement",
        "SELECT id FROM ods.orders; SELECT id FROM ods.orders",
        None,
        POLICY_READ_ONLY,
        "DENY",
        "POLICY_DENIED_MULTI_STATEMENT",
    ),
    (
        "allow_analysis_write",
        "INSERT INTO dws.daily (a) SELECT id FROM ods.orders",
        None,
        POLICY_ANALYSIS,
        "ALLOW",
        "POLICY_ALLOWED_ANALYSIS_WRITE",
    ),
    (
        "allow_no_lineage_boundary",
        "SELECT 1",
        None,
        POLICY_READ_ONLY,
        "ALLOW",
        "POLICY_ALLOWED_READ",
    ),
)


def test_all_complete_frozen_replay_cases_match() -> None:
    matched = 0
    for name, sql, default_schema, policy, expected_decision, expected_reason in FROZEN_REPLAY_CASES:
        receipt = issue(sql=sql, policy=policy, default_schema=default_schema, nonce=f"nonce-{name}"[:128])
        assert receipt.decision == expected_decision, name
        assert expected_reason in receipt.reasonCodes, (name, receipt.reasonCodes)

        verification = verify(receipt)
        assert verification.status == "VERIFIED", name

        result = replay(
            receipt,
            snapshot=policy,
            parse_request=request(sql, default_schema=default_schema),
        )
        assert result.status == "REPLAY_MATCH", (name, result.reasonCodes)
        assert result.decision == expected_decision, name
        assert result.decisionDigest == receipt.decisionDigest, name
        matched += 1

    assert len(FROZEN_REPLAY_CASES) == 14
    assert matched / len(FROZEN_REPLAY_CASES) == 1.0


# --------------------------------------------------------------------------------------
# Sensitive data
# --------------------------------------------------------------------------------------


def test_receipt_and_cli_output_contain_no_raw_sql_identifiers_or_key_material() -> None:
    sql = "SELECT t.id, t.status FROM ods.orders t WHERE t.status = 'PAID'"
    receipt = issue(sql=sql)
    payload = receipt.model_dump(mode="json")
    rendered = json.dumps(payload, sort_keys=True)

    # "SELECT" is the static operation vocabulary, never the submitted SQL text.
    for forbidden in (sql, "FROM ods", "ods.orders", "'PAID'", "t.status", KEY_SECRET):
        assert forbidden not in rendered, forbidden
    # Digests are explicitly not anonymization; the receipt must say so.
    assert "not anonymization" in payload["assurance"]["note"]

    issued = _run_cli(
        "receipt",
        "issue",
        "--dialect",
        "postgres",
        "--sql",
        sql,
        "--policy-json",
        json.dumps(POLICY_READ_ONLY.model_dump(mode="json")),
        "--principal-json",
        json.dumps(ANALYST.model_dump(mode="json")),
        "--tenant",
        TENANT,
        "--target",
        TARGET,
        "--keys-json",
        json.dumps({"keys": [{"keyId": "local-1", "secret": KEY_SECRET, "state": "active"}]}),
        "--key-id",
        "local-1",
    )
    assert issued.returncode == 0, issued.stderr
    combined = issued.stdout + issued.stderr
    for forbidden in (sql, "FROM ods", "ods.orders", "'PAID'", KEY_SECRET):
        assert forbidden not in combined, forbidden
    assert json.loads(issued.stdout)["decision"] == "ALLOW"

    rejected = _run_cli(
        "receipt",
        "issue",
        "--dialect",
        "postgres",
        "--sql",
        sql,
        "--policy-json",
        json.dumps(POLICY_READ_ONLY.model_dump(mode="json")),
        "--principal-json",
        json.dumps(ANALYST.model_dump(mode="json")),
        "--tenant",
        TENANT,
        "--target",
        TARGET,
        "--keys-json",
        json.dumps({"keys": [{"keyId": "local-1", "secret": "short", "state": "active"}]}),
        "--key-id",
        "local-1",
    )
    assert rejected.returncode == 1
    assert KEY_SECRET not in rejected.stdout + rejected.stderr
    assert "short" not in rejected.stdout + rejected.stderr
    assert json.loads(rejected.stderr)["code"] == "VALIDATION_ERROR"


# --------------------------------------------------------------------------------------
# Additive CLI
# --------------------------------------------------------------------------------------


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "lineage_agent", *args],
        cwd=ENGINE_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_receipt_issue_verify_replay_round_trip(tmp_path: Path) -> None:
    receipt = issue()
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(receipt.model_dump(mode="json")), encoding="utf-8")
    keys_json = json.dumps({"keys": [{"keyId": "local-1", "secret": KEY_SECRET, "state": "active"}]})
    policy_json = json.dumps(POLICY_READ_ONLY.model_dump(mode="json"))
    principal_json = json.dumps(ANALYST.model_dump(mode="json"))

    verified = _run_cli(
        "receipt", "verify", "--receipt-json", str(receipt_path), "--tenant", TENANT,
        "--keys-json", keys_json,
    )
    assert verified.returncode == 0, verified.stderr
    assert json.loads(verified.stdout)["status"] == "VERIFIED"

    replayed = _run_cli(
        "receipt", "replay",
        "--receipt-json", str(receipt_path),
        "--dialect", "postgres",
        "--sql", "SELECT t.id FROM ods.orders t WHERE t.status = 'PAID'",
        "--policy-json", policy_json,
        "--principal-json", principal_json,
        "--tenant", TENANT,
        "--target", TARGET,
        "--keys-json", keys_json,
    )
    assert replayed.returncode == 0, replayed.stderr
    body = json.loads(replayed.stdout)
    assert body["status"] == "REPLAY_MATCH"
    assert body["decisionDigest"] == receipt.decisionDigest

    # Wrong tenant: cryptographic verification survives but the binding is rejected.
    wrong_tenant = _run_cli(
        "receipt", "verify", "--receipt-json", str(receipt_path), "--tenant", "tenant-b",
        "--keys-json", keys_json,
    )
    assert wrong_tenant.returncode == 1
    assert "RECEIPT_TENANT_MISMATCH" in json.loads(wrong_tenant.stdout)["reasonCodes"]

    # A different authorized principal is rejected before replay.
    other_principal = _run_cli(
        "receipt", "replay",
        "--receipt-json", str(receipt_path),
        "--dialect", "postgres",
        "--sql", "SELECT t.id FROM ods.orders t WHERE t.status = 'PAID'",
        "--policy-json", policy_json,
        "--principal-json", json.dumps({"principalId": "bob", "tenantId": TENANT}),
        "--tenant", TENANT,
        "--target", TARGET,
        "--keys-json", keys_json,
    )
    assert other_principal.returncode == 1
    assert "RECEIPT_PRINCIPAL_MISMATCH" in json.loads(other_principal.stdout)["reasonCodes"]


def test_cli_verify_reports_not_replayable_only_when_inputs_missing() -> None:
    receipt = issue()
    payload = json.dumps(receipt.model_dump(mode="json"))
    keys_json = json.dumps({"keys": [{"keyId": "local-1", "secret": KEY_SECRET, "state": "active"}]})

    # Tampered receipt: rejected (not NOT_REPLAYABLE).
    tampered = json.loads(payload)
    tampered["decision"] = "DENY"
    result = _run_cli(
        "receipt", "verify", "--receipt-json", json.dumps(tampered), "--tenant", TENANT,
        "--keys-json", keys_json,
    )
    assert result.returncode == 1
    assert json.loads(result.stdout)["status"] == "REJECTED"


# --------------------------------------------------------------------------------------
# Offline/module hygiene and legacy contracts
# --------------------------------------------------------------------------------------


def test_receipt_module_only_imports_offline_stdlib_and_package_modules() -> None:
    source = (ENGINE_ROOT / "lineage_agent" / "receipt.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    allowed = {"__future__", "hashlib", "hmac", "json", "secrets", "datetime", "typing", "pydantic"}
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= allowed, imported - allowed
    for banned in ("logging", "socket", "subprocess", "urllib", "requests", "sqlite3", "psycopg", "sqlalchemy"):
        assert banned not in imported


def test_every_receipt_reason_code_is_registered() -> None:
    assert set(RECEIPT_REASON_CODES) == {
        "RECEIPT_VERIFIED",
        "RECEIPT_SIGNATURE_INVALID",
        "RECEIPT_KEY_UNKNOWN",
        "RECEIPT_KEY_NOT_ACTIVE",
        "RECEIPT_TENANT_MISMATCH",
        "RECEIPT_TARGET_MISMATCH",
        "RECEIPT_PRINCIPAL_MISMATCH",
        "RECEIPT_CONTRACT_UNSUPPORTED",
        "RECEIPT_CONTENT_DIGEST_MISMATCH",
        "RECEIPT_EVIDENCE_DIGEST_MISMATCH",
        "RECEIPT_REFERENCE_MISMATCH",
        "RECEIPT_EVIDENCE_UNAVAILABLE",
        "RECEIPT_ISSUE_FAILED",
        "RECEIPT_NOT_REPLAYABLE",
        "RECEIPT_REPLAY_MATCH",
        "RECEIPT_REPLAY_MISMATCH",
        "RECEIPT_REPLAY_REQUEST_MISMATCH",
        "RECEIPT_REPLAY_EVIDENCE_MISMATCH",
        "RECEIPT_REPLAY_POLICY_MISMATCH",
        "RECEIPT_REPLAY_DECISION_MISMATCH",
        "RECEIPT_REPLAY_GRAPH_MISMATCH",
    }
    assert all(message and "\n" not in message for message in RECEIPT_REASON_CODES.values())


def test_legacy_parse_bind_and_policy_contracts_are_unchanged() -> None:
    assert set(ParseColumnResponse.model_fields) == {
        "status",
        "sqlHash",
        "statements",
        "diagnostics",
        "evidence",
    }
    assert set(ParseEvidence.model_fields) == {
        "evidenceVersion",
        "contractVersion",
        "parserVersion",
        "sqlglotVersion",
        "dependencyLockDigest",
        "buildSourceIdentity",
        "dialect",
        "identifierPolicy",
        "dialectContext",
        "profile",
        "defaultSchemaState",
        "defaultSchemaSha256",
        "catalogSchemaState",
        "schemaSha256",
        "inputSha256",
        "effectiveLimits",
        "effectiveLimitsSha256",
        "contextSha256",
        "statementCount",
        "diagnosticCodes",
        "runtimeEnvironment",
    }

    sql = "INSERT INTO dws.t (a) SELECT x FROM ods.s"
    parsed = parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=sql))
    assert parsed.status == "OK"
    assert parsed.statements[0].targetTable == "dws.t"
    assert parsed.evidence is not None and parsed.evidence.evidenceVersion == "1.2"

    bound = build_binding_report(
        BindingReportRequest(dialect="postgres", sql="SELECT t.id FROM ods.t t")
    )
    assert bound.status != "ERROR"
    assert bound.contractVersion == "binding-report/v1"

    decision = evaluate_policy(
        PolicyEvaluationRequest(dialect="postgres", sql=sql),
        read_only_policy(),
        principal=ANALYST,
    )
    assert isinstance(decision, PolicyDecisionReport)
    assert decision.decision == "DENY"
    assert build_contract_metadata().evidenceVersion == "1.2"
