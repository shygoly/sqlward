"""M6 AST security policy engine acceptance tests (``policy-decision/v1``).

Coverage:
* frozen supported/adversarial fixture set with 100% expected decisions;
* quoted/case/comment/schema-qualified semantic equivalence;
* unknown function/view and missing sensitivity labels cannot ALLOW;
* write/DDL/mixed statements denied in the read-only profile;
* unsupported AST, side effects, multi-statement scripts and dynamic SQL fail closed;
* deny precedence over need-context over allow;
* trusted snapshot/principal inputs, untrusted request assertions rejected;
* decision kept separate from parse status and from binding-report states;
* additive CLI without changing the legacy parse contract.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from pydantic import ValidationError

from lineage_agent import (
    BINDING_REPORT_VERSION,
    BindingReportRequest,
    ExecutionLimits,
    ParseColumnRequest,
    PolicyEvaluationRequest,
    PolicySnapshot,
    TrustedPrincipal,
    TrustedRelation,
    build_binding_report,
    build_contract_metadata,
    describe_policy_contract,
    evaluate_policy,
    parse_column_lineage,
)
from lineage_agent.policy import (
    BUILTIN_SAFE_FUNCTIONS,
    POLICY_CONTRACT_VERSION,
    POLICY_FUNCTION_REGISTRY_VERSION,
    POLICY_REASON_CODES,
    POLICY_REASON_VERSION,
    SIDE_EFFECT_FUNCTIONS,
)

ENGINE_ROOT = Path(__file__).resolve().parents[1]

ANALYST = TrustedPrincipal(principalId="alice", tenantId="tenant-a", roles=["analyst"])
VIEWER = TrustedPrincipal(principalId="bob", tenantId="tenant-a", roles=["viewer"])


# --------------------------------------------------------------------------------------
# Trusted inputs and helpers
# --------------------------------------------------------------------------------------


def _relations() -> dict[str, TrustedRelation]:
    return {
        "ods.orders": TrustedRelation(kind="table", sensitivityLabels=["internal"]),
        "ods.public": TrustedRelation(kind="table", sensitivityLabels=[]),
        "ods.unlabeled": TrustedRelation(kind="table", sensitivityLabels=None),
        "ods.restricted": TrustedRelation(kind="table", sensitivityLabels=["restricted"]),
        "dws.daily": TrustedRelation(kind="view", sensitivityLabels=["internal"]),
    }


def read_only_policy(**overrides: object) -> PolicySnapshot:
    base: dict[str, object] = {
        "policyId": "m6-read-only",
        "policyVersion": "1.0.0",
        "profile": "read-only",
        "relations": _relations(),
    }
    base.update(overrides)
    return PolicySnapshot.model_validate(base)


def label_policy(**overrides: object) -> PolicySnapshot:
    base: dict[str, object] = {
        "policyId": "m6-label-gate",
        "policyVersion": "2.0.0",
        "profile": "read-only",
        "allowMultipleStatements": True,
        "deniedLabels": ["restricted"],
        "relations": _relations(),
    }
    base.update(overrides)
    return PolicySnapshot.model_validate(base)


def analysis_policy(**overrides: object) -> PolicySnapshot:
    base: dict[str, object] = {
        "policyId": "m6-analysis",
        "policyVersion": "1.0.0",
        "profile": "analysis",
        "allowWriteStatements": True,
        "allowMultipleStatements": True,
        "allowUnknownRelations": True,
    }
    base.update(overrides)
    return PolicySnapshot.model_validate(base)


def evaluate(
    sql: str,
    snapshot: PolicySnapshot | None = None,
    *,
    dialect: str = "postgres",
    principal: TrustedPrincipal | None = ANALYST,
    default_schema: str | None = None,
    limits: ExecutionLimits | None = None,
    dialect_context: dict[str, object] | None = None,
):
    return evaluate_policy(
        PolicyEvaluationRequest(
            dialect=dialect,
            sql=sql,
            defaultSchema=default_schema,
            dialectContext=dialect_context,  # type: ignore[arg-type]
        ),
        snapshot or read_only_policy(),
        principal=principal,
        limits=limits,
    )


# --------------------------------------------------------------------------------------
# Frozen fixture set (explicit expected results; must stay 100% matched)
# --------------------------------------------------------------------------------------

# (case id, policy factory, SQL, dialect, principal, expected decision, expected reason code,
#  default schema)
FROZEN_CASES: tuple[tuple[str, object, str, str, TrustedPrincipal | None, str, str, str | None], ...] = (
    # --- read-only positives: identity, quoting, comments, CTEs, pure functions ---------
    ("read-qualified", read_only_policy, "SELECT id, status FROM ods.orders", "postgres", ANALYST,
     "ALLOW", "POLICY_ALLOWED_READ", None),
    ("read-case-folded", read_only_policy, "select ID, STATUS from ODS.ORDERS", "postgres", ANALYST,
     "ALLOW", "POLICY_ALLOWED_READ", None),
    ("read-quoted", read_only_policy, 'SELECT "id" FROM "ods"."orders"', "postgres", ANALYST,
     "ALLOW", "POLICY_ALLOWED_READ", None),
    ("read-comments", read_only_policy,
     "SELECT id /* projection */ FROM ods.orders -- trailing comment\nWHERE status = 'PAID'",
     "postgres", ANALYST, "ALLOW", "POLICY_ALLOWED_READ", None),
    ("read-default-schema", read_only_policy, "SELECT id FROM orders", "postgres", ANALYST,
     "ALLOW", "POLICY_ALLOWED_READ", "ods"),
    ("read-join", read_only_policy,
     "SELECT o.id FROM ods.orders o JOIN ods.orders o2 ON o.id = o2.id", "postgres", ANALYST,
     "ALLOW", "POLICY_ALLOWED_READ", None),
    ("read-cte", read_only_policy,
     "WITH recent AS (SELECT id FROM ods.orders) SELECT id FROM recent", "postgres", ANALYST,
     "ALLOW", "POLICY_ALLOWED_READ", None),
    ("read-builtin-functions", read_only_policy,
     "SELECT COUNT(*), LOWER(status), COALESCE(status, 'x') FROM ods.orders", "postgres", ANALYST,
     "ALLOW", "POLICY_ALLOWED_READ", None),
    ("read-trusted-view", read_only_policy, "SELECT total FROM dws.daily", "postgres", ANALYST,
     "ALLOW", "POLICY_ALLOWED_READ", None),
    # --- deny: unresolved function / relation ------------------------------------------
    ("deny-unknown-function", read_only_policy, "SELECT custom_mask(id) FROM ods.orders", "postgres",
     ANALYST, "DENY", "POLICY_DENIED_UNRESOLVED_FUNCTION", None),
    ("deny-unknown-view", read_only_policy, "SELECT id FROM ods.secret_view", "postgres", ANALYST,
     "DENY", "POLICY_DENIED_UNRESOLVED_RELATION", None),
    # --- deny: write / DDL / side effects in read-only profile -------------------------
    ("deny-insert", read_only_policy,
     "INSERT INTO ods.orders (id) SELECT id FROM ods.orders", "postgres", ANALYST,
     "DENY", "POLICY_DENIED_WRITE_STATEMENT", None),
    ("deny-update", read_only_policy, "UPDATE ods.orders SET status = 'PAID'", "postgres", ANALYST,
     "DENY", "POLICY_DENIED_WRITE_STATEMENT", None),
    ("deny-delete", read_only_policy, "DELETE FROM ods.orders", "postgres", ANALYST,
     "DENY", "POLICY_DENIED_WRITE_STATEMENT", None),
    ("deny-merge", read_only_policy,
     "MERGE INTO ods.orders t USING ods.orders s ON t.id = s.id "
     "WHEN MATCHED THEN UPDATE SET status = s.status", "postgres", ANALYST,
     "DENY", "POLICY_DENIED_WRITE_STATEMENT", None),
    ("deny-create-table-as", read_only_policy,
     "CREATE TABLE dws.copy AS SELECT id FROM ods.orders", "postgres", ANALYST,
     "DENY", "POLICY_DENIED_WRITE_STATEMENT", None),
    ("deny-select-into", read_only_policy, "SELECT id INTO dws.copy FROM ods.orders", "postgres",
     ANALYST, "DENY", "POLICY_DENIED_WRITE_STATEMENT", None),
    ("deny-drop", read_only_policy, "DROP TABLE ods.orders", "postgres", ANALYST,
     "DENY", "POLICY_DENIED_SIDE_EFFECT", None),
    ("deny-alter", read_only_policy, "ALTER TABLE ods.orders ADD COLUMN extra INT", "postgres",
     ANALYST, "DENY", "POLICY_DENIED_SIDE_EFFECT", None),
    ("deny-truncate", read_only_policy, "TRUNCATE TABLE ods.orders", "postgres", ANALYST,
     "DENY", "POLICY_DENIED_SIDE_EFFECT", None),
    ("deny-set", read_only_policy, "SET search_path TO public", "postgres", ANALYST,
     "DENY", "POLICY_DENIED_SIDE_EFFECT", None),
    ("deny-call", read_only_policy, "CALL maintenance()", "postgres", ANALYST,
     "DENY", "POLICY_DENIED_SIDE_EFFECT", None),
    ("deny-locking-read", read_only_policy, "SELECT id FROM ods.orders FOR UPDATE", "postgres",
     ANALYST, "DENY", "POLICY_DENIED_SIDE_EFFECT", None),
    ("deny-side-effect-function", read_only_policy, "SELECT pg_sleep(1) FROM ods.orders", "postgres",
     ANALYST, "DENY", "POLICY_DENIED_SIDE_EFFECT", None),
    ("deny-table-function", read_only_policy, "SELECT * FROM read_csv('bucket/objects.csv')",
     "postgres", ANALYST, "DENY", "POLICY_DENIED_UNSUPPORTED_AST", None),
    ("deny-dynamic-template", read_only_policy, "SELECT * FROM {{ target_table }}", "postgres",
     ANALYST, "DENY", "POLICY_DENIED_DYNAMIC_SQL", None),
    ("deny-parse-error", read_only_policy, "SELECT FROM WHERE", "postgres", ANALYST,
     "DENY", "POLICY_DENIED_PARSE_ERROR", None),
    ("deny-unsupported-dialect", read_only_policy, "SELECT id FROM ods.orders", "snowflake",
     ANALYST, "DENY", "POLICY_DENIED_UNSUPPORTED_DIALECT", None),
    # --- deny: script-level rules ------------------------------------------------------
    ("deny-multi-statement", read_only_policy,
     "SELECT id FROM ods.orders; SELECT id FROM ods.orders", "postgres", ANALYST,
     "DENY", "POLICY_DENIED_MULTI_STATEMENT", None),
    ("deny-mixed-statement", read_only_policy,
     "SELECT id FROM ods.orders; DROP TABLE ods.orders", "postgres", ANALYST,
     "DENY", "POLICY_DENIED_MIXED_STATEMENTS", None),
    # --- context: principal, dialect settings ------------------------------------------
    ("context-missing-principal", read_only_policy, "SELECT id FROM ods.orders", "postgres", None,
     "NEED_CONTEXT", "POLICY_CONTEXT_MISSING_PRINCIPAL", None),
    ("context-dialect-setting", read_only_policy,
     "SELECT t.id FROM ods.T t JOIN ods.t u ON t.id = u.id", "mysql", ANALYST,
     "NEED_CONTEXT", "POLICY_CONTEXT_DIALECT_SETTING", None),
    # --- sensitivity labels --------------------------------------------------------------
    ("label-known-empty", label_policy, "SELECT id FROM ods.public", "postgres", ANALYST,
     "ALLOW", "POLICY_ALLOWED_READ", None),
    ("label-denied", label_policy, "SELECT id FROM ods.restricted", "postgres", ANALYST,
     "DENY", "POLICY_DENIED_SENSITIVITY_LABEL", None),
    ("label-missing", label_policy, "SELECT id FROM ods.unlabeled", "postgres", ANALYST,
     "NEED_CONTEXT", "POLICY_CONTEXT_MISSING_LABELS", None),
    # --- precedence ----------------------------------------------------------------------
    ("precedence-allow-and-deny", label_policy,
     "SELECT id FROM ods.public; SELECT id FROM ods.restricted", "postgres", ANALYST,
     "DENY", "POLICY_DENIED_SENSITIVITY_LABEL", None),
    ("precedence-allow-and-context", label_policy,
     "SELECT id FROM ods.public; SELECT id FROM ods.unlabeled", "postgres", ANALYST,
     "NEED_CONTEXT", "POLICY_CONTEXT_MISSING_LABELS", None),
    # --- analysis profile: static write analysis only -------------------------------------
    ("analysis-insert", analysis_policy,
     "INSERT INTO dws.target (id) SELECT id FROM ods.orders", "postgres", ANALYST,
     "ALLOW", "POLICY_ALLOWED_ANALYSIS_WRITE", None),
    ("analysis-create-table-as", analysis_policy,
     "CREATE TABLE dws.target AS SELECT id FROM ods.orders", "postgres", ANALYST,
     "ALLOW", "POLICY_ALLOWED_ANALYSIS_WRITE", None),
    ("analysis-create-view-as", analysis_policy,
     "CREATE VIEW dws.target AS SELECT id FROM ods.orders", "postgres", ANALYST,
     "ALLOW", "POLICY_ALLOWED_ANALYSIS_WRITE", None),
    ("analysis-create-index-denied", analysis_policy,
     "CREATE INDEX idx ON dws.target (id)", "postgres", ANALYST,
     "DENY", "POLICY_DENIED_SIDE_EFFECT", None),
    ("analysis-update-denied", analysis_policy, "UPDATE dws.target SET id = 1", "postgres", ANALYST,
     "DENY", "POLICY_DENIED_UNSUPPORTED_AST", None),
    ("analysis-mixed-script", analysis_policy,
     "SELECT id FROM ods.orders; INSERT INTO dws.target (id) SELECT id FROM ods.orders",
     "postgres", ANALYST, "ALLOW", "POLICY_ALLOWED_ANALYSIS_WRITE", None),
    # --- principal authorization -----------------------------------------------------------
    ("principal-role-denied", lambda: read_only_policy(allowedRoles=["analyst"]),
     "SELECT id FROM ods.orders", "postgres", VIEWER, "DENY", "POLICY_DENIED_PRINCIPAL", None),
    ("principal-role-allowed", lambda: read_only_policy(allowedRoles=["analyst"]),
     "SELECT id FROM ods.orders", "postgres", ANALYST, "ALLOW", "POLICY_ALLOWED_READ", None),
    ("principal-tenant-denied", lambda: read_only_policy(allowedTenants=["tenant-b"]),
     "SELECT id FROM ods.orders", "postgres", ANALYST, "DENY", "POLICY_DENIED_PRINCIPAL", None),
)


def test_frozen_fixture_set_has_100_percent_expected_decisions() -> None:
    assert len(FROZEN_CASES) == 46
    failures: list[tuple[str, str, str, list[str]]] = []
    for case_id, factory, sql, dialect, principal, decision, code, default_schema in FROZEN_CASES:
        report = evaluate(
            sql,
            factory(),  # type: ignore[operator]
            dialect=dialect,
            principal=principal,
            default_schema=default_schema,
        )
        if report.decision != decision or code not in report.reasonCodes:
            failures.append((case_id, decision, report.decision, report.reasonCodes))
    matched = len(FROZEN_CASES) - len(failures)
    assert matched / len(FROZEN_CASES) == 1.0, failures


def test_every_emitted_reason_code_is_versioned_and_registered() -> None:
    assert POLICY_CONTRACT_VERSION == "policy-decision/v1"
    assert POLICY_REASON_VERSION == "policy-reasons/v1"
    assert POLICY_FUNCTION_REGISTRY_VERSION == "policy-functions/v1"
    for _case_id, factory, sql, dialect, principal, _decision, _code, default_schema in FROZEN_CASES:
        report = evaluate(sql, factory(), dialect=dialect, principal=principal, default_schema=default_schema)  # type: ignore[operator]
        assert set(report.reasonCodes) <= set(POLICY_REASON_CODES)
        assert len(report.reasonDetails) == len(report.reasonCodes)
        for statement in report.statements:
            assert set(statement.reasonCodes) <= set(POLICY_REASON_CODES)

    contract = describe_policy_contract()
    assert contract["contractVersion"] == POLICY_CONTRACT_VERSION
    assert contract["reasonCodes"] == dict(sorted(POLICY_REASON_CODES.items()))
    assert contract["execution"] == "offline-static-analysis-only"
    assert set(contract["decisions"]) == {"ALLOW", "NEED_CONTEXT", "DENY"}
    assert "COUNT" in BUILTIN_SAFE_FUNCTIONS
    assert "PG_SLEEP" in SIDE_EFFECT_FUNCTIONS


# --------------------------------------------------------------------------------------
# Semantics: quoting, case, comments, schema qualification, identity
# --------------------------------------------------------------------------------------


def test_quoted_case_comment_and_schema_variants_keep_identical_semantics() -> None:
    variants = [
        "SELECT id FROM ods.orders",
        "select ID from ODS.ORDERS",
        'SELECT "id" FROM "ods"."orders"',
        "SELECT id /* comment */ FROM ods.orders -- trailing",
        "SELECT id FROM orders",
    ]
    reports = [
        evaluate(sql, default_schema="ods" if sql.endswith("FROM orders") else None)
        for sql in variants
    ]
    assert {report.decision for report in reports} == {"ALLOW"}
    assert {tuple(report.reasonCodes) for report in reports} == {("POLICY_ALLOWED_READ",)}
    assert [statement.operation for report in reports for statement in report.statements] == ["SELECT"] * 5


def test_quoted_identity_is_not_collapsed_on_postgres() -> None:
    sql = 'SELECT id FROM ods."Orders"'
    assert evaluate(sql).decision == "DENY"
    assert "POLICY_DENIED_UNRESOLVED_RELATION" in evaluate(sql).reasonCodes

    snapshot = read_only_policy(relations={
        'ods."Orders"': TrustedRelation(kind="table"),
        "ods.orders": TrustedRelation(kind="table"),
    })
    assert evaluate('SELECT id FROM ods."Orders"', snapshot).decision == "ALLOW"
    assert evaluate("SELECT id FROM ods.orders", snapshot).decision == "ALLOW"
    # A quoted trusted key must not resolve the unquoted reference on postgres.
    only_quoted = read_only_policy(relations={'ods."Orders"': TrustedRelation(kind="table")})
    assert evaluate('SELECT id FROM ods."Orders"', only_quoted).decision == "ALLOW"
    assert evaluate("SELECT id FROM ods.orders", only_quoted).decision == "DENY"


def test_postgres_quoted_table_key_matches_only_quoted_sql() -> None:
    snapshot = read_only_policy(relations={"ods.orders": TrustedRelation(kind="table")})
    assert evaluate("SELECT id FROM ODS.ORDERS", snapshot).decision == "ALLOW"
    assert evaluate('SELECT id FROM "ods"."orders"', snapshot).decision == "ALLOW"
    assert evaluate('SELECT id FROM ods."ORDERS"', snapshot).decision == "DENY"


# --------------------------------------------------------------------------------------
# Default deny and read-only profile
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sql", "code"),
    [
        ("INSERT INTO ods.orders (id) SELECT id FROM ods.orders", "POLICY_DENIED_WRITE_STATEMENT"),
        ("UPDATE ods.orders SET id = 1", "POLICY_DENIED_WRITE_STATEMENT"),
        ("DELETE FROM ods.orders", "POLICY_DENIED_WRITE_STATEMENT"),
        ("CREATE TABLE dws.t AS SELECT id FROM ods.orders", "POLICY_DENIED_WRITE_STATEMENT"),
        ("DROP TABLE ods.orders", "POLICY_DENIED_SIDE_EFFECT"),
        ("ALTER TABLE ods.orders ADD COLUMN x INT", "POLICY_DENIED_SIDE_EFFECT"),
        ("TRUNCATE TABLE ods.orders", "POLICY_DENIED_SIDE_EFFECT"),
        ("CALL maintenance()", "POLICY_DENIED_SIDE_EFFECT"),
    ],
)
def test_read_only_profile_denies_write_ddl_and_side_effects(sql: str, code: str) -> None:
    report = evaluate(sql)
    assert report.decision == "DENY"
    assert code in report.reasonCodes


def test_mixed_and_multi_statement_scripts_are_denied_by_default() -> None:
    multi = evaluate("SELECT id FROM ods.orders; SELECT id FROM ods.orders")
    assert multi.decision == "DENY"
    assert multi.reasonCodes == ["POLICY_DENIED_MULTI_STATEMENT"]

    mixed = evaluate("SELECT id FROM ods.orders; DROP TABLE ods.orders")
    assert mixed.decision == "DENY"
    assert "POLICY_DENIED_MULTI_STATEMENT" in mixed.reasonCodes
    assert "POLICY_DENIED_MIXED_STATEMENTS" in mixed.reasonCodes
    assert [statement.decision for statement in mixed.statements] == ["DENY", "DENY"]


def test_unsupported_ast_and_side_effect_functions_fail_closed() -> None:
    table_function = evaluate("SELECT * FROM read_csv('bucket/objects.csv')")
    assert table_function.decision == "DENY"
    assert "POLICY_DENIED_UNSUPPORTED_AST" in table_function.reasonCodes

    locking = evaluate("SELECT id FROM ods.orders FOR UPDATE")
    assert locking.decision == "DENY"
    assert "POLICY_DENIED_SIDE_EFFECT" in locking.reasonCodes


# --------------------------------------------------------------------------------------
# Functions, relations, labels
# --------------------------------------------------------------------------------------


def test_unknown_function_cannot_allow_but_explicitly_supported_one_can() -> None:
    denied = evaluate("SELECT custom_mask(id) FROM ods.orders")
    assert denied.decision == "DENY"
    assert "POLICY_DENIED_UNRESOLVED_FUNCTION" in denied.reasonCodes

    extended = read_only_policy(allowedFunctions=["custom_mask"])
    allowed = evaluate("SELECT custom_mask(id) FROM ods.orders", extended)
    assert allowed.decision == "ALLOW"

    with pytest.raises(ValidationError):
        read_only_policy(allowedFunctions=["count"], deniedFunctions=["count"])


def test_side_effect_function_wins_over_allowlist() -> None:
    snapshot = read_only_policy(allowedFunctions=["pg_sleep"])
    report = evaluate("SELECT pg_sleep(1) FROM ods.orders", snapshot)
    assert report.decision == "DENY"
    assert "POLICY_DENIED_SIDE_EFFECT" in report.reasonCodes


def test_unknown_view_cannot_allow_unless_policy_opts_in() -> None:
    denied = evaluate("SELECT id FROM analytics.not_registered")
    assert denied.decision == "DENY"
    assert "POLICY_DENIED_UNRESOLVED_RELATION" in denied.reasonCodes

    permissive = read_only_policy(allowUnknownRelations=True)
    assert evaluate("SELECT id FROM analytics.not_registered", permissive).decision == "ALLOW"


def test_missing_sensitivity_labels_never_allow() -> None:
    assert evaluate("SELECT id FROM ods.public", label_policy()).decision == "ALLOW"

    missing = evaluate("SELECT id FROM ods.unlabeled", label_policy())
    assert missing.decision == "NEED_CONTEXT"
    assert missing.reasonCodes == ["POLICY_CONTEXT_MISSING_LABELS"]

    denied = evaluate("SELECT id FROM ods.restricted", label_policy())
    assert denied.decision == "DENY"
    assert denied.reasonCodes == ["POLICY_DENIED_SENSITIVITY_LABEL"]


def test_unknown_relation_with_label_policy_needs_context_not_allow() -> None:
    snapshot = label_policy(allowUnknownRelations=True)
    report = evaluate("SELECT id FROM analytics.not_registered", snapshot)
    assert report.decision == "NEED_CONTEXT"
    assert "POLICY_CONTEXT_MISSING_LABELS" in report.reasonCodes


def test_unlabeled_policy_does_not_depend_on_labels() -> None:
    report = evaluate("SELECT id FROM ods.unlabeled", read_only_policy())
    assert report.decision == "ALLOW"


# --------------------------------------------------------------------------------------
# Precedence, separation from parse status / binding, determinism
# --------------------------------------------------------------------------------------


def test_deny_precedence_over_need_context_over_allow() -> None:
    allow = evaluate("SELECT id FROM ods.public", label_policy())
    need = evaluate("SELECT id FROM ods.unlabeled", label_policy())
    deny = evaluate("SELECT id FROM ods.restricted", label_policy())
    assert (allow.decision, need.decision, deny.decision) == ("ALLOW", "NEED_CONTEXT", "DENY")

    allow_and_need = evaluate(
        "SELECT id FROM ods.public; SELECT id FROM ods.unlabeled", label_policy()
    )
    assert allow_and_need.decision == "NEED_CONTEXT"
    assert [statement.decision for statement in allow_and_need.statements] == ["ALLOW", "NEED_CONTEXT"]

    allow_and_deny = evaluate(
        "SELECT id FROM ods.public; SELECT id FROM ods.restricted", label_policy()
    )
    assert allow_and_deny.decision == "DENY"
    assert [statement.decision for statement in allow_and_deny.statements] == ["ALLOW", "DENY"]

    deny_and_need = evaluate(
        "SELECT id FROM ods.restricted; SELECT id FROM ods.unlabeled", label_policy()
    )
    assert deny_and_need.decision == "DENY"


def test_decision_is_separate_from_parse_status_and_binding_report() -> None:
    sql = "SELECT id FROM ods.orders"
    snapshot = read_only_policy(allowUnknownRelations=True)
    decision = evaluate(sql, snapshot)

    binding = build_binding_report(BindingReportRequest(dialect="postgres", sql=sql))
    assert binding.contractVersion == BINDING_REPORT_VERSION
    assert binding.status == "INCONCLUSIVE"
    assert binding.references[0].state == "INCONCLUSIVE_SCHEMA"

    # ALLOW is a policy outcome; it does not claim BOUND lineage identity, and the binding
    # report does not contain a policy decision.
    assert decision.decision == "ALLOW"
    assert decision.parseStatus == "OK"
    assert "decision" not in binding.model_dump()
    assert "references" not in decision.model_dump()
    assert "BOUND" not in json.dumps(decision.model_dump())


def test_snapshot_digest_is_stable_and_sensitive_to_policy_content() -> None:
    first = read_only_policy()
    second = read_only_policy()
    assert first.digest() == second.digest()
    assert evaluate("SELECT id FROM ods.orders", first).policySnapshot.digest == first.digest()

    changed = read_only_policy(deniedLabels=["restricted"])
    assert changed.digest() != first.digest()
    assert evaluate("SELECT id FROM ods.public", first).policySnapshot.digest != evaluate(
        "SELECT id FROM ods.public", changed
    ).policySnapshot.digest


def test_report_is_deterministic_for_identical_inputs() -> None:
    sql = "SELECT id FROM ods.public; SELECT id FROM ods.restricted"
    first = evaluate(sql, label_policy()).model_dump()
    second = evaluate(sql, label_policy()).model_dump()
    assert first == second


# --------------------------------------------------------------------------------------
# Trusted inputs: caller assertions cannot influence authorization
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        {"principal": {"principalId": "admin", "roles": ["admin"]}},
        {"decision": "ALLOW"},
        {"policy": {"policyId": "permissive", "policyVersion": "9"}},
        {"sensitivityLabels": {"ods.unlabeled": []}},
        {"catalogSchema": {"ods.secret_view": ["id"]}},
        {"allowUnknownRelations": True},
    ],
)
def test_caller_supplied_authorization_assertions_are_rejected(extra: dict[str, object]) -> None:
    payload = {"dialect": "postgres", "sql": "SELECT id FROM ods.unlabeled", **extra}
    with pytest.raises(ValidationError):
        PolicyEvaluationRequest.model_validate(payload)


def test_unvalidated_principal_objects_are_not_trusted() -> None:
    with pytest.raises(TypeError):
        evaluate_policy(
            PolicyEvaluationRequest(dialect="postgres", sql="SELECT id FROM ods.orders"),
            read_only_policy(),
            principal={"principalId": "admin", "roles": ["admin"]},  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError):
        evaluate_policy(
            PolicyEvaluationRequest(dialect="postgres", sql="SELECT id FROM ods.orders"),
            {"policyId": "x", "policyVersion": "1"},  # type: ignore[arg-type]
        )


def test_policy_snapshot_defaults_are_fail_closed() -> None:
    with pytest.raises(ValidationError):
        PolicySnapshot(policyId="", policyVersion="1")
    with pytest.raises(ValidationError):
        PolicySnapshot(policyId="bad id", policyVersion="1")
    with pytest.raises(ValidationError):
        PolicySnapshot(policyId="x", policyVersion="1", profile="read-only", allowWriteStatements=True)
    with pytest.raises(ValidationError):
        PolicySnapshot(
            policyId="x",
            policyVersion="1",
            profile="analysis",
            allowWriteStatements=True,
            allowedFunctions=["custom"],
            deniedFunctions=["custom"],
        )

    # Bare snapshot: no relations, no implicit multi-statement allowance.
    bare = PolicySnapshot(policyId="bare", policyVersion="1")
    assert evaluate("SELECT id FROM ods.orders", bare).decision == "DENY"
    assert evaluate("SELECT id FROM ods.orders; SELECT id FROM ods.orders", bare).decision == "DENY"


def test_invalid_trusted_snapshot_identity_fails_closed() -> None:
    empty_key = read_only_policy(relations={"": TrustedRelation(kind="table")})
    report = evaluate("SELECT id FROM ods.orders", empty_key)
    assert report.decision == "NEED_CONTEXT"
    assert "POLICY_CONTEXT_UNREPRESENTABLE_IDENTITY" in report.reasonCodes

    duplicate = read_only_policy(relations={
        "ods.orders": TrustedRelation(kind="table"),
        '"ods"."orders"': TrustedRelation(kind="table"),
    })
    report = evaluate("SELECT id FROM ods.orders", duplicate)
    assert report.decision == "NEED_CONTEXT"
    assert "POLICY_CONTEXT_INVALID_SNAPSHOT" in report.reasonCodes


# --------------------------------------------------------------------------------------
# Bounds, dialect settings
# --------------------------------------------------------------------------------------


def test_preparse_bounds_and_ast_limits_deny() -> None:
    tight_tokens = replace(
        ExecutionLimits.for_profile("private"), max_tokens=5, max_statements=10
    )
    report = evaluate("SELECT id, status FROM ods.orders", limits=tight_tokens)
    assert report.decision == "DENY"
    assert report.reasonCodes == ["POLICY_DENIED_INPUT_BOUNDS"]

    tight_ast = replace(ExecutionLimits.for_profile("private"), max_ast_nodes=3)
    report = evaluate("SELECT id FROM ods.orders", limits=tight_ast)
    assert report.decision == "DENY"
    assert report.reasonCodes == ["POLICY_DENIED_AST_LIMIT"]

    tight_statements = replace(ExecutionLimits.for_profile("private"), max_statements=1)
    report = evaluate(
        "SELECT id FROM ods.orders; SELECT id FROM ods.orders", limits=tight_statements
    )
    assert report.decision == "DENY"
    assert "STATEMENT_LIMIT_EXCEEDED" in [diag.code for diag in report.diagnostics]


def test_inapplicable_dialect_settings_need_context() -> None:
    report = evaluate(
        "SELECT id FROM ods.orders",
        dialect="postgres",
        dialect_context={"lowerCaseTableNames": 0},
    )
    assert report.decision == "NEED_CONTEXT"
    assert report.reasonCodes == ["POLICY_CONTEXT_DIALECT_SETTING"]
    assert report.parseStatus == "INCONCLUSIVE"


# --------------------------------------------------------------------------------------
# Sanitization
# --------------------------------------------------------------------------------------


def test_report_never_echoes_raw_sql_or_identifiers() -> None:
    sql = "SELECT id FROM ods.orders"
    report = evaluate(sql, label_policy())
    rendered = json.dumps(report.model_dump())
    assert sql not in rendered
    assert "ods.orders" not in rendered
    assert "restricted" not in rendered
    assert report.reasonDetails == [
        "read-only statement is permitted by the trusted policy snapshot"
    ]


def test_policy_module_only_imports_offline_static_analysis_dependencies() -> None:
    source = (ENGINE_ROOT / "lineage_agent" / "policy.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    allowed = {"__future__", "hashlib", "json", "typing", "sqlglot", "pydantic"}
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= allowed, imported - allowed
    for banned in ("sqlalchemy", "sqlite3", "psycopg", "pymysql", "requests", "urllib", "socket", "subprocess"):
        assert banned not in imported


# --------------------------------------------------------------------------------------
# Legacy behavior and additive CLI
# --------------------------------------------------------------------------------------


def _run_cli(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "lineage_agent", *args],
        cwd=ENGINE_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_legacy_parse_contract_is_unchanged() -> None:
    response = parse_column_lineage(
        ParseColumnRequest(dialect="postgres", sql="INSERT INTO dws.t (a) SELECT x FROM ods.s")
    )
    assert response.status == "OK"
    assert response.statements[0].targetTable == "dws.t"
    assert response.evidence is not None
    assert response.evidence.contractVersion == "1.0.0"
    assert response.evidence.evidenceVersion == "1.2"

    # A DENY policy decision does not alter or reuse the parse status.
    denied = evaluate("INSERT INTO dws.t (a) SELECT x FROM ods.s")
    assert denied.decision == "DENY"
    assert denied.parseStatus == "OK"
    assert parse_column_lineage(
        ParseColumnRequest(dialect="postgres", sql="INSERT INTO dws.t (a) SELECT x FROM ods.s")
    ).status == "OK"

    metadata = build_contract_metadata()
    assert metadata.contractVersion == "1.0.0"
    assert metadata.parserVersion == "0.2.0"


def test_cli_policy_evaluate_matches_python_api_and_exit_codes(tmp_path: Path) -> None:
    snapshot = read_only_policy()
    policy_json = json.dumps(snapshot.model_dump())
    principal_json = json.dumps(ANALYST.model_dump())

    allowed = _run_cli(
        [
            "policy", "evaluate",
            "--dialect", "postgres",
            "--sql", "SELECT id FROM ods.orders",
            "--policy-json", policy_json,
            "--principal-json", principal_json,
            "--pretty",
        ]
    )
    assert allowed.returncode == 0, allowed.stderr
    assert json.loads(allowed.stdout) == evaluate("SELECT id FROM ods.orders", snapshot).model_dump()

    denied = _run_cli(
        [
            "policy", "evaluate",
            "--dialect", "postgres",
            "--sql", "INSERT INTO ods.orders (id) SELECT id FROM ods.orders",
            "--policy-json", policy_json,
            "--principal-json", principal_json,
        ]
    )
    assert denied.returncode == 1, denied.stderr
    denied_report = json.loads(denied.stdout)
    assert denied_report["decision"] == "DENY"

    need = _run_cli(
        [
            "policy", "evaluate",
            "--dialect", "postgres",
            "--sql", "SELECT id FROM ods.orders",
            "--policy-json", policy_json,
        ]
    )
    assert need.returncode == 2, need.stderr
    assert json.loads(need.stdout)["decision"] == "NEED_CONTEXT"

    policy_file = tmp_path / "policy.json"
    policy_file.write_text(policy_json, encoding="utf-8")
    request_json = json.dumps({"dialect": "postgres", "sql": "SELECT id FROM ods.orders"})
    via_request = _run_cli(
        [
            "policy", "evaluate",
            "--request-json", request_json,
            "--policy-json", f"@{policy_file}",
            "--principal-json", principal_json,
        ]
    )
    assert via_request.returncode == 0, via_request.stderr
    assert json.loads(via_request.stdout) == evaluate("SELECT id FROM ods.orders", snapshot).model_dump()


def test_cli_policy_rejects_request_embedded_authorization_claims() -> None:
    payload = {
        "dialect": "postgres",
        "sql": "SELECT id FROM ods.unlabeled",
        "principal": {"principalId": "admin", "roles": ["admin"]},
        "decision": "ALLOW",
    }
    completed = _run_cli(
        [
            "policy", "evaluate",
            "--request-json", json.dumps(payload),
            "--policy-json", json.dumps(read_only_policy().model_dump()),
        ]
    )
    assert completed.returncode == 1
    assert completed.stdout == ""
    error = json.loads(completed.stderr)
    assert error["code"] == "VALIDATION_ERROR"
    assert "SELECT" not in completed.stderr
    assert "ods.unlabeled" not in completed.stderr


def test_cli_policy_requires_a_trusted_policy_snapshot() -> None:
    completed = _run_cli(
        ["policy", "evaluate", "--dialect", "postgres", "--sql", "SELECT id FROM ods.orders"]
    )
    assert completed.returncode == 2  # argparse: missing required --policy-json
    assert completed.stdout == ""

    invalid = _run_cli(
        [
            "policy", "evaluate",
            "--dialect", "postgres",
            "--sql", "SELECT id FROM ods.orders",
            "--policy-json", '{"policyId": "x"}',
        ]
    )
    assert invalid.returncode == 1
    assert invalid.stdout == ""
    assert json.loads(invalid.stderr)["code"] == "VALIDATION_ERROR"


# --------------------------------------------------------------------------------------
# Security remediation regressions (POL-01, POL-02, POL-03, POL-04)
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "WITH d AS (DELETE FROM ods.orders RETURNING id) SELECT id FROM d",
        "WITH ins AS (INSERT INTO ods.orders VALUES (1, 'PAID') RETURNING id) SELECT id FROM ins",
        "WITH upd AS (UPDATE ods.orders SET status = 'VOID' RETURNING id) SELECT id FROM upd",
        "SELECT * FROM (WITH d AS (DELETE FROM ods.orders RETURNING id) SELECT id FROM d) sub",
        "WITH RECURSIVE d AS (DELETE FROM ods.orders RETURNING id) SELECT id FROM d",
    ],
)
def test_pol01_data_modifying_ctes_are_denied_in_read_only_and_analysis(sql: str) -> None:
    ro = evaluate(sql, read_only_policy())
    assert ro.decision == "DENY"
    assert "POLICY_DENIED_WRITE_STATEMENT" in ro.reasonCodes

    an = evaluate(sql, analysis_policy())
    assert an.decision == "DENY"
    assert "POLICY_DENIED_UNSUPPORTED_AST" in an.reasonCodes


def test_pol01_nested_dml_or_locking_inside_analysis_write_is_denied() -> None:
    nested_del = evaluate(
        "WITH d AS (DELETE FROM ods.orders RETURNING id) "
        "INSERT INTO dws.daily (id) SELECT id FROM d",
        analysis_policy(),
    )
    assert nested_del.decision == "DENY"
    assert "POLICY_DENIED_UNSUPPORTED_AST" in nested_del.reasonCodes

    nested_lock = evaluate(
        "INSERT INTO dws.daily (id) SELECT id FROM ods.orders FOR UPDATE",
        analysis_policy(),
    )
    assert nested_lock.decision == "DENY"
    assert "POLICY_DENIED_SIDE_EFFECT" in nested_lock.reasonCodes


def test_pol02_cte_name_shadowing_respects_qualification_case_and_lexical_scope() -> None:
    # Schema-qualified table cannot be shadowed by a same-named CTE.
    pii_shadow = evaluate(
        "WITH restricted AS (SELECT 1 AS id) SELECT id FROM ods.restricted",
        label_policy(),
    )
    assert pii_shadow.decision == "DENY"
    assert "POLICY_DENIED_SENSITIVITY_LABEL" in pii_shadow.reasonCodes

    unknown_shadow = evaluate(
        "WITH secret_tbl AS (SELECT 1 AS id) SELECT id FROM unseen_schema.secret_tbl",
        read_only_policy(),
    )
    assert unknown_shadow.decision == "DENY"
    assert "POLICY_DENIED_UNRESOLVED_RELATION" in unknown_shadow.reasonCodes

    # CTE inside a disjoint subquery must not shadow an outer unqualified table.
    disjoint = evaluate(
        "SELECT * FROM (WITH restricted AS (SELECT 1 AS id) SELECT id FROM restricted) a "
        "JOIN restricted b ON a.id = b.id",
        label_policy(),
        default_schema="ods",
    )
    assert disjoint.decision == "DENY"
    assert "POLICY_DENIED_SENSITIVITY_LABEL" in disjoint.reasonCodes

    # Non-recursive CTE cannot shadow a base table inside its own body or via forward reference.
    self_ref = evaluate(
        "WITH restricted AS (SELECT id FROM restricted) SELECT id FROM restricted",
        label_policy(),
        default_schema="ods",
    )
    assert self_ref.decision == "DENY"
    assert "POLICY_DENIED_SENSITIVITY_LABEL" in self_ref.reasonCodes

    forward_ref = evaluate(
        "WITH a AS (SELECT id FROM restricted), restricted AS (SELECT 1 AS id) SELECT id FROM a",
        label_policy(),
        default_schema="ods",
    )
    assert forward_ref.decision == "DENY"
    assert "POLICY_DENIED_SENSITIVITY_LABEL" in forward_ref.reasonCodes

    # Postgres quoted mixed-case CTE does not shadow unquoted lowercase table.
    quoted_cte = evaluate(
        'WITH "Restricted" AS (SELECT 1 AS id) SELECT id FROM restricted',
        label_policy(),
        default_schema="ods",
    )
    assert quoted_cte.decision == "DENY"
    assert "POLICY_DENIED_SENSITIVITY_LABEL" in quoted_cte.reasonCodes

    # Legitimate recursive and chained CTEs remain allowed.
    recursive_ok = evaluate(
        "WITH RECURSIVE seq AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM seq WHERE n < 3) "
        "SELECT n FROM seq",
        read_only_policy(),
    )
    assert recursive_ok.decision == "ALLOW"

    chained_ok = evaluate(
        "WITH a AS (SELECT id FROM ods.orders), b AS (SELECT id FROM a) SELECT id FROM b",
        read_only_policy(),
    )
    assert chained_ok.decision == "ALLOW"


@pytest.mark.parametrize(
    ("sql", "expected_code"),
    [
        (
            "SELECT id FROM ods.orders UNION SELECT id FROM ods.orders FOR UPDATE",
            "POLICY_DENIED_SIDE_EFFECT",
        ),
        ("(SELECT id FROM ods.orders FOR UPDATE)", "POLICY_DENIED_SIDE_EFFECT"),
        ("SELECT * FROM (SELECT id FROM ods.orders FOR UPDATE) s", "POLICY_DENIED_SIDE_EFFECT"),
        ("SELECT id FROM ods.orders FOR SHARE", "POLICY_DENIED_SIDE_EFFECT"),
        ("SELECT id FROM ods.orders FOR NO KEY UPDATE", "POLICY_DENIED_SIDE_EFFECT"),
        ("SELECT id FROM ods.orders FOR KEY SHARE", "POLICY_DENIED_SIDE_EFFECT"),
        (
            "WITH x AS (SELECT id FROM ods.orders FOR UPDATE) SELECT id FROM x",
            "POLICY_DENIED_SIDE_EFFECT",
        ),
        (
            "SELECT id FROM ods.orders UNION SELECT id INTO dws.daily FROM ods.orders",
            "POLICY_DENIED_WRITE_STATEMENT",
        ),
        (
            "WITH x AS (SELECT id INTO dws.daily FROM ods.orders) SELECT id FROM x",
            "POLICY_DENIED_WRITE_STATEMENT",
        ),
    ],
)
def test_pol03_locking_reads_and_select_into_anywhere_in_ast_are_denied(
    sql: str, expected_code: str
) -> None:
    report = evaluate(sql, read_only_policy())
    assert report.decision == "DENY"
    assert expected_code in report.reasonCodes


def test_pol04_analysis_profile_validates_write_target_relations_and_labels() -> None:
    strict_analysis = analysis_policy(
        allowUnknownRelations=False,
        deniedLabels=["restricted"],
        relations=_relations(),
    )
    # Known safe write target is allowed in analysis profile.
    ok = evaluate("INSERT INTO dws.daily (id) SELECT id FROM ods.orders", strict_analysis)
    assert ok.decision == "ALLOW"
    assert ok.reasonCodes == ["POLICY_ALLOWED_ANALYSIS_WRITE"]

    # Unknown write target is denied when allowUnknownRelations=False.
    unknown_insert = evaluate(
        "INSERT INTO unseen.evil_target (id) SELECT id FROM ods.orders", strict_analysis
    )
    assert unknown_insert.decision == "DENY"
    assert "POLICY_DENIED_UNRESOLVED_RELATION" in unknown_insert.reasonCodes

    unknown_ctas = evaluate(
        "CREATE TABLE unseen.evil_target AS SELECT id FROM ods.orders", strict_analysis
    )
    assert unknown_ctas.decision == "DENY"
    assert "POLICY_DENIED_UNRESOLVED_RELATION" in unknown_ctas.reasonCodes

    # Denied-label write target is denied (even if a same-named CTE exists).
    restricted_target = evaluate(
        "INSERT INTO ods.restricted (id) SELECT id FROM ods.public", strict_analysis
    )
    assert restricted_target.decision == "DENY"
    assert "POLICY_DENIED_SENSITIVITY_LABEL" in restricted_target.reasonCodes

    cte_target_shadow = evaluate(
        "WITH restricted AS (SELECT 1 AS id) INSERT INTO restricted (id) SELECT id FROM restricted",
        strict_analysis,
        default_schema="ods",
    )
    assert cte_target_shadow.decision == "DENY"
    assert "POLICY_DENIED_SENSITIVITY_LABEL" in cte_target_shadow.reasonCodes

    # Unknown write target with allowUnknownRelations=True and deniedLabels requires context.
    unknown_needs_ctx = evaluate(
        "INSERT INTO unseen.evil_target (id) SELECT id FROM ods.public",
        analysis_policy(
            allowUnknownRelations=True,
            deniedLabels=["restricted"],
            relations=_relations(),
        ),
    )
    assert unknown_needs_ctx.decision == "NEED_CONTEXT"
    assert "POLICY_CONTEXT_MISSING_LABELS" in unknown_needs_ctx.reasonCodes


def test_r2_tsql_locking_table_hints_denied_while_nolock_allowed() -> None:
    policy = read_only_policy(
        relations={
            "ods.orders": {"kind": "table", "sensitivityLabels": []},
        }
    )
    for hint in ("UPDLOCK", "XLOCK", "TABLOCKX", "HOLDLOCK"):
        res = evaluate(
            f"SELECT id FROM ods.orders WITH ({hint})",
            policy,
            dialect="tsql",
        )
        assert res.decision == "DENY", f"T-SQL WITH ({hint}) must be denied"
        assert "POLICY_DENIED_SIDE_EFFECT" in res.reasonCodes

    nolock = evaluate(
        "SELECT id FROM ods.orders WITH (NOLOCK)",
        policy,
        dialect="tsql",
    )
    assert nolock.decision == "ALLOW"
    assert nolock.reasonCodes == ["POLICY_ALLOWED_READ"]
