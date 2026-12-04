from __future__ import annotations

import pytest

from lineage_agent.backends import get_backend, list_backends
from lineage_agent.models import ParseColumnRequest
from lineage_agent.workflow.impact import ChangeImpactRequest, LineageEdgeRef, decide_policy
from lineage_agent.workflow.ci_adapters import (
    CheckBinding,
    WebhookEvent,
    evaluate_check,
    reset_delivery_dedupe,
    verify_webhook_signature,
)


def test_polyglot_ir_extracts_positional_copy_edges() -> None:
    polyglot_sql = pytest.importorskip("polyglot_sql")
    from lineage_agent.backends.polyglot_ir import extract_simple_insert_copy_edges

    tree = polyglot_sql.parse(
        "INSERT INTO dws.t (x, y) SELECT o.a, o.b FROM ods.s o",
        "postgres",
    )[0]
    edges, notes = extract_simple_insert_copy_edges(tree)
    assert notes == []
    assert {(e.sourceTable, e.sourceColumn, e.targetTable, e.targetColumn, e.relation) for e in edges} == {
        ("ods.s", "a", "dws.t", "x", "COPY"),
        ("ods.s", "b", "dws.t", "y", "COPY"),
    }


def test_backend_registry_lists_sqlglot_and_polyglot() -> None:
    assert set(list_backends()) == {"sqlglot", "polyglot-sql"}


def test_sqlglot_backend_parses_simple_insert() -> None:
    backend = get_backend("sqlglot")
    response = backend.parse_column_lineage(
        ParseColumnRequest(
            dialect="postgres",
            sql="INSERT INTO dws.t (x) SELECT a FROM ods.s",
        )
    )
    assert response.status in {"OK", "INCONCLUSIVE"}
    assert response.sqlHash


def test_polyglot_backend_reports_unsupported_statement() -> None:
    backend = get_backend("polyglot-sql")
    response = backend.parse_column_lineage(
        ParseColumnRequest(dialect="postgres", sql="UPDATE dws.t SET a = 1")
    )
    assert response.status == "INCONCLUSIVE"
    assert response.diagnostics[0].code in {
        "UNSUPPORTED_STATEMENT",
        "POLYGLOT_BACKEND_UNAVAILABLE",
    }


def test_protected_unknown_impact_blocks() -> None:
    result = decide_policy(
        ChangeImpactRequest(
            baseRevision="aaa",
            headRevision="bbb",
            protected=True,
            evidenceComplete=False,
            unknowns=["missing catalog"],
        )
    )
    assert result.analysisStatus == "INCONCLUSIVE"
    assert result.policyDecision == "BLOCK"
    assert "PROTECTED_FAIL_CLOSED" in result.reasonCodes


def test_github_check_rejects_stale_sha_and_duplicates() -> None:
    reset_delivery_dedupe()
    secret = "test-secret"
    body = b'{"action":"synchronize"}'
    import hashlib
    import hmac

    signature = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    event = WebhookEvent(
        provider="github",
        deliveryId="d1",
        headSha="deadbeef",
        signature=signature,
        rawBody=body,
    )
    assert verify_webhook_signature("github", body, signature, secret)
    stale = evaluate_check(
        event=event,
        binding=CheckBinding(provider="github", headSha="cafebabe"),
        impact_request=ChangeImpactRequest(baseRevision="a", headRevision="cafebabe"),
        webhook_secret=secret,
    )
    assert stale.accepted is False
    assert "STALE_HEAD_SHA" in stale.reasonCodes

    ok_event = WebhookEvent(
        provider="github",
        deliveryId="d2",
        headSha="deadbeef",
        signature=signature,
        rawBody=body,
    )
    ok = evaluate_check(
        event=ok_event,
        binding=CheckBinding(provider="github", headSha="deadbeef"),
        impact_request=ChangeImpactRequest(
            baseRevision="a",
            headRevision="deadbeef",
            baseEdges=[],
            headEdges=[
                LineageEdgeRef(
                    sourceTable="s",
                    sourceColumn="c",
                    targetTable="t",
                    targetColumn="c",
                    relation="COPY",
                )
            ],
            protected=False,
            evidenceComplete=True,
        ),
        webhook_secret=secret,
    )
    # duplicate delivery id
    dup = evaluate_check(
        event=ok_event,
        binding=CheckBinding(provider="github", headSha="deadbeef"),
        impact_request=ChangeImpactRequest(baseRevision="a", headRevision="deadbeef"),
        webhook_secret=secret,
    )
    assert ok.accepted is True
    assert dup.accepted is False
    assert "DUPLICATE_DELIVERY" in dup.reasonCodes
