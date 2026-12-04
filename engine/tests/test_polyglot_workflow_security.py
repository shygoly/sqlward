from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

from fastapi.testclient import TestClient

from lineage_agent.cli import main as cli_main
from lineage_agent.http_app import create_app
from lineage_agent.limits import ExecutionLimits
from lineage_agent.mcp_tools import TrustedMcpContext, call_tool
from lineage_agent.workflow import (
    AuthorizedMapping,
    ChangeImpactRequest,
    QualifiedFieldId,
    SourceProvenance,
    TransitiveImpactRequest,
    WorkflowEdge,
    apply_incremental_update,
    export_workflow_evidence,
    stitch_workflow_graph,
    verify_workflow_evidence,
)
from lineage_agent.workflow.ci_adapters import (
    CheckBinding,
    WebhookEvent,
    evaluate_check,
    reset_delivery_dedupe,
)
from lineage_agent.workflow.impact import evaluate_transitive_impact


def _field(system: str, table: str, column: str, *, job: str = "job_a") -> QualifiedFieldId:
    return QualifiedFieldId(
        system=system,
        catalog="prod",
        schemaName="analytics",
        table=table,
        column=column,
        dialect="postgres",
        jobId=job,
    )


def _prov(rev: str, stmt: int = 0, job: str = "job_a") -> SourceProvenance:
    return SourceProvenance(
        sourceRevision=rev,
        statementIndex=stmt,
        jobId=job,
        parserBackend="polyglot-sql",
        parserVersion="0.14.4",
    )


def test_t1_cross_job_stitching_and_no_guessed_cross_system_edges() -> None:
    # Same-system multi-job stitching succeeds; unmapped cross-system name collision is NOT fabricated.
    edges = [
        WorkflowEdge(
            source=_field("warehouse", "raw_orders", "amount", job="ingest"),
            target=_field("warehouse", "stg_orders", "amount", job="transform"),
            kind="DIRECT",
            relation="COPY",
            provenance=_prov("rev-1", 0, "ingest"),
        ),
        WorkflowEdge(
            source=_field("warehouse", "stg_orders", "amount", job="transform"),
            target=_field("warehouse", "fct_orders", "total_amount", job="mart"),
            kind="INDIRECT",
            relation="AGGREGATE",
            provenance=_prov("rev-1", 1, "mart"),
        ),
        # Cross-system edge without authorized mapping: must NOT be stitched!
        WorkflowEdge(
            source=_field("warehouse", "fct_orders", "total_amount", job="mart"),
            target=_field("bi_tool", "fct_orders", "total_amount", job="dash"),
            kind="DIRECT",
            relation="SYNC",
            provenance=_prov("rev-1", 2, "dash"),
        ),
    ]
    snap = stitch_workflow_graph(revision="rev-1", edges=edges, catalog_digest="cat-sha-1")
    assert len(snap.edges) == 2
    assert any("UNMAPPED_CROSS_SYSTEM" in gap for gap in snap.incompleteCoverage)

    # With an approved AuthorizedMapping, cross-system edge is stitched with mappingId provenance.
    mapping = AuthorizedMapping(
        mappingId="map-wh-to-bi-001",
        sourceSystem="warehouse",
        sourceTable="fct_orders",
        sourceColumn="total_amount",
        targetSystem="bi_tool",
        targetTable="fct_orders",
        targetColumn="total_amount",
        evidenceRef="registry://mappings/001",
        approved=True,
    )
    stitched = stitch_workflow_graph(
        revision="rev-1",
        edges=edges,
        authorized_mappings=[mapping],
        catalog_digest="cat-sha-1",
    )
    assert len(stitched.edges) == 3
    assert stitched.incompleteCoverage == []
    assert any(e.authorizedMappingId == "map-wh-to-bi-001" for e in stitched.edges)


def test_t2_transitive_impact_and_protected_fail_closed() -> None:
    base = stitch_workflow_graph(
        revision="base-sha-111",
        edges=[
            WorkflowEdge(
                source=_field("warehouse", "raw_orders", "amount"),
                target=_field("warehouse", "stg_orders", "amount"),
                kind="DIRECT",
                provenance=_prov("base-sha-111", 0),
            ),
            WorkflowEdge(
                source=_field("warehouse", "stg_orders", "amount"),
                target=_field("warehouse", "fct_orders", "net_amount"),
                kind="INDIRECT",
                provenance=_prov("base-sha-111", 1),
            ),
        ],
        catalog_digest="cat-1",
    )
    head = apply_incremental_update(
        base,
        new_revision="head-sha-222",
        added_edges=[
            WorkflowEdge(
                source=_field("warehouse", "raw_orders", "discount"),
                target=_field("warehouse", "stg_orders", "amount"),
                kind="DIRECT",
                provenance=_prov("head-sha-222", 0),
            ),
        ],
    )
    ok_res = evaluate_transitive_impact(
        TransitiveImpactRequest(baseGraph=base, headGraph=head, protected=True)
    )
    assert ok_res.policyDecision == "PASS"
    assert ok_res.analysisStatus == "OK"
    assert any(p.endNode.endswith("fct_orders.net_amount") for p in ok_res.affectedPaths)
    assert any(p.uncertainty == "INDIRECT" for p in ok_res.affectedPaths)

    # Protected change with incomplete catalog MUST fail closed (BLOCK)
    incomplete_head = apply_incremental_update(
        head,
        new_revision="head-sha-333",
        incomplete_catalog=True,
    )
    blocked_res = evaluate_transitive_impact(
        TransitiveImpactRequest(baseGraph=base, headGraph=incomplete_head, protected=True)
    )
    assert blocked_res.policyDecision == "BLOCK"
    assert "PROTECTED_FAIL_CLOSED" in blocked_res.reasonCodes
    assert "INCOMPLETE_CATALOG" in blocked_res.reasonCodes

    # Protected change with unsupported syntax MUST fail closed (BLOCK)
    syntax_blocked = evaluate_transitive_impact(
        TransitiveImpactRequest(
            baseGraph=base,
            headGraph=head,
            protected=True,
            unsupportedSyntax=["MERGE INTO unsupported"],
        )
    )
    assert syntax_blocked.policyDecision == "BLOCK"
    assert "UNSUPPORTED_SYNTAX" in syntax_blocked.reasonCodes


def test_t3_evidence_export_replay_and_tamper_detection() -> None:
    base = stitch_workflow_graph(
        revision="rev-base",
        edges=[
            WorkflowEdge(
                source=_field("wh", "a", "x"),
                target=_field("wh", "b", "y"),
                kind="DIRECT",
                provenance=_prov("rev-base"),
            )
        ],
        catalog_digest="cat-v1",
    )
    head = apply_incremental_update(
        base,
        new_revision="rev-head",
        added_edges=[
            WorkflowEdge(
                source=_field("wh", "b", "y"),
                target=_field("wh", "c", "z"),
                kind="DIRECT",
                provenance=_prov("rev-head"),
            )
        ],
    )
    req = TransitiveImpactRequest(baseGraph=base, headGraph=head, protected=True)
    impact = evaluate_transitive_impact(req)
    bundle = export_workflow_evidence(request=req, impact=impact)

    verified = verify_workflow_evidence(
        bundle,
        base_graph=base,
        head_graph=head,
        replay_request=req,
    )
    assert verified.verified is True
    assert verified.tamperDetected is False
    assert verified.replayedDecision == "PASS"

    # Tamper decision -> must fail verification
    tampered = bundle.model_copy(update={"decision": "BLOCK"})
    tampered_res = verify_workflow_evidence(tampered, replay_request=req)
    assert tampered_res.verified is False
    assert tampered_res.tamperDetected is True
    assert "BUNDLE_DIGEST_MISMATCH" in tampered_res.reasonCodes
    assert "DECISION_MISMATCH" in tampered_res.reasonCodes


def test_t4_offline_cli_http_and_readonly_mcp(tmp_path: Path) -> None:
    base = stitch_workflow_graph(
        revision="rev-1",
        edges=[],
        catalog_digest="cat-1",
    )
    head = stitch_workflow_graph(
        revision="rev-2",
        edges=[
            WorkflowEdge(
                source=_field("wh", "t1", "c1"),
                target=_field("wh", "t2", "c2"),
                kind="DIRECT",
                provenance=_prov("rev-2"),
            )
        ],
        catalog_digest="cat-1",
    )
    req = TransitiveImpactRequest(baseGraph=base, headGraph=head, protected=True)

    # 1. HTTP offline endpoints
    client = TestClient(create_app(limits=ExecutionLimits.for_profile("private")))
    resp = client.post("/v1/workflow/impact", json=req.model_dump(mode="json"))
    assert resp.status_code == 200
    body = resp.json()
    assert body["impact"]["policyDecision"] == "PASS"

    verify_resp = client.post(
        "/v1/workflow/evidence/verify",
        json={"bundle": body["evidence"], "replayRequest": req.model_dump(mode="json")},
    )
    assert verify_resp.status_code == 200
    assert verify_resp.json()["verified"] is True

    # 2. CLI offline commands
    req_file = tmp_path / "req.json"
    ev_file = tmp_path / "evidence.json"
    req_file.write_text(json.dumps(req.model_dump(mode="json")), encoding="utf-8")
    assert (
        cli_main(["workflow", "impact", "--request-json", str(req_file), "--out-evidence", str(ev_file)])
        == 0
    )
    assert (
        cli_main(["workflow", "verify-evidence", "--bundle", str(ev_file), "--replay-request", str(req_file)])
        == 0
    )

    # 3. Read-only MCP tools
    ctx = TrustedMcpContext(
        tenant="local-dev",
        principal_id="dev@local",
        scopes=frozenset({"lineage:read"}),
        limits=ExecutionLimits.for_profile("private"),
    )
    mcp_res = call_tool("analyze_workflow_impact", req.model_dump(mode="json"), ctx)
    assert mcp_res["status"] == "OK"
    assert mcp_res["result"]["impact"]["policyDecision"] == "PASS"

    mcp_ver = call_tool(
        "verify_workflow_evidence",
        {
            "bundle": mcp_res["result"]["evidence"],
            "replayRequest": req.model_dump(mode="json"),
        },
        ctx,
    )
    assert mcp_ver["status"] == "OK"
    assert mcp_ver["result"]["verified"] is True


def test_t5_ci_stale_sha_duplicate_delivery_and_bounded_traversal() -> None:
    reset_delivery_dedupe()
    secret = "whsec_test_only"
    payload = b'{"action":"synchronize"}'
    sig = "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()

    # Stale SHA check must be rejected
    stale = evaluate_check(
        event=WebhookEvent(
            provider="github",
            deliveryId="deliv-1",
            headSha="aaaa1111",
            signature=sig,
            rawBody=payload,
        ),
        binding=CheckBinding(provider="github", headSha="bbbb2222"),
        impact_request=ChangeImpactRequest(
            baseRevision="base0000",
            headRevision="aaaa1111",
            protected=True,
        ),
        webhook_secret=secret,
    )
    assert stale.accepted is False
    assert "STALE_HEAD_SHA" in stale.reasonCodes

    # Duplicate delivery must be rejected
    dup = evaluate_check(
        event=WebhookEvent(
            provider="github",
            deliveryId="deliv-1",
            headSha="aaaa1111",
            signature=sig,
            rawBody=payload,
        ),
        binding=CheckBinding(provider="github", headSha="aaaa1111"),
        impact_request=ChangeImpactRequest(
            baseRevision="base0000",
            headRevision="aaaa1111",
            protected=True,
        ),
        webhook_secret=secret,
    )
    assert dup.accepted is False
    assert "DUPLICATE_DELIVERY" in dup.reasonCodes

    # Bounded traversal quota exceeded under protected mode must BLOCK
    base = stitch_workflow_graph(revision="r0", edges=[], catalog_digest="c0")
    head = stitch_workflow_graph(
        revision="r1",
        edges=[
            WorkflowEdge(
                source=_field("wh", "t0", "c"),
                target=_field("wh", "t1", "c"),
                kind="DIRECT",
                provenance=_prov("r1"),
            ),
            WorkflowEdge(
                source=_field("wh", "t1", "c"),
                target=_field("wh", "t2", "c"),
                kind="DIRECT",
                provenance=_prov("r1"),
            ),
            WorkflowEdge(
                source=_field("wh", "t2", "c"),
                target=_field("wh", "t3", "c"),
                kind="DIRECT",
                provenance=_prov("r1"),
            ),
        ],
        catalog_digest="c0",
    )
    bounded = evaluate_transitive_impact(
        TransitiveImpactRequest(baseGraph=base, headGraph=head, protected=True, maxDepth=1)
    )
    assert bounded.policyDecision == "BLOCK"
    assert "BOUND_EXCEEDED" in bounded.reasonCodes
