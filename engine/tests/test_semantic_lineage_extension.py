"""Acceptance tests for ``semantic-lineage-extension/v1`` (OpenSpec ``implement-semantic-lineage-extension``).

All fixtures and SQL are synthetic and domain-agnostic. Zero SQL execution, zero clinical
rule engine, zero patient data, zero network access, and ``polyglot-sql`` parser only.
"""

from __future__ import annotations

import copy
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from lineage_agent import (
    DbtProjectAnalysisRequest,
    SEMANTIC_LINEAGE_CONTRACT_VERSION,
    SEMANTIC_LINEAGE_ENABLE_ENV,
    SemanticLineageError,
    SemanticLineageRequest,
    UpstreamArtifactRef,
    analyze_dbt_project,
    analyze_semantic_lineage,
    describe_semantic_lineage_contract,
    verify_semantic_lineage_artifact,
)
from lineage_agent.mcp_tools import TrustedMcpContext, call_tool, describe_mcp_contract

ENGINE_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_PATH = ENGINE_ROOT / "tests" / "golden" / "semantic_lineage_fixtures.json"
DBT_GOLDEN_DIR = ENGINE_ROOT / "tests" / "golden" / "dbt_golden_bundle"
SCHEMA_PATH = ENGINE_ROOT / "contracts" / "semantic-lineage-extension.v1.schema.json"
PYTHON = sys.executable


def _validate_schema(instance: Any, schema_node: dict[str, Any], root: dict[str, Any], path: str = "$") -> None:
    if "$ref" in schema_node:
        ref = schema_node["$ref"]
        target = root["$defs"][ref.split("/", 2)[2]]
        _validate_schema(instance, target, root, path)
        return
    if "anyOf" in schema_node:
        for opt in schema_node["anyOf"]:
            try:
                _validate_schema(instance, opt, root, path)
                return
            except AssertionError:
                continue
        raise AssertionError(f"anyOf failed at {path} for {instance!r}")
    if "const" in schema_node:
        assert instance == schema_node["const"], f"expected {schema_node['const']!r} at {path}, got {instance!r}"
    if "enum" in schema_node:
        assert instance in schema_node["enum"], f"{instance!r} not in {schema_node['enum']!r} at {path}"
    if "type" in schema_node:
        allowed = schema_node["type"] if isinstance(schema_node["type"], list) else [schema_node["type"]]
        matched = False
        for t in allowed:
            if t == "null" and instance is None:
                matched = True
            elif t == "boolean" and isinstance(instance, bool):
                matched = True
            elif t == "integer" and isinstance(instance, int) and not isinstance(instance, bool):
                matched = True
            elif t == "string" and isinstance(instance, str):
                matched = True
            elif t == "array" and isinstance(instance, list):
                matched = True
            elif t == "object" and isinstance(instance, dict):
                matched = True
        assert matched, f"type mismatch at {path}: expected {allowed}, got {type(instance).__name__}"
    if isinstance(instance, str):
        if "minLength" in schema_node:
            assert len(instance) >= schema_node["minLength"], f"minLength failed at {path}"
        if "pattern" in schema_node:
            assert re.match(schema_node["pattern"], instance), f"pattern failed at {path}: {instance!r}"
    if isinstance(instance, int) and not isinstance(instance, bool) and "minimum" in schema_node:
        assert instance >= schema_node["minimum"]
    if isinstance(instance, list) and "items" in schema_node:
        for idx, elem in enumerate(instance):
            _validate_schema(elem, schema_node["items"], root, f"{path}[{idx}]")
    if isinstance(instance, dict):
        props = schema_node.get("properties", {})
        for req_k in schema_node.get("required", []):
            assert req_k in instance, f"missing required key {req_k!r} at {path}"
        addl = schema_node.get("additionalProperties", True)
        for k, v in instance.items():
            if k in props:
                _validate_schema(v, props[k], root, f"{path}.{k}")
            elif addl is False:
                raise AssertionError(f"unexpected property {k!r} at {path}")


def _load_fixtures() -> dict[str, Any]:
    return json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))


def _load_schema() -> dict[str, Any]:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def test_positive_semantic_lineage_polyglot_only_and_idempotent(monkeypatch: pytest.MonkeyPatch) -> None:
    # Prove sqlglot parser backend is NEVER called during semantic lineage analysis.
    import lineage_agent.backends.sqlglot_backend as sg_mod

    def _forbid_sqlglot(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("sqlglot backend must not be invoked by semantic_lineage")

    monkeypatch.setattr(sg_mod.SqlglotBackend, "parse_column_lineage", _forbid_sqlglot)

    fx = _load_fixtures()["positive"]
    schema = _load_schema()

    req = SemanticLineageRequest.model_validate(
        {
            "workspace_id": fx["workspace_id"],
            "authorized_workspaces": [fx["workspace_id"]],
            "created_at": fx["created_at"],
            "catalog_schema": fx["catalog_schema"],
            "mapping_release": fx["mapping_release"],
            "declared_tags": fx["declared_tags"],
            "units": fx["units"],
        }
    )
    first = analyze_semantic_lineage(req)
    second = analyze_semantic_lineage(req)

    # Idempotent retry produces byte-identical canonical JSON and digests.
    assert first.model_dump_json() == second.model_dump_json()
    assert first.artifact_digest == second.artifact_digest
    assert first.status == "OK"
    assert first.promotion_allowed is True
    assert first.parser_backend == "polyglot-sql"
    assert describe_semantic_lineage_contract()["clinical_rule_engine"] is False

    dumped = first.model_dump(mode="json")
    _validate_schema(dumped, schema, schema)

    ver = verify_semantic_lineage_artifact(dumped)
    assert ver.verified is True

    # Verify mapping rules, semantic tags, and transform expressions are linked.
    by_target = {(e.source_identifier, e.target_identifier): e for e in first.transformation_evidence}
    cast_edge = by_target[("raw.lab_feed.raw_numeric_str", "curated.standardized_observation.numeric_value")]
    assert cast_edge.evidence_status == "PROVEN"
    assert cast_edge.dependency_type == "DIRECT"
    assert cast_edge.mapping_rule_id == "rule-numeric-cast"
    assert cast_edge.transform_expression is not None and "CAST" in cast_edge.transform_expression.upper()

    tag_ids = {t.tag_id for t in first.semantic_tags}
    assert {
        "ingest.raw_code",
        "entity.record_identifier",
        "terminology.mapped_code",
        "measure.quantitative_value",
    } <= tag_ids


def test_unsupported_sql_and_missing_schema_yield_explicit_unknown() -> None:
    data = _load_fixtures()
    pos = data["positive"]
    negs = data["negatives"]
    schema = _load_schema()
    prior_ref = UpstreamArtifactRef(
        artifact_id="sem-0123456789abcdef",
        schema_version=SEMANTIC_LINEAGE_CONTRACT_VERSION,
        artifact_digest="sha256:" + "a" * 64,
        role="prior_accepted_release",
    )

    # 1. Unsupported SQL (MERGE) -> explicit UNKNOWN, promotion disallowed, prior release preserved.
    merge_unit = negs["unsupported_merge_sql"]
    merge_req = SemanticLineageRequest.model_validate(
        {
            "workspace_id": pos["workspace_id"],
            "created_at": pos["created_at"],
            "catalog_schema": pos["catalog_schema"],
            "mapping_release": pos["mapping_release"],
            "units": [
                {
                    "unit_id": merge_unit["unit_id"],
                    "dialect": merge_unit["dialect"],
                    "sql": merge_unit["sql"],
                    "expected_targets": merge_unit["expected_targets"],
                }
            ],
            "prior_accepted_release": prior_ref.model_dump(mode="json"),
        }
    )
    merge_art = analyze_semantic_lineage(merge_req)
    assert merge_art.status == "UNKNOWN"
    assert merge_art.promotion_allowed is False
    assert merge_art.preserved_release_ref == prior_ref
    assert all(ev.evidence_status == "UNKNOWN" for ev in merge_art.transformation_evidence)
    assert any("UNSUPPORTED_STATEMENT" in ev.unknown_reasons for ev in merge_art.transformation_evidence)
    _validate_schema(merge_art.model_dump(mode="json"), schema, schema)

    # 2. Missing catalog schema on SELECT * -> explicit UNKNOWN, never PASS.
    star_unit = negs["missing_catalog_schema_star"]
    star_req = SemanticLineageRequest.model_validate(
        {
            "workspace_id": pos["workspace_id"],
            "created_at": pos["created_at"],
            "catalog_schema": None,
            "mapping_release": pos["mapping_release"],
            "units": [
                {
                    "unit_id": star_unit["unit_id"],
                    "dialect": star_unit["dialect"],
                    "sql": star_unit["sql"],
                    "expected_targets": star_unit["expected_targets"],
                }
            ],
            "prior_accepted_release": prior_ref.model_dump(mode="json"),
        }
    )
    star_art = analyze_semantic_lineage(star_req)
    assert star_art.status == "UNKNOWN"
    assert star_art.promotion_allowed is False
    assert star_art.preserved_release_ref == prior_ref
    assert any("MISSING_SCHEMA" in ev.unknown_reasons for ev in star_art.transformation_evidence)


def test_fail_closed_auth_digest_version_tamper_and_rollback(monkeypatch: pytest.MonkeyPatch) -> None:
    data = _load_fixtures()
    pos = data["positive"]
    negs = data["negatives"]
    prior_ref = UpstreamArtifactRef(
        artifact_id="sem-fedcba9876543210",
        schema_version=SEMANTIC_LINEAGE_CONTRACT_VERSION,
        artifact_digest="sha256:" + "b" * 64,
        role="prior_accepted_release",
    )

    # Unauthorized workspace rejected, prior release preserved.
    unauth = negs["unauthorized_workspace"]
    with pytest.raises(SemanticLineageError) as exc_info:
        analyze_semantic_lineage(
            SemanticLineageRequest.model_validate(
                {
                    "workspace_id": unauth["workspace_id"],
                    "authorized_workspaces": unauth["authorized_workspaces"],
                    "catalog_schema": pos["catalog_schema"],
                    "mapping_release": pos["mapping_release"],
                    "units": pos["units"],
                    "prior_accepted_release": prior_ref.model_dump(mode="json"),
                }
            )
        )
    assert exc_info.value.code == unauth["expected_error_code"]
    assert exc_info.value.preserved_release_ref == prior_ref

    # Tampered upstream digest rejected.
    tamp = negs["tampered_upstream_digest"]
    with pytest.raises(SemanticLineageError) as exc_tamp:
        analyze_semantic_lineage(
            SemanticLineageRequest.model_validate(
                {
                    "workspace_id": pos["workspace_id"],
                    "catalog_schema": pos["catalog_schema"],
                    "mapping_release": pos["mapping_release"],
                    "units": pos["units"],
                    "upstream_references": [tamp["upstream_reference"]],
                    "verified_upstream_digests": {
                        tamp["upstream_reference"]["artifact_id"]: tamp["expected_actual_digest"]
                    },
                    "prior_accepted_release": prior_ref.model_dump(mode="json"),
                }
            )
        )
    assert exc_tamp.value.code == tamp["expected_error_code"]
    assert exc_tamp.value.preserved_release_ref == prior_ref

    # Unsupported schema_version rejected.
    ver_neg = negs["unsupported_schema_version"]
    with pytest.raises(SemanticLineageError) as exc_ver:
        analyze_semantic_lineage(
            SemanticLineageRequest.model_validate(
                {
                    "workspace_id": pos["workspace_id"],
                    "requested_schema_version": ver_neg["requested_schema_version"],
                    "catalog_schema": pos["catalog_schema"],
                    "mapping_release": pos["mapping_release"],
                    "units": pos["units"],
                    "prior_accepted_release": prior_ref.model_dump(mode="json"),
                }
            )
        )
    assert exc_ver.value.code == ver_neg["expected_error_code"]

    # Feature-flag rollback disables adapter cleanly without touching core parser.
    monkeypatch.setenv(SEMANTIC_LINEAGE_ENABLE_ENV, "0")
    with pytest.raises(SemanticLineageError) as exc_dis:
        analyze_semantic_lineage(
            SemanticLineageRequest.model_validate(
                {
                    "workspace_id": pos["workspace_id"],
                    "catalog_schema": pos["catalog_schema"],
                    "mapping_release": pos["mapping_release"],
                    "units": pos["units"],
                    "prior_accepted_release": prior_ref.model_dump(mode="json"),
                }
            )
        )
    assert exc_dis.value.code == "SEMANTIC_LINEAGE_DISABLED"
    assert exc_dis.value.preserved_release_ref == prior_ref
    monkeypatch.setenv(SEMANTIC_LINEAGE_ENABLE_ENV, "1")

    # Tampered artifact fails offline verification.
    good = analyze_semantic_lineage(
        SemanticLineageRequest.model_validate(
            {
                "workspace_id": pos["workspace_id"],
                "created_at": pos["created_at"],
                "catalog_schema": pos["catalog_schema"],
                "mapping_release": pos["mapping_release"],
                "units": pos["units"],
            }
        )
    ).model_dump(mode="json")
    tampered = copy.deepcopy(good)
    tampered["status"] = "UNKNOWN"
    tampered["promotion_allowed"] = True
    ver_bad = verify_semantic_lineage_artifact(tampered)
    assert ver_bad.verified is False
    assert "SEMANTIC_DIGEST_MISMATCH" in ver_bad.reason_codes
    assert "SEMANTIC_UNKNOWN_PROMOTION_FORBIDDEN" in ver_bad.reason_codes


def test_dbt_snapshot_upstream_integration_and_cli_mcp_parity(tmp_path: Path) -> None:
    dbt_req = DbtProjectAnalysisRequest(
        project_id="proj_golden_001",
        revision="rev-sem-1",
        target_id="prod_pg",
        dialect="postgres",
        bundle_dir=str(DBT_GOLDEN_DIR),
        completeness_declaration="complete",
    )
    dbt_snap = analyze_dbt_project(dbt_req)

    pos = _load_fixtures()["positive"]
    request_payload = {
        "workspace_id": pos["workspace_id"],
        "created_at": pos["created_at"],
        "catalog_schema": pos["catalog_schema"],
        "mapping_release": pos["mapping_release"],
        "declared_tags": pos["declared_tags"],
        "units": pos["units"],
        "dbt_snapshot": dbt_snap.model_dump(mode="json"),
        "verified_upstream_digests": {dbt_snap.evidence_id: dbt_snap.snapshot_id},
    }

    py_art = analyze_semantic_lineage(SemanticLineageRequest.model_validate(request_payload))
    assert any(r.role == "dbt_snapshot" and r.artifact_id == dbt_snap.evidence_id for r in py_art.upstream_references)

    # CLI parity
    req_file = tmp_path / "sem_req.json"
    req_file.write_text(json.dumps(request_payload), encoding="utf-8")
    proc = subprocess.run(
        [PYTHON, "-m", "lineage_agent", "semantic", "analyze", "--request-json", str(req_file)],
        cwd=ENGINE_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    cli_art = json.loads(proc.stdout)
    assert cli_art["artifact_digest"] == py_art.artifact_digest

    # MCP parity
    assert describe_mcp_contract()["referencedContracts"]["semanticLineage"] == SEMANTIC_LINEAGE_CONTRACT_VERSION
    mcp_resp = call_tool(
        "analyze_semantic_lineage",
        {"request": request_payload},
        TrustedMcpContext(tenant=pos["workspace_id"]),
    )
    assert mcp_resp["status"] == "OK"
    assert mcp_resp["action"] == "CONTINUE"
    assert mcp_resp["result"]["artifact_digest"] == py_art.artifact_digest
