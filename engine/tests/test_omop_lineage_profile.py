"""Acceptance tests for ``omop-lineage-profile/v1`` (OpenSpec ``implement-omop-lineage-profile``).

Validates the synthetic six-table OMOP CDM 5.4 fixture over ``dbt-project-analysis/v1`` and
``semantic-lineage-extension/v1``, proves strict separation of ``static_inference`` from
``observed_execution``, and verifies that unknown edges are never fabricated.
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
    OMOP_PROFILE_CONTRACT_VERSION,
    OMOP_PROFILE_ENABLE_ENV,
    OmopLineageProfileRequest,
    OmopProfileError,
    UpstreamArtifactRef,
    analyze_omop_lineage_profile,
    describe_omop_profile_contract,
    verify_omop_lineage_artifact,
)
from lineage_agent.mcp_tools import TrustedMcpContext, call_tool, describe_mcp_contract

ENGINE_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_PATH = ENGINE_ROOT / "tests" / "golden" / "omop_six_table_fixtures.json"
SCHEMA_PATH = ENGINE_ROOT / "contracts" / "omop-lineage-profile.v1.schema.json"
PYTHON = sys.executable


def _validate_schema(instance: Any, schema_node: dict[str, Any], root: dict[str, Any], path: str = "$") -> None:
    if "$ref" in schema_node:
        target = root["$defs"][schema_node["$ref"].split("/", 2)[2]]
        _validate_schema(instance, target, root, path)
        return
    if "anyOf" in schema_node:
        for opt in schema_node["anyOf"]:
            try:
                _validate_schema(instance, opt, root, path)
                return
            except AssertionError:
                continue
        raise AssertionError(f"anyOf failed at {path}")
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
            elif t == "number" and isinstance(instance, (int, float)) and not isinstance(instance, bool):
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
            assert len(instance) >= schema_node["minLength"]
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


def test_six_table_omop_measurement_lineage_and_static_vs_observed_separation() -> None:
    fx = _load_fixtures()
    schema = _load_schema()

    req = OmopLineageProfileRequest.model_validate(
        {
            "workspace_id": fx["workspace_id"],
            "authorized_workspaces": [fx["workspace_id"]],
            "created_at": fx["created_at"],
            "external_omop_profile": fx["external_omop_profile"],
            "mapping_release": fx["mapping_release"],
            "dbt_bundle": fx["dbt_bundle"],
        }
    )
    art = analyze_omop_lineage_profile(req)
    retry = analyze_omop_lineage_profile(req)

    assert art.model_dump_json() == retry.model_dump_json()
    assert art.status == "OK"
    assert art.promotion_allowed is True
    assert art.domain_profile.cdm_version == "5.4"
    assert art.domain_profile.table_count == 6
    assert art.non_claims.full_cdm_compliance_claimed is False
    assert art.non_claims.vocabulary_distribution_claimed is False
    assert art.non_claims.observed_execution_proves_lineage is False
    assert describe_omop_profile_contract()["full_cdm_compliance_claimed"] is False

    dumped = art.model_dump(mode="json")
    _validate_schema(dumped, schema, schema)
    assert verify_omop_lineage_artifact(dumped).verified is True

    # Trace measurement source to target with expression, mapping version, and model version.
    meas_edges = {
        (e.source_field, e.omop_field): e
        for e in art.static_inference.field_edges
        if e.omop_table == "measurement" and e.dependency_type == "DIRECT"
    }
    val_edge = meas_edges[("ehr_raw.src_lab_result.raw_val", "value_as_number")]
    assert val_edge.evidence_status == "PROVEN"
    assert val_edge.model_version == "2"
    assert val_edge.mapping_release_id == "maprel-omop-lab"
    assert val_edge.mapping_version == "2026.01.0"
    assert val_edge.mapping_rule_id == "rule-lab-value-cast"
    assert val_edge.transform_expression is not None and "CAST" in val_edge.transform_expression.upper()

    concept_edge = meas_edges[("ehr_raw.src_lab_result.lab_concept_code", "measurement_concept_id")]
    assert concept_edge.evidence_status == "PROVEN"
    assert concept_edge.mapping_rule_id == "rule-lab-concept"

    # Observed execution records measurement.v2 as "error" without suppressing static inference.
    runs = {r.node_unique_id: r for r in art.observed_execution.runs}
    assert runs["model.omop_synth.measurement.v2"].execution_status == "error"
    assert runs["model.omop_synth.measurement.v2"].observation_only is True


def test_unknown_edges_never_fabricated_even_when_observed_run_succeeds() -> None:
    fx = _load_fixtures()
    prior_ref = UpstreamArtifactRef(
        artifact_id="omop-0011223344556677",
        schema_version=OMOP_PROFILE_CONTRACT_VERSION,
        artifact_digest="sha256:" + "c" * 64,
        role="prior_accepted_release",
    )

    bad_bundle = copy.deepcopy(fx["dbt_bundle"])
    bad_bundle["manifest"]["nodes"]["model.omop_synth.measurement.v2"]["compiled_code"] = fx["negatives"][
        "unprovable_measurement_sql"
    ]
    # Even if run_results claims "success", static OMOP edges must stay UNKNOWN and never fabricate PASS.
    for r in bad_bundle["run_results"]["results"]:
        if r["unique_id"] == "model.omop_synth.measurement.v2":
            r["status"] = "success"

    art = analyze_omop_lineage_profile(
        OmopLineageProfileRequest.model_validate(
            {
                "workspace_id": fx["workspace_id"],
                "created_at": fx["created_at"],
                "external_omop_profile": fx["external_omop_profile"],
                "mapping_release": fx["mapping_release"],
                "dbt_bundle": bad_bundle,
                "prior_accepted_release": prior_ref.model_dump(mode="json"),
            }
        )
    )
    assert art.status == "UNKNOWN"
    assert art.promotion_allowed is False
    assert art.preserved_release_ref == prior_ref
    meas_edges = [e for e in art.static_inference.field_edges if e.omop_table == "measurement"]
    assert meas_edges
    assert all(e.evidence_status == "UNKNOWN" for e in meas_edges)
    runs = {r.node_unique_id: r for r in art.observed_execution.runs}
    assert runs["model.omop_synth.measurement.v2"].execution_status == "success"


def test_omop_fail_closed_cdm_version_auth_digest_and_cli_mcp_parity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fx = _load_fixtures()
    prior_ref = UpstreamArtifactRef(
        artifact_id="omop-8899aabbccddeeff",
        schema_version=OMOP_PROFILE_CONTRACT_VERSION,
        artifact_digest="sha256:" + "d" * 64,
        role="prior_accepted_release",
    )

    # Unsupported CDM version 5.3 rejected.
    bad_profile = copy.deepcopy(fx["external_omop_profile"])
    bad_profile["cdm_version"] = fx["negatives"]["unsupported_cdm_version"]
    with pytest.raises(OmopProfileError) as exc_cdm:
        analyze_omop_lineage_profile(
            OmopLineageProfileRequest.model_validate(
                {
                    "workspace_id": fx["workspace_id"],
                    "external_omop_profile": bad_profile,
                    "mapping_release": fx["mapping_release"],
                    "dbt_bundle": fx["dbt_bundle"],
                    "prior_accepted_release": prior_ref.model_dump(mode="json"),
                }
            )
        )
    assert exc_cdm.value.code == "OMOP_UNSUPPORTED_CDM_VERSION"
    assert exc_cdm.value.preserved_release_ref == prior_ref

    # Unauthorized workspace rejected.
    with pytest.raises(OmopProfileError) as exc_ws:
        analyze_omop_lineage_profile(
            OmopLineageProfileRequest.model_validate(
                {
                    "workspace_id": fx["negatives"]["unauthorized_workspace"],
                    "authorized_workspaces": [fx["workspace_id"]],
                    "external_omop_profile": fx["external_omop_profile"],
                    "mapping_release": fx["mapping_release"],
                    "dbt_bundle": fx["dbt_bundle"],
                    "prior_accepted_release": prior_ref.model_dump(mode="json"),
                }
            )
        )
    assert exc_ws.value.code == "OMOP_WORKSPACE_UNAUTHORIZED"

    # Rollback disable switch.
    monkeypatch.setenv(OMOP_PROFILE_ENABLE_ENV, "0")
    with pytest.raises(OmopProfileError) as exc_dis:
        analyze_omop_lineage_profile(
            OmopLineageProfileRequest.model_validate(
                {
                    "workspace_id": fx["workspace_id"],
                    "external_omop_profile": fx["external_omop_profile"],
                    "mapping_release": fx["mapping_release"],
                    "dbt_bundle": fx["dbt_bundle"],
                }
            )
        )
    assert exc_dis.value.code == "OMOP_PROFILE_DISABLED"
    monkeypatch.setenv(OMOP_PROFILE_ENABLE_ENV, "1")

    # CLI & MCP parity.
    payload = {
        "workspace_id": fx["workspace_id"],
        "created_at": fx["created_at"],
        "external_omop_profile": fx["external_omop_profile"],
        "mapping_release": fx["mapping_release"],
        "dbt_bundle": fx["dbt_bundle"],
    }
    py_art = analyze_omop_lineage_profile(OmopLineageProfileRequest.model_validate(payload))
    req_file = tmp_path / "omop_req.json"
    req_file.write_text(json.dumps(payload), encoding="utf-8")
    proc = subprocess.run(
        [PYTHON, "-m", "lineage_agent", "omop", "analyze", "--request-json", str(req_file)],
        cwd=ENGINE_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    cli_art = json.loads(proc.stdout)
    assert cli_art["artifact_digest"] == py_art.artifact_digest

    assert describe_mcp_contract()["referencedContracts"]["omopProfile"] == OMOP_PROFILE_CONTRACT_VERSION
    mcp_resp = call_tool(
        "analyze_omop_lineage_profile",
        {"request": payload},
        TrustedMcpContext(tenant=fx["workspace_id"]),
    )
    assert mcp_resp["status"] == "OK"
    assert mcp_resp["result"]["artifact_digest"] == py_art.artifact_digest
