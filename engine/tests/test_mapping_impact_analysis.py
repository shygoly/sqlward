"""Acceptance tests for ``mapping-impact-analysis/v1`` (OpenSpec ``implement-mapping-impact-analysis``).

Demonstrates changed lab mapping & model release impact across ``DIRECT``, ``INDIRECT``,
and ``UNKNOWN`` affected fields, models, quality checks, and downstream consumers while
proving ``causal_proof_claimed == False`` and ``Unknown is not PASS``.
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
    MAPPING_IMPACT_CONTRACT_VERSION,
    MAPPING_IMPACT_ENABLE_ENV,
    MappingImpactError,
    MappingImpactRequest,
    OmopLineageProfileRequest,
    UpstreamArtifactRef,
    analyze_mapping_impact,
    analyze_omop_lineage_profile,
    describe_mapping_impact_contract,
    verify_mapping_impact_artifact,
)
from lineage_agent.mcp_tools import TrustedMcpContext, call_tool, describe_mcp_contract

ENGINE_ROOT = Path(__file__).resolve().parents[1]
OMOP_FIXTURES_PATH = ENGINE_ROOT / "tests" / "golden" / "omop_six_table_fixtures.json"
IMPACT_FIXTURES_PATH = ENGINE_ROOT / "tests" / "golden" / "mapping_impact_fixtures.json"
SCHEMA_PATH = ENGINE_ROOT / "contracts" / "mapping-impact-analysis.v1.schema.json"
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


def _build_base_and_head_inputs() -> dict[str, Any]:
    omop_fx = json.loads(OMOP_FIXTURES_PATH.read_text(encoding="utf-8"))
    imp_fx = json.loads(IMPACT_FIXTURES_PATH.read_text(encoding="utf-8"))

    base_map = copy.deepcopy(omop_fx["mapping_release"])
    head_map = copy.deepcopy(omop_fx["mapping_release"])
    head_map["release_version"] = imp_fx["head_mapping_release_override"]["release_version"]
    for r in head_map["rules"]:
        if r["rule_id"] == imp_fx["head_mapping_release_override"]["modified_rule_id"]:
            r["rule_version"] = imp_fx["head_mapping_release_override"]["modified_rule_version"]

    base_omop = analyze_omop_lineage_profile(
        OmopLineageProfileRequest.model_validate(
            {
                "workspace_id": omop_fx["workspace_id"],
                "created_at": omop_fx["created_at"],
                "external_omop_profile": omop_fx["external_omop_profile"],
                "mapping_release": base_map,
                "dbt_bundle": omop_fx["dbt_bundle"],
            }
        )
    )
    head_omop = analyze_omop_lineage_profile(
        OmopLineageProfileRequest.model_validate(
            {
                "workspace_id": omop_fx["workspace_id"],
                "created_at": imp_fx["created_at"],
                "external_omop_profile": omop_fx["external_omop_profile"],
                "mapping_release": head_map,
                "dbt_bundle": omop_fx["dbt_bundle"],
            }
        )
    )
    return {
        "imp_fx": imp_fx,
        "base_map": base_map,
        "head_map": head_map,
        "base_omop": base_omop,
        "head_omop": head_omop,
    }


def test_changed_lab_mapping_identifies_direct_and_indirect_models_fields_and_checks() -> None:
    ctx = _build_base_and_head_inputs()
    imp_fx = ctx["imp_fx"]
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    req = MappingImpactRequest.model_validate(
        {
            "workspace_id": imp_fx["workspace_id"],
            "authorized_workspaces": [imp_fx["workspace_id"]],
            "created_at": imp_fx["created_at"],
            "base_omop_profile": ctx["base_omop"].model_dump(mode="json"),
            "head_omop_profile": ctx["head_omop"].model_dump(mode="json"),
            "base_mapping_release": ctx["base_map"],
            "head_mapping_release": ctx["head_map"],
            "base_model_release": imp_fx["base_model_release"],
            "head_model_release": imp_fx["head_model_release"],
            "downstream_model_edges": imp_fx["downstream_topology"]["model_edges"],
            "quality_checks": imp_fx["downstream_topology"]["quality_checks"],
            "declared_unknown_consumers": [],
        }
    )
    art = analyze_mapping_impact(req)
    retry = analyze_mapping_impact(req)

    assert art.model_dump_json() == retry.model_dump_json()
    assert art.status == "OK"
    assert art.promotion_allowed is True
    assert art.causal_proof_claimed is False
    assert "not causal proof" in art.non_causal_disclaimer
    assert describe_mapping_impact_contract()["causal_proof_claimed"] is False

    dumped = art.model_dump(mode="json")
    _validate_schema(dumped, schema, schema)
    assert verify_mapping_impact_artifact(dumped).verified is True

    assert art.mapping_diff.modified_rules == ["rule-lab-concept"]
    assert art.model_diff.modified_models == ["model.omop_synth.measurement.v2"]

    models_by_id = {m.model_unique_id: m for m in art.affected_models}
    assert models_by_id["model.omop_synth.measurement.v2"].impact_classification == "DIRECT"
    assert models_by_id["model.omop_synth.cohort_lab_summary.v1"].impact_classification == "INDIRECT"

    fields_by_id = {f.field_identifier: f for f in art.affected_fields}
    assert fields_by_id["omop_cdm.measurement.measurement_concept_id"].impact_classification == "DIRECT"
    assert fields_by_id["omop_mart.cohort_lab_summary.measurement_concept_id"].impact_classification == "INDIRECT"

    checks_by_id = {c.check_id: c for c in art.affected_quality_checks}
    assert checks_by_id["test.omop_synth.accepted_values_measurement_concept_id"].impact_classification == "DIRECT"
    assert checks_by_id["test.omop_synth.not_null_cohort_lab_summary_concept_id"].impact_classification == "INDIRECT"
    assert "rule:rule-lab-concept" in art.downstream_evidence_refs


def test_unknown_consumers_block_promotion_and_preserve_prior_release() -> None:
    ctx = _build_base_and_head_inputs()
    imp_fx = ctx["imp_fx"]
    prior_ref = UpstreamArtifactRef(
        artifact_id="mimp-1122334455667788",
        schema_version=MAPPING_IMPACT_CONTRACT_VERSION,
        artifact_digest="sha256:" + "e" * 64,
        role="prior_accepted_release",
    )

    art = analyze_mapping_impact(
        MappingImpactRequest.model_validate(
            {
                "workspace_id": imp_fx["workspace_id"],
                "created_at": imp_fx["created_at"],
                "base_omop_profile": ctx["base_omop"].model_dump(mode="json"),
                "head_omop_profile": ctx["head_omop"].model_dump(mode="json"),
                "base_mapping_release": ctx["base_map"],
                "head_mapping_release": ctx["head_map"],
                "base_model_release": imp_fx["base_model_release"],
                "head_model_release": imp_fx["head_model_release"],
                "downstream_model_edges": imp_fx["downstream_topology"]["model_edges"],
                "quality_checks": imp_fx["downstream_topology"]["quality_checks"],
                "declared_unknown_consumers": [imp_fx["downstream_topology"]["unknown_consumer_case"]],
                "prior_accepted_release": prior_ref.model_dump(mode="json"),
            }
        )
    )
    assert art.status == "UNKNOWN"
    assert art.promotion_allowed is False
    assert art.preserved_release_ref == prior_ref
    assert len(art.unknown_consumers) == 1
    assert art.unknown_consumers[0].consumer_id == "exposure.omop_synth.ungrounded_research_extract"
    assert art.causal_proof_claimed is False


def test_fail_closed_auth_tamper_rollback_and_cli_mcp_parity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    ctx = _build_base_and_head_inputs()
    imp_fx = ctx["imp_fx"]
    prior_ref = UpstreamArtifactRef(
        artifact_id="mimp-aabbccddeeff0011",
        schema_version=MAPPING_IMPACT_CONTRACT_VERSION,
        artifact_digest="sha256:" + "f" * 64,
        role="prior_accepted_release",
    )

    # Unauthorized workspace rejected.
    with pytest.raises(MappingImpactError) as exc_ws:
        analyze_mapping_impact(
            MappingImpactRequest.model_validate(
                {
                    "workspace_id": imp_fx["negatives"]["unauthorized_workspace"],
                    "authorized_workspaces": [imp_fx["workspace_id"]],
                    "base_omop_profile": ctx["base_omop"].model_dump(mode="json"),
                    "head_omop_profile": ctx["head_omop"].model_dump(mode="json"),
                    "base_mapping_release": ctx["base_map"],
                    "head_mapping_release": ctx["head_map"],
                    "base_model_release": imp_fx["base_model_release"],
                    "head_model_release": imp_fx["head_model_release"],
                    "prior_accepted_release": prior_ref.model_dump(mode="json"),
                }
            )
        )
    assert exc_ws.value.code == "MAPPING_IMPACT_WORKSPACE_UNAUTHORIZED"
    assert exc_ws.value.preserved_release_ref == prior_ref

    # Tampered OMOP profile digest rejected.
    tampered_omop = ctx["head_omop"].model_dump(mode="json")
    tampered_omop["status"] = "UNKNOWN"
    with pytest.raises(MappingImpactError) as exc_tamp:
        analyze_mapping_impact(
            MappingImpactRequest.model_validate(
                {
                    "workspace_id": imp_fx["workspace_id"],
                    "base_omop_profile": ctx["base_omop"].model_dump(mode="json"),
                    "head_omop_profile": tampered_omop,
                    "base_mapping_release": ctx["base_map"],
                    "head_mapping_release": ctx["head_map"],
                    "base_model_release": imp_fx["base_model_release"],
                    "head_model_release": imp_fx["head_model_release"],
                }
            )
        )
    assert exc_tamp.value.code == "MAPPING_IMPACT_UPSTREAM_DIGEST_MISMATCH"

    # Rollback disable switch.
    monkeypatch.setenv(MAPPING_IMPACT_ENABLE_ENV, "0")
    with pytest.raises(MappingImpactError) as exc_dis:
        analyze_mapping_impact(
            MappingImpactRequest.model_validate(
                {
                    "workspace_id": imp_fx["workspace_id"],
                    "base_omop_profile": ctx["base_omop"].model_dump(mode="json"),
                    "head_omop_profile": ctx["head_omop"].model_dump(mode="json"),
                    "base_mapping_release": ctx["base_map"],
                    "head_mapping_release": ctx["head_map"],
                    "base_model_release": imp_fx["base_model_release"],
                    "head_model_release": imp_fx["head_model_release"],
                }
            )
        )
    assert exc_dis.value.code == "MAPPING_IMPACT_DISABLED"
    monkeypatch.setenv(MAPPING_IMPACT_ENABLE_ENV, "1")

    # CLI & MCP parity.
    payload = {
        "workspace_id": imp_fx["workspace_id"],
        "created_at": imp_fx["created_at"],
        "base_omop_profile": ctx["base_omop"].model_dump(mode="json"),
        "head_omop_profile": ctx["head_omop"].model_dump(mode="json"),
        "base_mapping_release": ctx["base_map"],
        "head_mapping_release": ctx["head_map"],
        "base_model_release": imp_fx["base_model_release"],
        "head_model_release": imp_fx["head_model_release"],
        "downstream_model_edges": imp_fx["downstream_topology"]["model_edges"],
        "quality_checks": imp_fx["downstream_topology"]["quality_checks"],
    }
    py_art = analyze_mapping_impact(MappingImpactRequest.model_validate(payload))
    req_file = tmp_path / "mimp_req.json"
    req_file.write_text(json.dumps(payload), encoding="utf-8")
    proc = subprocess.run(
        [PYTHON, "-m", "lineage_agent", "mapping-impact", "analyze", "--request-json", str(req_file)],
        cwd=ENGINE_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    cli_art = json.loads(proc.stdout)
    assert cli_art["artifact_digest"] == py_art.artifact_digest

    assert describe_mcp_contract()["referencedContracts"]["mappingImpact"] == MAPPING_IMPACT_CONTRACT_VERSION
    mcp_resp = call_tool(
        "analyze_mapping_impact",
        {"request": payload},
        TrustedMcpContext(tenant=imp_fx["workspace_id"]),
    )
    assert mcp_resp["status"] == "OK"
    assert mcp_resp["result"]["artifact_digest"] == py_art.artifact_digest
