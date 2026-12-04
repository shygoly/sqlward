"""Contract, golden-graph, negative-graph, security, and CLI tests for robot-artifact-lineage/v1.

100% self-contained within ``engine/`` (no imports from ``benchmarks/``,
``evidence/``, or ``openspec/``; no network or database access).
"""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from lineage_agent import (
    CANONICAL_DATAOPS_RELATIONS,
    PROVENANCE_NON_CAUSAL_NOTE,
    ROBOT_LINEAGE_CONTRACT_VERSION,
    TYPED_EXTENSION_RELATIONS,
    ImpactQuery,
    ParseColumnRequest,
    RobotArtifactLineageAdapter,
    RobotArtifactLineageConfig,
    compute_snapshot_digest,
    describe_robot_lineage_contract,
    parse_column_lineage,
    query_robot_impact,
    seal_graph_snapshot,
    validate_robot_snapshot,
)
from lineage_agent.cli import main as cli_main

ENGINE_ROOT = Path(__file__).resolve().parents[1]
ROBOT_SCHEMA_PATH = ENGINE_ROOT / "contracts" / "robot-artifact-lineage.v1.schema.json"
ROBOT_ADAPTER_SRC = ENGINE_ROOT / "lineage_agent" / "robot_adapter.py"

BASE_TIME = "2026-12-02T12:00:00Z"
FRESH_AS_OF = "2026-12-02T12:05:00Z"
STALE_AS_OF = "2026-12-02T13:30:00Z"


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _node(
    node_id: str,
    kind: str,
    *,
    project_id: str = "proj-robotics-a",
    owner_system: str = "robot-dataops",
    version: str = "1.0.0",
    rights_scope: str = "proj-robotics-a:read",
    status: str = "active",
    sql_lineage_evidence_ref: str | None = None,
) -> dict[str, Any]:
    return {
        "project_id": project_id,
        "owner_system": owner_system,
        "node_id": node_id,
        "kind": kind,
        "version": version,
        "artifact_sha256": _sha(f"artifact:{project_id}:{node_id}:{version}"),
        "evidence_ref": f"ev://robot-dataops/{project_id}/{node_id}",
        "rights_scope": rights_scope,
        "status": status,
        "sql_lineage_evidence_ref": sql_lineage_evidence_ref,
    }


def _edge(
    from_ref: str,
    relation: str,
    to_ref: str,
    *,
    verification_status: str = "verified",
    origin: str = "robot-dataops:registry",
    actor: str = "svc-dataops-pipeline",
    observed_at: str = BASE_TIME,
    valid_from: str = BASE_TIME,
    retracted: bool = False,
    event_sequence: int | None = None,
    evidence_salt: str = "v1",
) -> dict[str, Any]:
    return {
        "from_ref": from_ref,
        "relation": relation,
        "to_ref": to_ref,
        "origin": origin,
        "actor": actor,
        "observed_at": observed_at,
        "valid_from": valid_from,
        "evidence_sha": _sha(f"edge:{from_ref}:{relation}:{to_ref}:{evidence_salt}"),
        "verification_status": verification_status,
        "retracted": retracted,
        "event_sequence": event_sequence,
    }


def _build_golden_snapshot() -> dict[str, Any]:
    """Full synthetic golden chain:
    CalibrationVersion + Stream -> Episode -> Derived -> Transformed -> QC ->
    DatasetRelease -> Checkpoint -> ModelArtifact -> EvaluationRun -> Change
    """
    nodes = [
        _node("cal-imu-v1", "CalibrationVersion", version="2026.12.1"),
        _node("stream-rgb-001", "Stream"),
        _node("ep-001", "Episode"),
        _node("derived-001", "DerivedArtifact"),
        _node("xform-001", "TransformedArtifact"),
        _node("qc-001", "QCAssessment"),
        _node(
            "ds-rel-001",
            "DatasetRelease",
            sql_lineage_evidence_ref=f"sha256:{_sha('sql-lineage-receipt:ds-rel-001')}",
        ),
        _node("ckpt-001", "Checkpoint"),
        _node("model-001", "ModelArtifact"),
        _node("eval-001", "EvaluationRun"),
        _node("chg-001", "Change"),
    ]
    edges = [
        _edge("ep-001", "USES_CALIBRATION", "cal-imu-v1", event_sequence=1),
        _edge("stream-rgb-001", "OBSERVED_IN", "ep-001", event_sequence=2),
        _edge("derived-001", "DERIVED_FROM", "ep-001", event_sequence=3),
        _edge("xform-001", "DERIVED_FROM", "derived-001", event_sequence=4),
        _edge("xform-001", "QC_ASSESSED_BY", "qc-001", event_sequence=5),
        _edge("xform-001", "INCLUDED_IN", "ds-rel-001", event_sequence=6),
        _edge("qc-001", "INCLUDED_IN", "ds-rel-001", event_sequence=7),
        _edge("ckpt-001", "TRAINED_ON", "ds-rel-001", event_sequence=8),
        _edge("model-001", "DERIVED_FROM", "ckpt-001", event_sequence=9),
        _edge("model-001", "TRAINED_ON", "ds-rel-001", event_sequence=10),
        _edge("model-001", "EVALUATED_BY", "eval-001", event_sequence=11),
        _edge("eval-001", "MOTIVATED", "chg-001", event_sequence=12),
    ]
    return seal_graph_snapshot(
        {
            "schema_version": ROBOT_LINEAGE_CONTRACT_VERSION,
            "source_engine": "robot-dataops",
            "source_project": "proj-robotics-a",
            "snapshot_id": "snap-golden-001",
            "watermark_revision": 12,
            "previous_watermark_revision": 11,
            "captured_at": BASE_TIME,
            "max_age_seconds": 900.0,
            "snapshot_status": "active",
            "nodes": nodes,
            "edges": edges,
        }
    ).model_dump(mode="json")


def _enabled_config(**overrides: Any) -> RobotArtifactLineageConfig:
    return RobotArtifactLineageConfig(enable_robot_adapter=True, **overrides)


# ---------------------------------------------------------------------------
# 1. Contract schema, metadata, and architectural decoupling
# ---------------------------------------------------------------------------


def test_contract_schema_file_and_metadata_align() -> None:
    schema = json.loads(ROBOT_SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["x-contract-version"] == ROBOT_LINEAGE_CONTRACT_VERSION

    defs = schema["$defs"]
    for required_def in (
        "ArtifactNode",
        "ArtifactEdge",
        "GraphSnapshot",
        "ImpactQuery",
        "ImpactResult",
        "SnapshotValidationResult",
    ):
        assert required_def in defs

    relation_enum = set(defs["EdgeRelation"]["enum"])
    assert set(CANONICAL_DATAOPS_RELATIONS).issubset(relation_enum)
    assert set(TYPED_EXTENSION_RELATIONS).issubset(relation_enum)
    assert {"USES_CALIBRATION", "USES_MODEL", "USES_SCENE", "USES_POLICY"}.issubset(relation_enum)

    authority = schema["x-source-authority"]
    assert authority["authoritative_owner"] == "robot-dataops"
    assert authority["mutations_permitted"] is False
    assert authority["sql_execution_permitted"] is False
    assert authority["direct_database_access_permitted"] is False
    assert authority["causal_proof_claimed"] is False
    assert authority["provenance_note"] == PROVENANCE_NON_CAUSAL_NOTE

    contract = describe_robot_lineage_contract()
    assert contract["contractVersion"] == ROBOT_LINEAGE_CONTRACT_VERSION
    assert contract["causalProofClaimed"] is False
    assert contract["provenanceNote"] == PROVENANCE_NON_CAUSAL_NOTE
    assert set(contract["canonicalRelations"]) == set(CANONICAL_DATAOPS_RELATIONS)
    assert set(contract["typedExtensionRelations"]) == set(TYPED_EXTENSION_RELATIONS)


def test_robot_adapter_is_decoupled_from_sql_parser_and_network_or_db() -> None:
    tree = ast.parse(ROBOT_ADAPTER_SRC.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imported.add(node.module.split(".")[0])

    forbidden = {
        "parser",
        "grounding",
        "policy",
        "backends",
        "sqlglot",
        "sqlite3",
        "urllib",
        "http",
        "socket",
        "subprocess",
        "httpx",
        "requests",
    }
    assert imported.isdisjoint(forbidden), f"forbidden imports found: {imported & forbidden}"


# ---------------------------------------------------------------------------
# 2. Golden chain & calibration revocation impact
# ---------------------------------------------------------------------------


def test_golden_chain_validation_and_forward_calibration_revocation_impact() -> None:
    snapshot = _build_golden_snapshot()
    cfg = _enabled_config()

    val = validate_robot_snapshot(snapshot, config=cfg, as_of=FRESH_AS_OF, expected_min_revision=10)
    assert val.valid is True
    assert val.status == "OK"
    assert val.snapshot_id == "snap-golden-001"
    assert val.source_snapshot_hash == compute_snapshot_digest(snapshot)
    assert val.freshness.state == "fresh"
    assert val.node_count == 11
    assert val.edge_count == 12
    assert val.verification_counts == {"verified": 12, "declared": 0, "unknown": 0}
    assert val.causalProofClaimed is False
    assert val.provenanceNote == PROVENANCE_NON_CAUSAL_NOTE

    query = ImpactQuery(
        root_refs=("cal-imu-v1",),
        direction="descendants",
        snapshot_id="snap-golden-001",
        expected_min_revision=12,
        authorized_project_id="proj-robotics-a",
        allowed_rights_scopes=("proj-robotics-a:read",),
        as_of=FRESH_AS_OF,
    )
    res = query_robot_impact(snapshot, query, config=cfg)
    assert res.status == "OK"
    assert res.source_snapshot_hash == snapshot["input_digest"]
    assert res.freshness.state == "fresh"
    assert res.truncated is False
    assert res.cycle_detected is False
    assert res.redacted_node_count == 0
    assert res.unknown_edges == ()
    assert res.causalProofClaimed is False
    assert res.provenanceNote == PROVENANCE_NON_CAUSAL_NOTE

    assert res.affected_summary.episodes == ("ep-001",)
    assert res.affected_summary.datasets == ("ds-rel-001",)
    assert res.affected_summary.checkpoints == ("ckpt-001",)
    assert res.affected_summary.models == ("model-001",)
    assert res.affected_summary.evaluations == ("eval-001",)
    assert res.affected_summary.changes == ("chg-001",)
    assert set(res.affected_summary.other) == {"derived-001", "xform-001", "qc-001"}
    assert res.affected_summary.total_visible_nodes == 9

    # Optional explicit SQL lineage evidence link preserved without inferring causality.
    expected_sql_ref = f"sha256:{_sha('sql-lineage-receipt:ds-rel-001')}"
    assert expected_sql_ref in res.evidence_refs
    assert "ev://robot-dataops/proj-robotics-a/cal-imu-v1" in res.evidence_refs
    assert "ev://robot-dataops/proj-robotics-a/chg-001" in res.evidence_refs

    # Deterministic repeat produces identical JSON.
    res_repeat = query_robot_impact(snapshot, query, config=cfg)
    assert res.model_dump(mode="json") == res_repeat.model_dump(mode="json")


def test_golden_chain_backward_ancestors_impact() -> None:
    snapshot = _build_golden_snapshot()
    cfg = _enabled_config()
    query = ImpactQuery(
        root_refs=("chg-001",),
        direction="ancestors",
        authorized_project_id="proj-robotics-a",
        allowed_rights_scopes=("proj-robotics-a:read",),
        as_of=FRESH_AS_OF,
    )
    res = query_robot_impact(snapshot, query, config=cfg)
    assert res.status == "OK"
    affected_ids = {n.node_id for n in res.affected_nodes}
    assert affected_ids == {
        "eval-001",
        "model-001",
        "ckpt-001",
        "ds-rel-001",
        "qc-001",
        "xform-001",
        "derived-001",
        "ep-001",
        "stream-rgb-001",
        "cal-imu-v1",
    }
    assert res.causalProofClaimed is False
    assert res.provenanceNote == PROVENANCE_NON_CAUSAL_NOTE


def test_typed_extension_edges_and_verification_status_differentiation() -> None:
    snapshot = seal_graph_snapshot(
        {
            "source_project": "proj-robotics-a",
            "snapshot_id": "snap-ext-001",
            "watermark_revision": 4,
            "captured_at": BASE_TIME,
            "nodes": [
                _node("scene-warehouse-01", "SceneAsset"),
                _node("policy-grasp-v2", "PolicyAsset"),
                _node("model-base-v1", "ModelArtifact"),
                _node("ep-sim-001", "Episode"),
                _node("eval-sim-001", "EvaluationRun"),
            ],
            "edges": [
                _edge("ep-sim-001", "USES_SCENE", "scene-warehouse-01", verification_status="verified"),
                _edge("ep-sim-001", "USES_POLICY", "policy-grasp-v2", verification_status="declared"),
                _edge("eval-sim-001", "USES_MODEL", "model-base-v1", verification_status="unknown"),
                _edge("ep-sim-001", "EVALUATED_BY", "eval-sim-001", verification_status="verified"),
            ],
        }
    )
    cfg = _enabled_config()
    val = validate_robot_snapshot(snapshot, config=cfg, as_of=FRESH_AS_OF)
    assert val.valid is True
    assert val.status == "PARTIAL"
    assert val.verification_counts == {"verified": 2, "declared": 1, "unknown": 1}
    codes = {d.code for d in val.diagnostics}
    assert "UNVERIFIED_PROVENANCE_EDGE" in codes
    assert "DECLARED_PROVENANCE_PRESENT" in codes

    # Ancestors of eval-sim-001 include ep-sim-001, scene-warehouse-01, policy-grasp-v2, model-base-v1.
    res = query_robot_impact(
        snapshot,
        ImpactQuery(
            root_refs=("eval-sim-001",),
            direction="ancestors",
            authorized_project_id="proj-robotics-a",
            allowed_rights_scopes=("proj-robotics-a:read",),
            as_of=FRESH_AS_OF,
        ),
        config=cfg,
    )
    assert res.status == "PARTIAL"
    assert {n.node_id for n in res.affected_nodes} == {
        "ep-sim-001",
        "scene-warehouse-01",
        "policy-grasp-v2",
        "model-base-v1",
    }
    assert res.verification_counts == {"verified": 2, "declared": 1, "unknown": 1}
    assert any(u.reason == "UNVERIFIED_EDGE" and u.relation == "USES_MODEL" for u in res.unknown_edges)


def test_local_cache_opt_in_exposes_revision_and_ttl_while_rechecking_freshness() -> None:
    snapshot = _build_golden_snapshot()
    adapter = RobotArtifactLineageAdapter(_enabled_config(enable_local_cache=True, cache_ttl_seconds=120.0))

    first = adapter.validate_snapshot(snapshot, as_of=FRESH_AS_OF)
    assert first.freshness.cached is False
    assert first.freshness.state == "fresh"

    second = adapter.validate_snapshot(snapshot, as_of=FRESH_AS_OF)
    assert second.freshness.cached is True
    assert second.freshness.cache_ttl_seconds == 120.0
    assert second.freshness.cache_revision == 12
    assert second.freshness.state == "fresh"

    # Re-evaluating cached snapshot at a stale timestamp still flags staleness!
    third = adapter.validate_snapshot(snapshot, as_of=STALE_AS_OF)
    assert third.freshness.cached is True
    assert third.freshness.state == "stale"
    assert third.status == "PARTIAL"


# ---------------------------------------------------------------------------
# 3. Negative graphs: missing calibration edge, cycles, huge graphs, duplicates
# ---------------------------------------------------------------------------


def test_missing_uses_calibration_edge_reports_unknown_without_fabricating_impact() -> None:
    snapshot = seal_graph_snapshot(
        {
            "source_project": "proj-robotics-a",
            "snapshot_id": "snap-missing-cal-001",
            "watermark_revision": 3,
            "captured_at": BASE_TIME,
            "nodes": [
                _node("cal-lidar-v9", "CalibrationVersion"),
                _node("ep-unlinked-001", "Episode"),
                _node("ds-rel-unlinked", "DatasetRelease"),
            ],
            "edges": [
                # No USES_CALIBRATION edge linking ep-unlinked-001 to cal-lidar-v9!
                _edge("ep-unlinked-001", "INCLUDED_IN", "ds-rel-unlinked"),
            ],
        }
    )
    res = query_robot_impact(
        snapshot,
        ImpactQuery(
            root_refs=("cal-lidar-v9",),
            direction="descendants",
            authorized_project_id="proj-robotics-a",
            allowed_rights_scopes=("proj-robotics-a:read",),
            as_of=FRESH_AS_OF,
        ),
        config=_enabled_config(),
    )
    assert res.status == "UNKNOWN"
    assert res.affected_nodes == ()
    assert res.paths == ()
    assert any(u.reason == "MISSING_CALIBRATION_EDGE" and u.relation == "USES_CALIBRATION" for u in res.unknown_edges)
    assert any(d.code == "MISSING_CALIBRATION_EDGE" for d in res.diagnostics)
    assert res.causalProofClaimed is False


def test_partial_calibration_coverage_lists_known_paths_and_flags_unlinked_episodes() -> None:
    snapshot = seal_graph_snapshot(
        {
            "source_project": "proj-robotics-a",
            "snapshot_id": "snap-partial-cal-001",
            "watermark_revision": 5,
            "captured_at": BASE_TIME,
            "nodes": [
                _node("cal-lidar-v2", "CalibrationVersion"),
                _node("ep-linked-001", "Episode"),
                _node("ep-unlinked-002", "Episode"),
                _node("ds-rel-linked", "DatasetRelease"),
                _node("ds-rel-unlinked", "DatasetRelease"),
            ],
            "edges": [
                _edge("ep-linked-001", "USES_CALIBRATION", "cal-lidar-v2"),
                _edge("ep-linked-001", "INCLUDED_IN", "ds-rel-linked"),
                _edge("ep-unlinked-002", "INCLUDED_IN", "ds-rel-unlinked"),
            ],
        }
    )
    res = query_robot_impact(
        snapshot,
        ImpactQuery(
            root_refs=("cal-lidar-v2",),
            direction="descendants",
            authorized_project_id="proj-robotics-a",
            allowed_rights_scopes=("proj-robotics-a:read",),
            as_of=FRESH_AS_OF,
        ),
        config=_enabled_config(),
    )
    assert res.status == "PARTIAL"
    assert res.affected_summary.episodes == ("ep-linked-001",)
    assert res.affected_summary.datasets == ("ds-rel-linked",)
    assert "ep-unlinked-002" not in {n.node_id for n in res.affected_nodes}
    assert "ds-rel-unlinked" not in {n.node_id for n in res.affected_nodes}
    assert any(u.reason == "UNLINKED_EPISODES_PRESENT" for u in res.unknown_edges)
    assert any(d.code == "PARTIAL_CALIBRATION_COVERAGE" for d in res.diagnostics)


def test_directed_cycle_terminates_deterministically_with_warning() -> None:
    snapshot = seal_graph_snapshot(
        {
            "source_project": "proj-robotics-a",
            "snapshot_id": "snap-cycle-001",
            "watermark_revision": 3,
            "captured_at": BASE_TIME,
            "nodes": [
                _node("art-a", "DerivedArtifact"),
                _node("art-b", "DerivedArtifact"),
                _node("art-c", "DerivedArtifact"),
            ],
            "edges": [
                # DERIVED_FROM is to_is_upstream: art-a -> art-b -> art-c -> art-a
                _edge("art-b", "DERIVED_FROM", "art-a"),
                _edge("art-c", "DERIVED_FROM", "art-b"),
                _edge("art-a", "DERIVED_FROM", "art-c"),
            ],
        }
    )
    res = query_robot_impact(
        snapshot,
        ImpactQuery(
            root_refs=("art-a",),
            direction="descendants",
            authorized_project_id="proj-robotics-a",
            allowed_rights_scopes=("proj-robotics-a:read",),
            as_of=FRESH_AS_OF,
        ),
        config=_enabled_config(),
    )
    assert res.status == "PARTIAL"
    assert res.cycle_detected is True
    assert res.truncated is True
    assert res.truncation_reason == "CYCLE_DETECTED"
    assert any(d.code == "CYCLE_DETECTED" for d in res.diagnostics)
    assert {n.node_id for n in res.affected_nodes} == {"art-b", "art-c"}


def test_huge_graph_enforces_max_hops_max_nodes_max_bytes_and_hard_ceilings() -> None:
    # Build a 120-node fan-out + 20-hop chain.
    nodes = [_node("root-ep", "Episode")]
    edges = []
    # Chain of 20 hops
    prev = "root-ep"
    for idx in range(1, 21):
        nid = f"chain-{idx:02d}"
        nodes.append(_node(nid, "DerivedArtifact"))
        edges.append(_edge(nid, "DERIVED_FROM", prev))
        prev = nid
    # Fan-out of 100 direct children
    for idx in range(1, 101):
        nid = f"fan-{idx:03d}"
        nodes.append(_node(nid, "DatasetRelease"))
        edges.append(_edge("root-ep", "INCLUDED_IN", nid))

    snapshot = seal_graph_snapshot(
        {
            "source_project": "proj-robotics-a",
            "snapshot_id": "snap-huge-001",
            "watermark_revision": 1,
            "captured_at": BASE_TIME,
            "nodes": nodes,
            "edges": edges,
        }
    )
    cfg = _enabled_config()

    # 1. max_nodes cap
    res_nodes = query_robot_impact(
        snapshot,
        ImpactQuery(
            root_refs=("root-ep",),
            direction="descendants",
            max_hops=30,
            max_nodes=12,
            authorized_project_id="proj-robotics-a",
            allowed_rights_scopes=("proj-robotics-a:read",),
            as_of=FRESH_AS_OF,
        ),
        config=cfg,
    )
    assert res_nodes.status == "PARTIAL"
    assert res_nodes.truncated is True
    assert res_nodes.truncation_reason == "MAX_NODES_EXCEEDED"
    assert len(res_nodes.affected_nodes) <= 11

    # 2. max_hops cap on chain
    res_hops = query_robot_impact(
        snapshot,
        ImpactQuery(
            root_refs=("root-ep",),
            direction="descendants",
            edge_allowlist=("DERIVED_FROM",),
            max_hops=3,
            max_nodes=500,
            authorized_project_id="proj-robotics-a",
            allowed_rights_scopes=("proj-robotics-a:read",),
            as_of=FRESH_AS_OF,
        ),
        config=cfg,
    )
    assert res_hops.status == "PARTIAL"
    assert res_hops.truncated is True
    assert res_hops.truncation_reason == "MAX_HOPS_EXCEEDED"
    assert {n.node_id for n in res_hops.affected_nodes} == {"chain-01", "chain-02", "chain-03"}

    # 3. max_bytes cap
    res_bytes = query_robot_impact(
        snapshot,
        ImpactQuery(
            root_refs=("root-ep",),
            direction="descendants",
            max_hops=30,
            max_nodes=500,
            max_bytes=1024,
            authorized_project_id="proj-robotics-a",
            allowed_rights_scopes=("proj-robotics-a:read",),
            as_of=FRESH_AS_OF,
        ),
        config=cfg,
    )
    assert res_bytes.status == "PARTIAL"
    assert res_bytes.truncated is True
    assert res_bytes.truncation_reason == "MAX_BYTES_EXCEEDED"

    # 4. Query exceeding adapter hard ceilings fails closed BLOCKED
    strict_cfg = _enabled_config(max_hops_ceiling=5, max_nodes_ceiling=50)
    res_over = query_robot_impact(
        snapshot,
        ImpactQuery(
            root_refs=("root-ep",),
            direction="descendants",
            max_hops=10,
            max_nodes=100,
            authorized_project_id="proj-robotics-a",
            allowed_rights_scopes=("proj-robotics-a:read",),
            as_of=FRESH_AS_OF,
        ),
        config=strict_cfg,
    )
    assert res_over.status == "BLOCKED"
    assert any(d.code == "QUERY_LIMIT_EXCEEDED" for d in res_over.diagnostics)


def test_inconsistent_duplicate_edges_and_tampered_digest_yield_inconclusive() -> None:
    # Conflicting duplicate edge payload (same from/relation/to, different evidence_sha).
    dup_snap = seal_graph_snapshot(
        {
            "source_project": "proj-robotics-a",
            "snapshot_id": "snap-dup-001",
            "watermark_revision": 2,
            "captured_at": BASE_TIME,
            "nodes": [
                _node("ep-1", "Episode"),
                _node("ds-1", "DatasetRelease"),
            ],
            "edges": [
                _edge("ep-1", "INCLUDED_IN", "ds-1", verification_status="verified", evidence_salt="a"),
                _edge("ep-1", "INCLUDED_IN", "ds-1", verification_status="declared", evidence_salt="b"),
            ],
        }
    )
    cfg = _enabled_config()
    val = validate_robot_snapshot(dup_snap, config=cfg, as_of=FRESH_AS_OF)
    assert val.valid is False
    assert val.status == "INCONCLUSIVE"
    assert any(d.code == "INCONSISTENT_DUPLICATE_EDGE" for d in val.diagnostics)

    imp = query_robot_impact(
        dup_snap,
        ImpactQuery(
            root_refs=("ep-1",),
            direction="descendants",
            authorized_project_id="proj-robotics-a",
            allowed_rights_scopes=("proj-robotics-a:read",),
            as_of=FRESH_AS_OF,
        ),
        config=cfg,
    )
    assert imp.status == "INCONCLUSIVE"
    assert imp.affected_nodes == ()
    assert imp.paths == ()

    # Tampered SHA-256 input_digest rejected fail-closed.
    tampered = _build_golden_snapshot()
    tampered["input_digest"] = "f" * 64
    val_t = validate_robot_snapshot(tampered, config=cfg, as_of=FRESH_AS_OF)
    assert val_t.valid is False
    assert val_t.status == "INCONCLUSIVE"
    assert any(d.code == "INPUT_DIGEST_MISMATCH" for d in val_t.diagnostics)


# ---------------------------------------------------------------------------
# 4. Cross-project RBAC, rights-scope redaction, zero leakage
# ---------------------------------------------------------------------------


def test_cross_project_and_rights_scope_isolation_with_zero_leakage() -> None:
    secret_node_id = "ep-confidential-tenant-b-999"
    secret_project = "proj-secret-beta"
    secret_scope = "proj-secret-beta:top-secret"
    secret_node = _node(
        secret_node_id,
        "Episode",
        project_id=secret_project,
        rights_scope=secret_scope,
    )
    restricted_alpha = _node(
        "model-alpha-restricted-777",
        "ModelArtifact",
        project_id="proj-robotics-a",
        rights_scope="proj-robotics-a:restricted",
    )

    snapshot = seal_graph_snapshot(
        {
            "source_project": "proj-robotics-a",
            "snapshot_id": "snap-rbac-001",
            "watermark_revision": 4,
            "captured_at": BASE_TIME,
            "nodes": [
                _node("ep-alpha-001", "Episode"),
                _node("ds-alpha-001", "DatasetRelease"),
                restricted_alpha,
                secret_node,
            ],
            "edges": [
                _edge("ep-alpha-001", "INCLUDED_IN", "ds-alpha-001"),
                _edge("model-alpha-restricted-777", "TRAINED_ON", "ds-alpha-001"),
                _edge("ep-alpha-001", "DERIVED_FROM", secret_node_id),
                _edge(secret_node_id, "INCLUDED_IN", "ds-alpha-001"),
            ],
        }
    )
    cfg = _enabled_config()

    # Case A: Caller directly targets foreign project's node -> BLOCKED, zero leakage.
    res_direct = query_robot_impact(
        snapshot,
        ImpactQuery(
            root_refs=(secret_node_id,),
            direction="descendants",
            authorized_project_id="proj-robotics-a",
            allowed_rights_scopes=("proj-robotics-a:read",),
            as_of=FRESH_AS_OF,
        ),
        config=cfg,
    )
    assert res_direct.status == "BLOCKED"
    assert res_direct.redacted_node_count == 1
    assert res_direct.affected_nodes == ()
    assert any(d.code == "SCOPE_ACCESS_REDACTED" for d in res_direct.diagnostics)
    serialized_direct = json.dumps(res_direct.model_dump(mode="json"))
    for sensitive in (
        secret_node_id,
        secret_project,
        secret_scope,
        secret_node["evidence_ref"],
        secret_node["artifact_sha256"],
    ):
        assert sensitive not in serialized_direct

    # Case B: Caller traverses from authorized node hitting restricted rights scope boundary -> PARTIAL, zero leakage.
    res_boundary = query_robot_impact(
        snapshot,
        ImpactQuery(
            root_refs=("ep-alpha-001",),
            direction="descendants",
            authorized_project_id="proj-robotics-a",
            allowed_rights_scopes=("proj-robotics-a:read",),
            as_of=FRESH_AS_OF,
        ),
        config=cfg,
    )
    assert res_boundary.status == "PARTIAL"
    assert res_boundary.affected_summary.datasets == ("ds-alpha-001",)
    assert res_boundary.redacted_node_count == 1
    assert res_boundary.redacted_edge_count == 1
    serialized_boundary = json.dumps(res_boundary.model_dump(mode="json"))
    for sensitive in (
        "model-alpha-restricted-777",
        "proj-robotics-a:restricted",
        restricted_alpha["evidence_ref"],
        restricted_alpha["artifact_sha256"],
        secret_node_id,
        secret_project,
        secret_scope,
    ):
        assert sensitive not in serialized_boundary

    # Case C: Empty allowed_rights_scopes fails closed.
    res_empty_scope = query_robot_impact(
        snapshot,
        ImpactQuery(
            root_refs=("ep-alpha-001",),
            direction="descendants",
            authorized_project_id="proj-robotics-a",
            allowed_rights_scopes=(),
            as_of=FRESH_AS_OF,
        ),
        config=cfg,
    )
    assert res_empty_scope.status == "BLOCKED"
    assert res_empty_scope.affected_nodes == ()


# ---------------------------------------------------------------------------
# 5. Stale / retracted / out-of-order snapshots & untrusted input hardening
# ---------------------------------------------------------------------------


def test_stale_retracted_and_out_of_order_snapshots_never_claim_complete_ok() -> None:
    cfg = _enabled_config()
    golden = _build_golden_snapshot()

    # 1. Stale snapshot (age > max_age_seconds)
    res_stale = query_robot_impact(
        golden,
        ImpactQuery(
            root_refs=("cal-imu-v1",),
            direction="descendants",
            authorized_project_id="proj-robotics-a",
            allowed_rights_scopes=("proj-robotics-a:read",),
            as_of=STALE_AS_OF,
        ),
        config=cfg,
    )
    assert res_stale.status == "PARTIAL"
    assert res_stale.freshness.state == "stale"
    assert any(d.code == "SNAPSHOT_STALE" for d in res_stale.diagnostics)

    # 2. Retracted snapshot
    retracted_snap = seal_graph_snapshot(
        {
            "source_project": "proj-robotics-a",
            "snapshot_id": "snap-retracted-001",
            "watermark_revision": 12,
            "captured_at": BASE_TIME,
            "snapshot_status": "retracted",
            "nodes": [_node("ep-1", "Episode"), _node("ds-1", "DatasetRelease")],
            "edges": [_edge("ep-1", "INCLUDED_IN", "ds-1")],
        }
    )
    res_ret = query_robot_impact(
        retracted_snap,
        ImpactQuery(
            root_refs=("ep-1",),
            direction="descendants",
            authorized_project_id="proj-robotics-a",
            allowed_rights_scopes=("proj-robotics-a:read",),
            as_of=FRESH_AS_OF,
        ),
        config=cfg,
    )
    assert res_ret.status == "INCONCLUSIVE"
    assert res_ret.freshness.state == "retracted"
    assert any(d.code == "SNAPSHOT_RETRACTED" for d in res_ret.diagnostics)

    # 3. Out-of-order watermark revision (< expected_min_revision)
    res_ooo = query_robot_impact(
        golden,
        ImpactQuery(
            root_refs=("cal-imu-v1",),
            direction="descendants",
            expected_min_revision=99,
            authorized_project_id="proj-robotics-a",
            allowed_rights_scopes=("proj-robotics-a:read",),
            as_of=FRESH_AS_OF,
        ),
        config=cfg,
    )
    assert res_ooo.status == "INCONCLUSIVE"
    assert res_ooo.freshness.state == "out_of_order"
    assert any(d.code == "SNAPSHOT_OUT_OF_ORDER" for d in res_ooo.diagnostics)

    # 4. Out-of-order edge event (event_sequence > watermark_revision)
    ooo_event_snap = seal_graph_snapshot(
        {
            "source_project": "proj-robotics-a",
            "snapshot_id": "snap-ooo-event-001",
            "watermark_revision": 5,
            "captured_at": BASE_TIME,
            "nodes": [_node("ep-1", "Episode"), _node("ds-1", "DatasetRelease")],
            "edges": [_edge("ep-1", "INCLUDED_IN", "ds-1", event_sequence=10)],
        }
    )
    val_ooo = validate_robot_snapshot(ooo_event_snap, config=cfg, as_of=FRESH_AS_OF)
    assert val_ooo.status == "INCONCLUSIVE"
    assert val_ooo.freshness.state == "out_of_order"
    assert any(d.code == "EVENT_OUT_OF_ORDER" for d in val_ooo.diagnostics)

    # 5. Retracted edge is skipped and marks PARTIAL
    ret_edge_snap = seal_graph_snapshot(
        {
            "source_project": "proj-robotics-a",
            "snapshot_id": "snap-ret-edge-001",
            "watermark_revision": 5,
            "captured_at": BASE_TIME,
            "nodes": [_node("ep-1", "Episode"), _node("ds-1", "DatasetRelease")],
            "edges": [_edge("ep-1", "INCLUDED_IN", "ds-1", retracted=True)],
        }
    )
    res_ret_edge = query_robot_impact(
        ret_edge_snap,
        ImpactQuery(
            root_refs=("ep-1",),
            direction="descendants",
            authorized_project_id="proj-robotics-a",
            allowed_rights_scopes=("proj-robotics-a:read",),
            as_of=FRESH_AS_OF,
        ),
        config=cfg,
    )
    assert res_ret_edge.status == "PARTIAL"
    assert res_ret_edge.affected_nodes == ()
    assert any(d.code == "RETRACTED_EVENT_PRESENT" for d in res_ret_edge.diagnostics)

    # 6. Snapshot ID mismatch
    res_mismatch = query_robot_impact(
        golden,
        ImpactQuery(
            root_refs=("cal-imu-v1",),
            direction="descendants",
            snapshot_id="snap-other-999",
            authorized_project_id="proj-robotics-a",
            allowed_rights_scopes=("proj-robotics-a:read",),
            as_of=FRESH_AS_OF,
        ),
        config=cfg,
    )
    assert res_mismatch.status == "INCONCLUSIVE"
    assert any(d.code == "SNAPSHOT_ID_MISMATCH" for d in res_mismatch.diagnostics)


def test_schema_version_source_engine_and_untrusted_input_hardening() -> None:
    cfg = _enabled_config(max_input_bytes=65536)
    small_cfg = _enabled_config(max_input_bytes=4096)
    golden = _build_golden_snapshot()

    # Unknown schema major version -> BLOCKED
    bad_major = {**golden, "schema_version": "robot-artifact-lineage/v2"}
    res_major = validate_robot_snapshot(bad_major, config=cfg, as_of=FRESH_AS_OF)
    assert res_major.valid is False
    assert res_major.status == "BLOCKED"
    assert any(d.code == "UNSUPPORTED_SCHEMA_VERSION" for d in res_major.diagnostics)

    # Wrong source engine -> BLOCKED
    bad_engine = {**golden, "source_engine": "rogue-external-engine"}
    res_engine = validate_robot_snapshot(bad_engine, config=cfg, as_of=FRESH_AS_OF)
    assert res_engine.valid is False
    assert res_engine.status == "BLOCKED"
    assert any(d.code == "WRONG_SOURCE_ENGINE" for d in res_engine.diagnostics)

    # Non-UTF-8 bytes -> INCONCLUSIVE
    res_utf8 = validate_robot_snapshot(b"\xff\xfe\xfa\xfb", config=cfg, as_of=FRESH_AS_OF)
    assert res_utf8.valid is False
    assert res_utf8.status == "INCONCLUSIVE"
    assert any(d.code == "INVALID_UTF8" for d in res_utf8.diagnostics)

    # Oversized payload -> BLOCKED
    res_big = validate_robot_snapshot(b"{" + b" " * 5000 + b"}", config=small_cfg, as_of=FRESH_AS_OF)
    assert res_big.valid is False
    assert res_big.status == "BLOCKED"
    assert any(d.code == "INPUT_TOO_LARGE" for d in res_big.diagnostics)

    # Duplicate JSON keys, NaN constants, and deep JSON nesting -> fail closed
    dup_json = '{"schema_version": "robot-artifact-lineage/v1", "schema_version": "robot-artifact-lineage/v1"}'
    res_dup_key = validate_robot_snapshot(dup_json, config=cfg, as_of=FRESH_AS_OF)
    assert res_dup_key.valid is False
    assert any(d.code == "INVALID_JSON" for d in res_dup_key.diagnostics)

    nan_json = '{"schema_version": "robot-artifact-lineage/v1", "max_age_seconds": NaN}'
    res_nan = validate_robot_snapshot(nan_json, config=cfg, as_of=FRESH_AS_OF)
    assert res_nan.valid is False
    assert any(d.code == "INVALID_JSON" for d in res_nan.diagnostics)

    deep_json = ('{"a":' * 80) + "1" + ("}" * 80)
    res_deep = validate_robot_snapshot(deep_json, config=cfg, as_of=FRESH_AS_OF)
    assert res_deep.valid is False
    assert any(d.code == "INVALID_JSON" for d in res_deep.diagnostics)

    # Forbidden executable/network URI scheme in node_id / evidence_ref -> rejected
    bad_uri = {
        **golden,
        "nodes": [
            {
                **_node("ep-1", "Episode"),
                "evidence_ref": "javascript:alert(1)",
            }
        ],
    }
    res_uri = validate_robot_snapshot(bad_uri, config=cfg, as_of=FRESH_AS_OF)
    assert res_uri.valid is False
    assert any(d.code == "INVALID_SNAPSHOT_SCHEMA" for d in res_uri.diagnostics)


# ---------------------------------------------------------------------------
# 6. Disabled adapter, unavailable DataOps server, SQL compatibility & CLI
# ---------------------------------------------------------------------------


def test_disabled_adapter_and_unavailable_external_server_preserve_sql_lineage() -> None:
    golden = _build_golden_snapshot()
    query = ImpactQuery(
        root_refs=("cal-imu-v1",),
        direction="descendants",
        authorized_project_id="proj-robotics-a",
        allowed_rights_scopes=("proj-robotics-a:read",),
        as_of=FRESH_AS_OF,
    )

    # Default config has enable_robot_adapter=False -> BLOCKED / ADAPTER_DISABLED
    val_disabled = validate_robot_snapshot(golden)
    assert val_disabled.valid is False
    assert val_disabled.status == "BLOCKED"
    assert any(d.code == "ADAPTER_DISABLED" for d in val_disabled.diagnostics)
    assert val_disabled.causalProofClaimed is False

    imp_disabled = query_robot_impact(golden, query)
    assert imp_disabled.status == "BLOCKED"
    assert any(d.code == "ADAPTER_DISABLED" for d in imp_disabled.diagnostics)
    assert imp_disabled.causalProofClaimed is False

    # Enabled adapter querying unavailable external DataOps registry -> BLOCKED / EXTERNAL_SOURCE_UNAVAILABLE
    adapter = RobotArtifactLineageAdapter(_enabled_config(external_source_available=False))
    ext_res = adapter.query_external_impact(query)
    assert ext_res.status == "BLOCKED"
    assert any(d.code == "EXTERNAL_SOURCE_UNAVAILABLE" for d in ext_res.diagnostics)
    assert ext_res.causalProofClaimed is False

    # Existing SQL-only LineageKit parsing remains 100% operational and unchanged.
    sql_res = parse_column_lineage(
        ParseColumnRequest(
            dialect="postgres",
            sql="INSERT INTO analytics.orders_summary (order_id, total_amt) "
            "SELECT o.id, o.amount FROM raw.orders o",
        )
    )
    assert sql_res.status == "OK"
    assert len(sql_res.statements) == 1
    assert len(sql_res.statements[0].edges) == 2


def test_cli_robot_lineage_validate_impact_and_absence_behavior(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    snap_path = tmp_path / "golden.json"
    snap_path.write_text(json.dumps(_build_golden_snapshot()), encoding="utf-8")

    # 1. Disabled by default without --enable-robot-adapter
    rc_disabled = cli_main(["robot-lineage", "validate", "--snapshot-json", str(snap_path)])
    assert rc_disabled == 1
    out_disabled = json.loads(capsys.readouterr().out)
    assert out_disabled["status"] == "BLOCKED"
    assert out_disabled["diagnostics"][0]["code"] == "ADAPTER_DISABLED"
    assert out_disabled["causalProofClaimed"] is False

    # 2. Enabled validate succeeds
    rc_val = cli_main(
        [
            "robot-lineage",
            "validate",
            "--enable-robot-adapter",
            "--snapshot-json",
            str(snap_path),
            "--as-of",
            FRESH_AS_OF,
        ]
    )
    assert rc_val == 0
    out_val = json.loads(capsys.readouterr().out)
    assert out_val["valid"] is True
    assert out_val["status"] == "OK"
    assert out_val["provenanceNote"] == PROVENANCE_NON_CAUSAL_NOTE

    # 3. Enabled impact succeeds
    rc_imp = cli_main(
        [
            "robot-lineage",
            "impact",
            "--enable-robot-adapter",
            "--snapshot-json",
            str(snap_path),
            "--root-ref",
            "cal-imu-v1",
            "--direction",
            "descendants",
            "--project-id",
            "proj-robotics-a",
            "--rights-scope",
            "proj-robotics-a:read",
            "--as-of",
            FRESH_AS_OF,
        ]
    )
    assert rc_imp == 0
    out_imp = json.loads(capsys.readouterr().out)
    assert out_imp["status"] == "OK"
    assert out_imp["affected_summary"]["models"] == ["model-001"]
    assert out_imp["affected_summary"]["evaluations"] == ["eval-001"]
    assert out_imp["affected_summary"]["changes"] == ["chg-001"]
    assert out_imp["causalProofClaimed"] is False

    # 4. External source unavailable -> exit 1, BLOCKED
    rc_ext = cli_main(
        [
            "robot-lineage",
            "impact",
            "--enable-robot-adapter",
            "--external-source",
            "--root-ref",
            "cal-imu-v1",
            "--direction",
            "descendants",
            "--project-id",
            "proj-robotics-a",
            "--rights-scope",
            "proj-robotics-a:read",
        ]
    )
    assert rc_ext == 1
    out_ext = json.loads(capsys.readouterr().out)
    assert out_ext["status"] == "BLOCKED"
    assert out_ext["diagnostics"][0]["code"] == "EXTERNAL_SOURCE_UNAVAILABLE"

    # 5. Non-UTF-8 file passed to CLI validate -> exit 2, INVALID_UTF8
    bad_utf8 = tmp_path / "bad.bin"
    bad_utf8.write_bytes(b"\xff\xfe\x00\xff")
    rc_bad = cli_main(
        [
            "robot-lineage",
            "validate",
            "--enable-robot-adapter",
            "--snapshot-json",
            f"@{bad_utf8}",
        ]
    )
    assert rc_bad == 2
    out_bad = json.loads(capsys.readouterr().out)
    assert out_bad["status"] == "INCONCLUSIVE"
    assert out_bad["diagnostics"][0]["code"] == "INVALID_UTF8"
