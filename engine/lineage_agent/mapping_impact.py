"""MappingRelease and ModelRelease version impact analyzer (``mapping-impact-analysis/v1``).

Design guarantees (constitution C1-C10 and OpenSpec ``implement-mapping-impact-analysis``):

* Compares ``MappingRelease`` and ``ModelRelease`` versions across verified
  ``omop-lineage-profile/v1`` artifacts.
* Reports ``DIRECT``, ``INDIRECT``, and ``UNKNOWN`` affected fields, models, quality
  checks, unknown downstream consumers, and immutable downstream evidence references.
* Explicitly enforces ``causal_proof_claimed = False``: structural mapping/model impact
  is never causal proof, and ``UNKNOWN`` consumers prevent ``OK`` promotion
  (``Unknown is not PASS``).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import deque
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .omop_profile import OmopLineageProfileArtifact, verify_omop_lineage_artifact
from .semantic_lineage import MappingReleaseInput, MappingRuleSpec, UpstreamArtifactRef

MAPPING_IMPACT_CONTRACT_VERSION = "mapping-impact-analysis/v1"
MAPPING_IMPACT_PRODUCER_VERSION = "0.1.0"
MAPPING_IMPACT_ENABLE_ENV = "LINEAGEKIT_MAPPING_IMPACT_ENABLED"

MAPPING_IMPACT_DISCLAIMER = (
    "Static structural MappingRelease/ModelRelease diff and graph traversal only; "
    "impact is not causal proof and unknown consumers do not imply absence of impact."
)

MAPPING_IMPACT_ERROR_MESSAGES: dict[str, str] = {
    "MAPPING_IMPACT_DISABLED": "mapping impact analysis adapter is disabled by configuration",
    "MAPPING_IMPACT_UNSUPPORTED_SCHEMA_VERSION": "requested or upstream schema_version is not supported",
    "MAPPING_IMPACT_WORKSPACE_UNAUTHORIZED": "workspace_id is not authorized for mapping impact scope",
    "MAPPING_IMPACT_UPSTREAM_DIGEST_MISMATCH": "base or head OMOP profile / release digest verification failed",
    "MAPPING_IMPACT_WORKSPACE_MISMATCH": "base and head OMOP lineage profiles belong to different workspaces",
}

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")


class MappingImpactError(Exception):
    """Sanitized fail-closed error raised on mapping-impact validation failure."""

    def __init__(
        self,
        code: str,
        message: str | None = None,
        *,
        preserved_release_ref: UpstreamArtifactRef | None = None,
    ) -> None:
        resolved = message or MAPPING_IMPACT_ERROR_MESSAGES.get(code, "mapping impact validation failed")
        super().__init__(resolved)
        self.code = code
        self.message = resolved
        self.preserved_release_ref = preserved_release_ref


def is_mapping_impact_enabled() -> bool:
    raw = (os.environ.get(MAPPING_IMPACT_ENABLE_ENV) or "1").strip().lower()
    return raw not in {"0", "false", "no", "off", "disabled"}


def _canonical_bytes(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def compute_mapping_impact_digest(payload: Any) -> str:
    return f"sha256:{hashlib.sha256(_canonical_bytes(payload)).hexdigest()}"


class ModelVersionSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_unique_id: str = Field(min_length=1, max_length=256)
    model_version: str = Field(min_length=1, max_length=64)
    sql_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class ModelReleaseInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    release_id: str = Field(min_length=1, max_length=128)
    release_version: str = Field(min_length=1, max_length=64)
    expected_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    models: list[ModelVersionSpec] = Field(default_factory=list)

    def canonical_digest(self) -> str:
        norm = [
            m.model_dump(mode="json")
            for m in sorted(self.models, key=lambda x: x.model_unique_id)
        ]
        return compute_mapping_impact_digest(
            {
                "release_id": self.release_id,
                "release_version": self.release_version,
                "models": norm,
            }
        )


class FieldPropagationSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    from_field: str = Field(min_length=3, max_length=256)
    to_field: str = Field(min_length=3, max_length=256)


class DownstreamModelEdgeSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    from_model_id: str = Field(min_length=1, max_length=256)
    to_model_id: str = Field(min_length=1, max_length=256)
    propagated_fields: list[FieldPropagationSpec] = Field(default_factory=list)


class QualityCheckSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    check_id: str = Field(min_length=1, max_length=256)
    target_model_id: str = Field(min_length=1, max_length=256)
    target_field: str | None = None
    evidence_known: bool = True


class UnknownConsumerSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    consumer_id: str = Field(min_length=1, max_length=256)
    upstream_model_id: str = Field(min_length=1, max_length=256)
    reason: str = Field(default="UNGROUNDED_DOWNSTREAM_CONSUMER", min_length=1, max_length=128)


class MappingImpactRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    workspace_id: str = Field(min_length=1, max_length=128)
    requested_schema_version: str = MAPPING_IMPACT_CONTRACT_VERSION
    authorized_workspaces: list[str] | None = None
    created_at: str | None = None
    base_omop_profile: OmopLineageProfileArtifact
    head_omop_profile: OmopLineageProfileArtifact
    base_mapping_release: MappingReleaseInput
    head_mapping_release: MappingReleaseInput
    base_model_release: ModelReleaseInput
    head_model_release: ModelReleaseInput
    downstream_model_edges: list[DownstreamModelEdgeSpec] = Field(default_factory=list)
    quality_checks: list[QualityCheckSpec] = Field(default_factory=list)
    declared_unknown_consumers: list[UnknownConsumerSpec] = Field(default_factory=list)
    max_hops: int = Field(default=16, ge=1, le=64)
    prior_accepted_release: UpstreamArtifactRef | None = None


class MappingReleaseDiff(BaseModel):
    model_config = ConfigDict(extra="forbid")

    base_release_id: str
    base_version: str
    head_release_id: str
    head_version: str
    added_rules: list[str]
    removed_rules: list[str]
    modified_rules: list[str]


class ModelReleaseDiff(BaseModel):
    model_config = ConfigDict(extra="forbid")

    base_release_id: str
    base_version: str
    head_release_id: str
    head_version: str
    added_models: list[str]
    removed_models: list[str]
    modified_models: list[str]


class AffectedField(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field_identifier: str
    impact_classification: Literal["DIRECT", "INDIRECT", "UNKNOWN"]
    change_reasons: list[str]
    evidence_refs: list[str]


class AffectedModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_unique_id: str
    base_version: str | None
    head_version: str | None
    impact_classification: Literal["DIRECT", "INDIRECT", "UNKNOWN"]
    change_reasons: list[str]
    evidence_refs: list[str]


class AffectedQualityCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")

    check_id: str
    target_model_id: str
    impact_classification: Literal["DIRECT", "INDIRECT", "UNKNOWN"]
    evidence_refs: list[str]


class UnknownConsumer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    consumer_id: str
    upstream_model_id: str
    reason: str
    evidence_refs: list[str]


class ImpactDiagnostic(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str
    severity: Literal["INFO", "UNKNOWN", "ERROR"]
    message: str
    scope_id: str | None = None


class MappingImpactArtifact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    workspace_id: str
    schema_version: Literal["mapping-impact-analysis/v1"] = MAPPING_IMPACT_CONTRACT_VERSION
    artifact_id: str
    artifact_digest: str
    producer_version: str = MAPPING_IMPACT_PRODUCER_VERSION
    created_at: str
    status: Literal["OK", "UNKNOWN", "ERROR"]
    promotion_allowed: bool
    preserved_release_ref: UpstreamArtifactRef | None = None
    upstream_references: list[UpstreamArtifactRef]
    mapping_diff: MappingReleaseDiff
    model_diff: ModelReleaseDiff
    affected_fields: list[AffectedField]
    affected_models: list[AffectedModel]
    affected_quality_checks: list[AffectedQualityCheck]
    unknown_consumers: list[UnknownConsumer]
    downstream_evidence_refs: list[str]
    causal_proof_claimed: Literal[False] = False
    non_causal_disclaimer: str = MAPPING_IMPACT_DISCLAIMER
    diagnostics: list[ImpactDiagnostic]


class MappingImpactVerificationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verified: bool
    schema_version: str
    expected_digest: str
    computed_digest: str
    reason_codes: list[str] = Field(default_factory=list)


def _rule_fingerprint(rule: MappingRuleSpec) -> dict[str, Any]:
    return {
        "rule_version": rule.rule_version,
        "source_identifier": rule.source_identifier,
        "target_identifier": rule.target_identifier,
        "semantic_tags": [
            t.model_dump(mode="json")
            for t in sorted(rule.semantic_tags, key=lambda x: (x.tag_namespace, x.tag_id, x.tag_version))
        ],
    }


def describe_mapping_impact_contract() -> dict[str, Any]:
    return {
        "schema_version": MAPPING_IMPACT_CONTRACT_VERSION,
        "producer_version": MAPPING_IMPACT_PRODUCER_VERSION,
        "enabled": is_mapping_impact_enabled(),
        "required_upstream": "omop-lineage-profile/v1",
        "causal_proof_claimed": False,
        "unknown_is_pass": False,
    }


def analyze_mapping_impact(request: MappingImpactRequest) -> MappingImpactArtifact:
    """Compare MappingRelease and ModelRelease versions and compute bounded static impact."""
    prior_ref = request.prior_accepted_release
    if not is_mapping_impact_enabled():
        raise MappingImpactError("MAPPING_IMPACT_DISABLED", preserved_release_ref=prior_ref)

    if request.requested_schema_version != MAPPING_IMPACT_CONTRACT_VERSION:
        raise MappingImpactError(
            "MAPPING_IMPACT_UNSUPPORTED_SCHEMA_VERSION",
            preserved_release_ref=prior_ref,
        )

    if not _SAFE_ID_RE.fullmatch(request.workspace_id) or "@" in request.workspace_id:
        raise MappingImpactError("MAPPING_IMPACT_WORKSPACE_UNAUTHORIZED", preserved_release_ref=prior_ref)

    if request.authorized_workspaces is not None and request.workspace_id not in set(
        request.authorized_workspaces
    ):
        raise MappingImpactError("MAPPING_IMPACT_WORKSPACE_UNAUTHORIZED", preserved_release_ref=prior_ref)

    if (
        request.base_omop_profile.workspace_id != request.workspace_id
        or request.head_omop_profile.workspace_id != request.workspace_id
    ):
        raise MappingImpactError("MAPPING_IMPACT_WORKSPACE_MISMATCH", preserved_release_ref=prior_ref)

    base_ver = verify_omop_lineage_artifact(request.base_omop_profile)
    head_ver = verify_omop_lineage_artifact(request.head_omop_profile)
    if not base_ver.verified or not head_ver.verified:
        raise MappingImpactError("MAPPING_IMPACT_UPSTREAM_DIGEST_MISMATCH", preserved_release_ref=prior_ref)

    base_map_digest = request.base_mapping_release.canonical_digest()
    head_map_digest = request.head_mapping_release.canonical_digest()
    if (
        request.base_mapping_release.expected_digest is not None
        and request.base_mapping_release.expected_digest != base_map_digest
    ) or (
        request.head_mapping_release.expected_digest is not None
        and request.head_mapping_release.expected_digest != head_map_digest
    ):
        raise MappingImpactError("MAPPING_IMPACT_UPSTREAM_DIGEST_MISMATCH", preserved_release_ref=prior_ref)

    base_mod_digest = request.base_model_release.canonical_digest()
    head_mod_digest = request.head_model_release.canonical_digest()
    if (
        request.base_model_release.expected_digest is not None
        and request.base_model_release.expected_digest != base_mod_digest
    ) or (
        request.head_model_release.expected_digest is not None
        and request.head_model_release.expected_digest != head_mod_digest
    ):
        raise MappingImpactError("MAPPING_IMPACT_UPSTREAM_DIGEST_MISMATCH", preserved_release_ref=prior_ref)

    # 1. Diff MappingRelease rules
    base_rules = {r.rule_id: r for r in request.base_mapping_release.rules}
    head_rules = {r.rule_id: r for r in request.head_mapping_release.rules}
    added_rules = sorted(set(head_rules) - set(base_rules))
    removed_rules = sorted(set(base_rules) - set(head_rules))
    modified_rules = sorted(
        rid
        for rid in (set(base_rules) & set(head_rules))
        if _rule_fingerprint(base_rules[rid]) != _rule_fingerprint(head_rules[rid])
    )
    changed_rule_ids = set(added_rules) | set(removed_rules) | set(modified_rules)

    mapping_diff = MappingReleaseDiff(
        base_release_id=request.base_mapping_release.release_id,
        base_version=request.base_mapping_release.release_version,
        head_release_id=request.head_mapping_release.release_id,
        head_version=request.head_mapping_release.release_version,
        added_rules=added_rules,
        removed_rules=removed_rules,
        modified_rules=modified_rules,
    )

    # 2. Diff ModelRelease specs
    base_mods = {m.model_unique_id: m for m in request.base_model_release.models}
    head_mods = {m.model_unique_id: m for m in request.head_model_release.models}
    added_models = sorted(set(head_mods) - set(base_mods))
    removed_models = sorted(set(base_mods) - set(head_mods))
    modified_models = sorted(
        mid
        for mid in (set(base_mods) & set(head_mods))
        if (base_mods[mid].model_version, base_mods[mid].sql_sha256)
        != (head_mods[mid].model_version, head_mods[mid].sql_sha256)
    )
    changed_model_ids = set(added_models) | set(removed_models) | set(modified_models)

    model_diff = ModelReleaseDiff(
        base_release_id=request.base_model_release.release_id,
        base_version=request.base_model_release.release_version,
        head_release_id=request.head_model_release.release_id,
        head_version=request.head_model_release.release_version,
        added_models=added_models,
        removed_models=removed_models,
        modified_models=modified_models,
    )

    # 3. Direct & Unknown impact from OMOP profiles + changed rules/models
    field_cls: dict[str, Literal["DIRECT", "INDIRECT", "UNKNOWN"]] = {}
    field_reasons: dict[str, set[str]] = {}
    field_refs: dict[str, set[str]] = {}

    model_cls: dict[str, Literal["DIRECT", "INDIRECT", "UNKNOWN"]] = {}
    model_reasons: dict[str, set[str]] = {}
    model_refs: dict[str, set[str]] = {}

    diagnostics: list[ImpactDiagnostic] = []
    any_unknown = False

    def _merge_cls(
        cur: Literal["DIRECT", "INDIRECT", "UNKNOWN"] | None,
        new: Literal["DIRECT", "INDIRECT", "UNKNOWN"],
    ) -> Literal["DIRECT", "INDIRECT", "UNKNOWN"]:
        if cur == "UNKNOWN" or new == "UNKNOWN":
            return "UNKNOWN"
        if cur == "DIRECT" or new == "DIRECT":
            return "DIRECT"
        return "INDIRECT"

    def mark_field(
        fid: str,
        cls: Literal["DIRECT", "INDIRECT", "UNKNOWN"],
        reason: str,
        ref: str,
    ) -> None:
        field_cls[fid] = _merge_cls(field_cls.get(fid), cls)
        field_reasons.setdefault(fid, set()).add(reason)
        field_refs.setdefault(fid, set()).add(ref)

    def mark_model(
        mid: str,
        cls: Literal["DIRECT", "INDIRECT", "UNKNOWN"],
        reason: str,
        ref: str,
    ) -> None:
        model_cls[mid] = _merge_cls(model_cls.get(mid), cls)
        model_reasons.setdefault(mid, set()).add(reason)
        model_refs.setdefault(mid, set()).add(ref)

    for rid in changed_rule_ids:
        rspec = head_rules.get(rid) or base_rules[rid]
        reason = (
            "MAPPING_RULE_MODIFIED"
            if rid in modified_rules
            else ("MAPPING_RULE_ADDED" if rid in added_rules else "MAPPING_RULE_REMOVED")
        )
        mark_field(rspec.target_identifier, "DIRECT", reason, f"rule:{rid}")

    all_omop_edges = list(request.base_omop_profile.static_inference.field_edges) + list(
        request.head_omop_profile.static_inference.field_edges
    )
    for edge in all_omop_edges:
        prof_ref = request.head_omop_profile.artifact_id
        if edge.evidence_status == "UNKNOWN":
            any_unknown = True
            mark_field(edge.target_field, "UNKNOWN", "UPSTREAM_OMOP_EDGE_UNKNOWN", prof_ref)
            mark_model(edge.model_unique_id, "UNKNOWN", "UPSTREAM_OMOP_EDGE_UNKNOWN", prof_ref)
            continue
        if edge.mapping_rule_id and edge.mapping_rule_id in changed_rule_ids:
            mark_field(edge.target_field, "DIRECT", "MAPPING_RELEASE_CHANGE", f"rule:{edge.mapping_rule_id}")
            mark_model(edge.model_unique_id, "DIRECT", "MAPPING_RELEASE_CHANGE", prof_ref)
        elif edge.target_field in field_cls and field_cls[edge.target_field] == "DIRECT":
            mark_model(edge.model_unique_id, "DIRECT", "TARGET_FIELD_MAPPED_CHANGE", prof_ref)

    for mid in changed_model_ids:
        reason = (
            "MODEL_RELEASE_MODIFIED"
            if mid in modified_models
            else ("MODEL_RELEASE_ADDED" if mid in added_models else "MODEL_RELEASE_REMOVED")
        )
        mark_model(mid, "DIRECT", reason, f"model_release:{request.head_model_release.release_id}")
        for edge in request.head_omop_profile.static_inference.field_edges:
            if edge.model_unique_id == mid:
                mark_field(
                    edge.target_field,
                    "DIRECT" if edge.evidence_status == "PROVEN" else "UNKNOWN",
                    reason,
                    request.head_omop_profile.artifact_id,
                )

    # 4. Bounded cycle-safe downstream propagation over declared & explicit model edges
    adj: dict[str, list[tuple[str, list[FieldPropagationSpec]]]] = {}
    for dedge in request.head_omop_profile.static_inference.declared_model_edges:
        adj.setdefault(dedge.from_node, []).append((dedge.to_node, []))
    for spec in request.downstream_model_edges:
        adj.setdefault(spec.from_model_id, []).append((spec.to_model_id, spec.propagated_fields))

    queue: deque[tuple[str, int]] = deque((m_id, 0) for m_id in sorted(model_cls))
    visited_depth: dict[str, int] = {m_id: 0 for m_id in model_cls}

    while queue:
        curr_model, depth = queue.popleft()
        if depth >= request.max_hops:
            any_unknown = True
            diagnostics.append(
                ImpactDiagnostic(
                    code="MAX_HOPS_TRUNCATED",
                    severity="UNKNOWN",
                    message="downstream impact traversal reached max_hops bound",
                    scope_id=curr_model,
                )
            )
            continue
        upstream_status = model_cls[curr_model]
        propagated_cls: Literal["INDIRECT", "UNKNOWN"] = (
            "UNKNOWN" if upstream_status == "UNKNOWN" else "INDIRECT"
        )
        for next_model, field_links in adj.get(curr_model, []):
            mark_model(
                next_model,
                propagated_cls,
                "DOWNSTREAM_MODEL_DEPENDENCY",
                f"upstream_model:{curr_model}",
            )
            for flink in field_links:
                if flink.from_field in field_cls:
                    f_up = field_cls[flink.from_field]
                    mark_field(
                        flink.to_field,
                        "UNKNOWN" if f_up == "UNKNOWN" else "INDIRECT",
                        "DOWNSTREAM_FIELD_PROPAGATION",
                        f"upstream_field:{flink.from_field}",
                    )
            if next_model not in visited_depth:
                visited_depth[next_model] = depth + 1
                queue.append((next_model, depth + 1))

    # 5. Quality checks & unknown consumers
    affected_checks: list[AffectedQualityCheck] = []
    for qc in sorted(request.quality_checks, key=lambda q: q.check_id):
        if qc.target_field and qc.target_field in field_cls:
            base_c = field_cls[qc.target_field]
            q_cls: Literal["DIRECT", "INDIRECT", "UNKNOWN"] = (
                "UNKNOWN" if (not qc.evidence_known or base_c == "UNKNOWN") else base_c
            )
            if q_cls == "UNKNOWN":
                any_unknown = True
            affected_checks.append(
                AffectedQualityCheck(
                    check_id=qc.check_id,
                    target_model_id=qc.target_model_id,
                    impact_classification=q_cls,
                    evidence_refs=sorted(field_refs.get(qc.target_field, {request.head_omop_profile.artifact_id})),
                )
            )
        elif qc.target_model_id in model_cls:
            m_c = model_cls[qc.target_model_id]
            q_cls2: Literal["DIRECT", "INDIRECT", "UNKNOWN"] = (
                "UNKNOWN" if (not qc.evidence_known or m_c == "UNKNOWN") else "INDIRECT"
            )
            if q_cls2 == "UNKNOWN":
                any_unknown = True
            affected_checks.append(
                AffectedQualityCheck(
                    check_id=qc.check_id,
                    target_model_id=qc.target_model_id,
                    impact_classification=q_cls2,
                    evidence_refs=sorted(model_refs.get(qc.target_model_id, {request.head_omop_profile.artifact_id})),
                )
            )

    unknown_consumers: list[UnknownConsumer] = []
    for uc in sorted(request.declared_unknown_consumers, key=lambda u: u.consumer_id):
        if uc.upstream_model_id in model_cls or not model_cls:
            any_unknown = True
            ev_refs = sorted(
                model_refs.get(uc.upstream_model_id, set()) | {request.head_omop_profile.artifact_id}
            )
            unknown_consumers.append(
                UnknownConsumer(
                    consumer_id=uc.consumer_id,
                    upstream_model_id=uc.upstream_model_id,
                    reason=uc.reason,
                    evidence_refs=ev_refs,
                )
            )
            diagnostics.append(
                ImpactDiagnostic(
                    code="UNKNOWN_DOWNSTREAM_CONSUMER",
                    severity="UNKNOWN",
                    message=f"ungrounded downstream consumer ({uc.reason}) requires manual review",
                    scope_id=uc.consumer_id,
                )
            )

    if any(v == "UNKNOWN" for v in field_cls.values()) or any(v == "UNKNOWN" for v in model_cls.values()):
        any_unknown = True

    affected_fields = [
        AffectedField(
            field_identifier=fid,
            impact_classification=field_cls[fid],
            change_reasons=sorted(field_reasons[fid]),
            evidence_refs=sorted(field_refs[fid]),
        )
        for fid in sorted(field_cls)
    ]

    affected_models = [
        AffectedModel(
            model_unique_id=mid,
            base_version=base_mods[mid].model_version if mid in base_mods else None,
            head_version=head_mods[mid].model_version if mid in head_mods else None,
            impact_classification=model_cls[mid],
            change_reasons=sorted(model_reasons[mid]),
            evidence_refs=sorted(model_refs[mid]),
        )
        for mid in sorted(model_cls)
    ]

    all_evidence_refs: set[str] = {
        request.base_omop_profile.artifact_id,
        request.head_omop_profile.artifact_id,
    }
    for af in affected_fields:
        all_evidence_refs.update(af.evidence_refs)
    for am in affected_models:
        all_evidence_refs.update(am.evidence_refs)
    for aq in affected_checks:
        all_evidence_refs.update(aq.evidence_refs)
    for uc_item in unknown_consumers:
        all_evidence_refs.update(uc_item.evidence_refs)

    upstream_refs: list[UpstreamArtifactRef] = [
        UpstreamArtifactRef(
            artifact_id=request.base_omop_profile.artifact_id,
            schema_version=request.base_omop_profile.schema_version,
            artifact_digest=request.base_omop_profile.artifact_digest,
            role="external_profile",
        ),
        UpstreamArtifactRef(
            artifact_id=request.head_omop_profile.artifact_id,
            schema_version=request.head_omop_profile.schema_version,
            artifact_digest=request.head_omop_profile.artifact_digest,
            role="external_profile",
        ),
        UpstreamArtifactRef(
            artifact_id=f"{request.base_mapping_release.release_id}@{request.base_mapping_release.release_version}",
            schema_version="mapping-release/v1",
            artifact_digest=base_map_digest,
            role="mapping_release",
        ),
        UpstreamArtifactRef(
            artifact_id=f"{request.head_mapping_release.release_id}@{request.head_mapping_release.release_version}",
            schema_version="mapping-release/v1",
            artifact_digest=head_map_digest,
            role="mapping_release",
        ),
        UpstreamArtifactRef(
            artifact_id=f"{request.base_model_release.release_id}@{request.base_model_release.release_version}",
            schema_version="model-release/v1",
            artifact_digest=base_mod_digest,
            role="external_profile",
        ),
        UpstreamArtifactRef(
            artifact_id=f"{request.head_model_release.release_id}@{request.head_model_release.release_version}",
            schema_version="model-release/v1",
            artifact_digest=head_mod_digest,
            role="external_profile",
        ),
    ]
    if prior_ref is not None:
        upstream_refs.append(prior_ref)

    dedup_diags: dict[tuple[str, str, str, str], ImpactDiagnostic] = {}
    for d in diagnostics:
        dedup_diags[(d.code, d.severity, d.scope_id or "", d.message)] = d
    sorted_diags = [dedup_diags[k] for k in sorted(dedup_diags)]

    overall_status: Literal["OK", "UNKNOWN"] = "UNKNOWN" if any_unknown else "OK"
    promotion_allowed = overall_status == "OK"
    preserved_ref = prior_ref if not promotion_allowed else None
    created_ts = request.created_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sorted_ev_refs = sorted(all_evidence_refs)

    body = {
        "workspace_id": request.workspace_id,
        "schema_version": MAPPING_IMPACT_CONTRACT_VERSION,
        "producer_version": MAPPING_IMPACT_PRODUCER_VERSION,
        "status": overall_status,
        "promotion_allowed": promotion_allowed,
        "preserved_release_ref": preserved_ref.model_dump(mode="json") if preserved_ref else None,
        "upstream_references": [r.model_dump(mode="json") for r in upstream_refs],
        "mapping_diff": mapping_diff.model_dump(mode="json"),
        "model_diff": model_diff.model_dump(mode="json"),
        "affected_fields": [f.model_dump(mode="json") for f in affected_fields],
        "affected_models": [m.model_dump(mode="json") for m in affected_models],
        "affected_quality_checks": [q.model_dump(mode="json") for q in affected_checks],
        "unknown_consumers": [u.model_dump(mode="json") for u in unknown_consumers],
        "downstream_evidence_refs": sorted_ev_refs,
        "causal_proof_claimed": False,
        "non_causal_disclaimer": MAPPING_IMPACT_DISCLAIMER,
        "diagnostics": [dg.model_dump(mode="json") for dg in sorted_diags],
    }
    artifact_digest = compute_mapping_impact_digest(body)
    artifact_id = f"mimp-{artifact_digest.split(':', 1)[1][:16]}"

    return MappingImpactArtifact(
        workspace_id=request.workspace_id,
        artifact_id=artifact_id,
        artifact_digest=artifact_digest,
        created_at=created_ts,
        status=overall_status,
        promotion_allowed=promotion_allowed,
        preserved_release_ref=preserved_ref,
        upstream_references=upstream_refs,
        mapping_diff=mapping_diff,
        model_diff=model_diff,
        affected_fields=affected_fields,
        affected_models=affected_models,
        affected_quality_checks=affected_checks,
        unknown_consumers=unknown_consumers,
        downstream_evidence_refs=sorted_ev_refs,
        diagnostics=sorted_diags,
    )


def verify_mapping_impact_artifact(
    artifact: MappingImpactArtifact | dict[str, Any],
) -> MappingImpactVerificationResult:
    try:
        parsed = (
            artifact
            if isinstance(artifact, MappingImpactArtifact)
            else MappingImpactArtifact.model_validate(artifact)
        )
    except Exception:
        return MappingImpactVerificationResult(
            verified=False,
            schema_version="unknown",
            expected_digest="",
            computed_digest="",
            reason_codes=["MAPPING_IMPACT_SCHEMA_INVALID"],
        )
    body = {
        "workspace_id": parsed.workspace_id,
        "schema_version": parsed.schema_version,
        "producer_version": parsed.producer_version,
        "status": parsed.status,
        "promotion_allowed": parsed.promotion_allowed,
        "preserved_release_ref": (
            parsed.preserved_release_ref.model_dump(mode="json")
            if parsed.preserved_release_ref
            else None
        ),
        "upstream_references": [r.model_dump(mode="json") for r in parsed.upstream_references],
        "mapping_diff": parsed.mapping_diff.model_dump(mode="json"),
        "model_diff": parsed.model_diff.model_dump(mode="json"),
        "affected_fields": [f.model_dump(mode="json") for f in parsed.affected_fields],
        "affected_models": [m.model_dump(mode="json") for m in parsed.affected_models],
        "affected_quality_checks": [q.model_dump(mode="json") for q in parsed.affected_quality_checks],
        "unknown_consumers": [u.model_dump(mode="json") for u in parsed.unknown_consumers],
        "downstream_evidence_refs": list(parsed.downstream_evidence_refs),
        "causal_proof_claimed": parsed.causal_proof_claimed,
        "non_causal_disclaimer": parsed.non_causal_disclaimer,
        "diagnostics": [dg.model_dump(mode="json") for dg in parsed.diagnostics],
    }
    computed = compute_mapping_impact_digest(body)
    expected_id = f"mimp-{computed.split(':', 1)[1][:16]}"
    reasons: list[str] = []
    if computed != parsed.artifact_digest:
        reasons.append("MAPPING_IMPACT_DIGEST_MISMATCH")
    if expected_id != parsed.artifact_id:
        reasons.append("MAPPING_IMPACT_ARTIFACT_ID_MISMATCH")
    if parsed.status != "OK" and parsed.promotion_allowed:
        reasons.append("MAPPING_IMPACT_UNKNOWN_PROMOTION_FORBIDDEN")
    return MappingImpactVerificationResult(
        verified=not reasons,
        schema_version=parsed.schema_version,
        expected_digest=parsed.artifact_digest,
        computed_digest=computed,
        reason_codes=reasons,
    )
