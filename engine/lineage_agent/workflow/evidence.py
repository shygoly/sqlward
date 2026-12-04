from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from .graph import GraphSnapshot, canonical_sha256
from .impact import (
    AffectedPath,
    TransitiveImpactRequest,
    TransitiveImpactResult,
    evaluate_transitive_impact,
)


class WorkflowEvidenceBundle(BaseModel):
    schemaVersion: str = "workflow-evidence/v1"
    baseRevision: str
    headRevision: str
    inputDigest: str
    catalogDigest: str
    baseGraphDigest: str
    headGraphDigest: str
    parserBackend: str = "polyglot-sql"
    parserVersion: str = "0.14.4"
    irVersion: str = "workflow-graph/v1"
    policyVersion: str = "impact-policy/v1"
    protected: bool = False
    catalogCompleteness: Literal["COMPLETE", "PARTIAL", "INCOMPLETE"] = "COMPLETE"
    affectedPaths: list[AffectedPath] = Field(default_factory=list)
    reasonCodes: list[str] = Field(default_factory=list)
    decision: Literal["PASS", "BLOCK", "INCONCLUSIVE"]
    bundleDigest: str = ""

    def compute_bundle_digest(self) -> str:
        payload = {
            "schemaVersion": self.schemaVersion,
            "baseRevision": self.baseRevision,
            "headRevision": self.headRevision,
            "inputDigest": self.inputDigest,
            "catalogDigest": self.catalogDigest,
            "baseGraphDigest": self.baseGraphDigest,
            "headGraphDigest": self.headGraphDigest,
            "parserBackend": self.parserBackend,
            "parserVersion": self.parserVersion,
            "irVersion": self.irVersion,
            "policyVersion": self.policyVersion,
            "protected": self.protected,
            "catalogCompleteness": self.catalogCompleteness,
            "affectedPaths": [p.model_dump(mode="json") for p in self.affectedPaths],
            "reasonCodes": sorted(set(self.reasonCodes)),
            "decision": self.decision,
        }
        return canonical_sha256(payload)


class WorkflowEvidenceVerification(BaseModel):
    verified: bool
    tamperDetected: bool = False
    replayedDecision: Literal["PASS", "BLOCK", "INCONCLUSIVE"] | None = None
    reasonCodes: list[str] = Field(default_factory=list)


def export_workflow_evidence(
    *,
    request: TransitiveImpactRequest,
    impact: TransitiveImpactResult,
    input_digest: str = "",
    parser_backend: str = "polyglot-sql",
    parser_version: str = "0.14.4",
) -> WorkflowEvidenceBundle:
    computed_input_digest = input_digest or canonical_sha256(
        {
            "baseGraphDigest": impact.baseGraphDigest,
            "headGraphDigest": impact.headGraphDigest,
            "protected": request.protected,
            "policyVersion": request.policyVersion,
            "unsupportedSyntax": sorted(request.unsupportedSyntax),
        }
    )
    catalog_digest = request.headGraph.catalogDigest or request.baseGraph.catalogDigest
    bundle = WorkflowEvidenceBundle(
        baseRevision=impact.baseRevision,
        headRevision=impact.headRevision,
        inputDigest=computed_input_digest,
        catalogDigest=catalog_digest,
        baseGraphDigest=impact.baseGraphDigest,
        headGraphDigest=impact.headGraphDigest,
        parserBackend=parser_backend,
        parserVersion=parser_version,
        irVersion=request.headGraph.snapshotVersion,
        policyVersion=impact.policyVersion,
        protected=request.protected,
        catalogCompleteness=impact.completeness,
        affectedPaths=impact.affectedPaths,
        reasonCodes=impact.reasonCodes,
        decision=impact.policyDecision,
    )
    bundle.bundleDigest = bundle.compute_bundle_digest()
    return bundle


def verify_workflow_evidence(
    bundle: WorkflowEvidenceBundle,
    *,
    base_graph: GraphSnapshot | None = None,
    head_graph: GraphSnapshot | None = None,
    replay_request: TransitiveImpactRequest | None = None,
) -> WorkflowEvidenceVerification:
    reasons: list[str] = []
    expected_digest = bundle.compute_bundle_digest()
    if not bundle.bundleDigest or bundle.bundleDigest != expected_digest:
        reasons.append("BUNDLE_DIGEST_MISMATCH")

    if base_graph is not None:
        actual_base = base_graph.compute_digest()
        if actual_base != bundle.baseGraphDigest:
            reasons.append("BASE_GRAPH_DIGEST_MISMATCH")

    if head_graph is not None:
        actual_head = head_graph.compute_digest()
        if actual_head != bundle.headGraphDigest:
            reasons.append("HEAD_GRAPH_DIGEST_MISMATCH")

    replayed_decision: Literal["PASS", "BLOCK", "INCONCLUSIVE"] | None = None
    if replay_request is not None:
        replayed = evaluate_transitive_impact(replay_request)
        replayed_decision = replayed.policyDecision
        if replayed.baseGraphDigest != bundle.baseGraphDigest:
            reasons.append("REPLAY_BASE_GRAPH_DIGEST_MISMATCH")
        if replayed.headGraphDigest != bundle.headGraphDigest:
            reasons.append("REPLAY_HEAD_GRAPH_DIGEST_MISMATCH")
        if replayed.policyDecision != bundle.decision:
            reasons.append("DECISION_MISMATCH")
        if sorted(set(replayed.reasonCodes)) != sorted(set(bundle.reasonCodes)):
            reasons.append("REASON_CODES_MISMATCH")

    if reasons:
        return WorkflowEvidenceVerification(
            verified=False,
            tamperDetected=True,
            replayedDecision=replayed_decision,
            reasonCodes=sorted(set(reasons)),
        )

    return WorkflowEvidenceVerification(
        verified=True,
        tamperDetected=False,
        replayedDecision=replayed_decision or bundle.decision,
        reasonCodes=["VERIFIED"],
    )
