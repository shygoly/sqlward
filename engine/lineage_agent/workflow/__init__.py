"""Revision-bound impact / policy decision contracts (polyglot-workflow-security)."""

from .evidence import (
    WorkflowEvidenceBundle,
    WorkflowEvidenceVerification,
    export_workflow_evidence,
    verify_workflow_evidence,
)
from .graph import (
    AuthorizedMapping,
    GraphSnapshot,
    QualifiedFieldId,
    SourceProvenance,
    WorkflowEdge,
    apply_incremental_update,
    canonical_sha256,
    stitch_workflow_graph,
)
from .impact import (
    AffectedPath,
    ChangeImpactRequest,
    ChangeImpactResult,
    LineageEdgeRef,
    TransitiveImpactRequest,
    TransitiveImpactResult,
    decide_policy,
    diff_graphs,
    evaluate_transitive_impact,
)

__all__ = [
    "AffectedPath",
    "AuthorizedMapping",
    "ChangeImpactRequest",
    "ChangeImpactResult",
    "GraphSnapshot",
    "LineageEdgeRef",
    "QualifiedFieldId",
    "SourceProvenance",
    "TransitiveImpactRequest",
    "TransitiveImpactResult",
    "WorkflowEdge",
    "WorkflowEvidenceBundle",
    "WorkflowEvidenceVerification",
    "apply_incremental_update",
    "canonical_sha256",
    "decide_policy",
    "diff_graphs",
    "evaluate_transitive_impact",
    "export_workflow_evidence",
    "stitch_workflow_graph",
    "verify_workflow_evidence",
]
