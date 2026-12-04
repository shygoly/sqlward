from __future__ import annotations

from collections import deque
from typing import Any, Literal

from pydantic import BaseModel, Field

from .graph import GraphSnapshot, WorkflowEdge


class LineageEdgeRef(BaseModel):
    sourceTable: str
    sourceColumn: str
    targetTable: str
    targetColumn: str
    relation: str
    kind: Literal["DIRECT", "INDIRECT", "UNKNOWN"] = "DIRECT"


class ChangeImpactRequest(BaseModel):
    baseRevision: str = Field(description="Immutable base SHA or snapshot id")
    headRevision: str = Field(description="Immutable head SHA or snapshot id")
    baseEdges: list[LineageEdgeRef] = Field(default_factory=list)
    headEdges: list[LineageEdgeRef] = Field(default_factory=list)
    protected: bool = False
    policyVersion: str = "impact-policy/v1"
    evidenceComplete: bool = True
    unknowns: list[str] = Field(default_factory=list)


class ChangeImpactResult(BaseModel):
    analysisStatus: Literal["OK", "INCONCLUSIVE", "ERROR"]
    policyDecision: Literal["PASS", "BLOCK", "INCONCLUSIVE"]
    baseRevision: str
    headRevision: str
    added: list[LineageEdgeRef] = Field(default_factory=list)
    removed: list[LineageEdgeRef] = Field(default_factory=list)
    changed: list[dict[str, Any]] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    reasonCodes: list[str] = Field(default_factory=list)
    evidenceRefs: list[str] = Field(default_factory=list)
    policyVersion: str


class AffectedPath(BaseModel):
    startNode: str
    endNode: str
    hops: list[str] = Field(default_factory=list)
    uncertainty: Literal["DIRECT", "INDIRECT", "UNKNOWN"] = "DIRECT"
    changeType: Literal["ADDED", "REMOVED", "DOWNSTREAM"] = "DOWNSTREAM"


class TransitiveImpactRequest(BaseModel):
    baseGraph: GraphSnapshot
    headGraph: GraphSnapshot
    protected: bool = False
    policyVersion: str = "impact-policy/v1"
    evidenceComplete: bool = True
    unsupportedSyntax: list[str] = Field(default_factory=list)
    maxDepth: int = Field(default=8, ge=1, le=64)
    maxPaths: int = Field(default=256, ge=1, le=4096)


class TransitiveImpactResult(BaseModel):
    analysisStatus: Literal["OK", "INCONCLUSIVE", "ERROR"]
    policyDecision: Literal["PASS", "BLOCK", "INCONCLUSIVE"]
    baseRevision: str
    headRevision: str
    baseGraphDigest: str
    headGraphDigest: str
    addedEdges: list[WorkflowEdge] = Field(default_factory=list)
    removedEdges: list[WorkflowEdge] = Field(default_factory=list)
    affectedPaths: list[AffectedPath] = Field(default_factory=list)
    impactedNodes: list[str] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    incompleteCoverage: list[str] = Field(default_factory=list)
    completeness: Literal["COMPLETE", "PARTIAL", "INCOMPLETE"] = "COMPLETE"
    confidence: Literal["HIGH", "MEDIUM", "LOW"] = "HIGH"
    reasonCodes: list[str] = Field(default_factory=list)
    evidenceRefs: list[str] = Field(default_factory=list)
    policyVersion: str


def _edge_key(edge: LineageEdgeRef) -> tuple[str, str, str, str, str, str]:
    return (
        edge.sourceTable,
        edge.sourceColumn,
        edge.targetTable,
        edge.targetColumn,
        edge.relation,
        edge.kind,
    )


def diff_graphs(
    base_edges: list[LineageEdgeRef],
    head_edges: list[LineageEdgeRef],
) -> tuple[list[LineageEdgeRef], list[LineageEdgeRef]]:
    base_map = {_edge_key(e): e for e in base_edges}
    head_map = {_edge_key(e): e for e in head_edges}
    added = [head_map[k] for k in head_map.keys() - base_map.keys()]
    removed = [base_map[k] for k in base_map.keys() - head_map.keys()]
    return added, removed


def decide_policy(request: ChangeImpactRequest) -> ChangeImpactResult:
    """Separate analysis status from policy decision; fail closed when protected."""

    if request.baseRevision == request.headRevision:
        return ChangeImpactResult(
            analysisStatus="OK",
            policyDecision="PASS",
            baseRevision=request.baseRevision,
            headRevision=request.headRevision,
            reasonCodes=["SAME_REVISION"],
            policyVersion=request.policyVersion,
            evidenceRefs=[f"base:{request.baseRevision}", f"head:{request.headRevision}"],
        )

    added, removed = diff_graphs(request.baseEdges, request.headEdges)
    unknowns = list(request.unknowns)
    reason_codes: list[str] = []
    analysis: Literal["OK", "INCONCLUSIVE", "ERROR"] = "OK"

    if not request.evidenceComplete:
        analysis = "INCONCLUSIVE"
        reason_codes.append("MISSING_EVIDENCE")
        unknowns.append("required evidence incomplete")

    if unknowns:
        analysis = "INCONCLUSIVE"
        if "UNKNOWNS_PRESENT" not in reason_codes:
            reason_codes.append("UNKNOWNS_PRESENT")

    if added:
        reason_codes.append("EDGES_ADDED")
    if removed:
        reason_codes.append("EDGES_REMOVED")

    if request.protected and (not request.evidenceComplete or unknowns):
        decision: Literal["PASS", "BLOCK", "INCONCLUSIVE"] = "BLOCK"
        reason_codes.append("PROTECTED_FAIL_CLOSED")
    elif analysis == "INCONCLUSIVE":
        decision = "INCONCLUSIVE"
    else:
        decision = "PASS"

    return ChangeImpactResult(
        analysisStatus=analysis,
        policyDecision=decision,
        baseRevision=request.baseRevision,
        headRevision=request.headRevision,
        added=added,
        removed=removed,
        unknowns=unknowns,
        reasonCodes=reason_codes,
        evidenceRefs=[f"base:{request.baseRevision}", f"head:{request.headRevision}"],
        policyVersion=request.policyVersion,
    )


def _wf_edge_key(edge: WorkflowEdge) -> tuple[str, str, str, str, str]:
    return (
        edge.source.canonical_key(),
        edge.target.canonical_key(),
        edge.kind,
        edge.relation,
        edge.authorizedMappingId or "",
    )


def _combine_kind(
    current: Literal["DIRECT", "INDIRECT", "UNKNOWN"],
    nxt: Literal["DIRECT", "INDIRECT", "UNKNOWN"],
) -> Literal["DIRECT", "INDIRECT", "UNKNOWN"]:
    if current == "UNKNOWN" or nxt == "UNKNOWN":
        return "UNKNOWN"
    if current == "INDIRECT" or nxt == "INDIRECT":
        return "INDIRECT"
    return "DIRECT"


def evaluate_transitive_impact(request: TransitiveImpactRequest) -> TransitiveImpactResult:
    """Compare pinned base/head GraphSnapshots, traverse bounded downstream paths, and gate."""

    base_graph = request.baseGraph
    head_graph = request.headGraph
    base_digest = base_graph.graphDigest or base_graph.compute_digest()
    head_digest = head_graph.graphDigest or head_graph.compute_digest()

    base_map = {_wf_edge_key(e): e for e in base_graph.edges}
    head_map = {_wf_edge_key(e): e for e in head_graph.edges}
    added = [head_map[k] for k in sorted(head_map.keys() - base_map.keys())]
    removed = [base_map[k] for k in sorted(base_map.keys() - head_map.keys())]

    adj: dict[str, list[WorkflowEdge]] = {}
    for edge in head_graph.edges:
        adj.setdefault(edge.source.canonical_key(), []).append(edge)
    for src in adj:
        adj[src].sort(key=lambda e: (e.target.canonical_key(), e.kind, e.relation))

    seeds: list[tuple[str, str, Literal["DIRECT", "INDIRECT", "UNKNOWN"], Literal["ADDED", "REMOVED"]]] = []
    for e in added:
        seeds.append((e.source.canonical_key(), e.target.canonical_key(), e.kind, "ADDED"))
    for e in removed:
        seeds.append((e.source.canonical_key(), e.target.canonical_key(), e.kind, "REMOVED"))

    affected_paths: list[AffectedPath] = []
    impacted_nodes: set[str] = set()
    bound_exceeded = False
    unknown_propagated = False

    for src, tgt, edge_kind, chg_type in seeds:
        if len(affected_paths) >= request.maxPaths:
            bound_exceeded = True
            break
        impacted_nodes.add(src)
        impacted_nodes.add(tgt)
        if edge_kind == "UNKNOWN":
            unknown_propagated = True
        affected_paths.append(
            AffectedPath(
                startNode=src,
                endNode=tgt,
                hops=[src, tgt],
                uncertainty=edge_kind,
                changeType=chg_type,
            )
        )

        # Bounded downstream BFS from tgt in headGraph
        queue: deque[tuple[str, list[str], Literal["DIRECT", "INDIRECT", "UNKNOWN"]]] = deque(
            [(tgt, [src, tgt], edge_kind)]
        )
        visited_at_depth: dict[str, int] = {tgt: 1}
        while queue:
            curr, path_nodes, path_kind = queue.popleft()
            depth = len(path_nodes) - 1
            if depth >= request.maxDepth:
                if adj.get(curr):
                    bound_exceeded = True
                continue
            for nxt_edge in adj.get(curr, []):
                nxt_node = nxt_edge.target.canonical_key()
                if nxt_node in path_nodes:
                    continue
                if len(affected_paths) >= request.maxPaths:
                    bound_exceeded = True
                    break
                nxt_kind = _combine_kind(path_kind, nxt_edge.kind)
                if nxt_kind == "UNKNOWN":
                    unknown_propagated = True
                nxt_path = path_nodes + [nxt_node]
                impacted_nodes.add(nxt_node)
                affected_paths.append(
                    AffectedPath(
                        startNode=src,
                        endNode=nxt_node,
                        hops=nxt_path,
                        uncertainty=nxt_kind,
                        changeType="DOWNSTREAM",
                    )
                )
                prev_d = visited_at_depth.get(nxt_node)
                if prev_d is None or len(nxt_path) - 1 < prev_d:
                    visited_at_depth[nxt_node] = len(nxt_path) - 1
                    queue.append((nxt_node, nxt_path, nxt_kind))
            if bound_exceeded:
                break

    unknowns = sorted(
        set(base_graph.unknowns)
        | set(head_graph.unknowns)
        | ({"required evidence incomplete"} if not request.evidenceComplete else set())
        | ({"incomplete catalog"} if (base_graph.incompleteCatalog or head_graph.incompleteCatalog) else set())
        | set(request.unsupportedSyntax)
    )
    incomplete_coverage = sorted(
        set(base_graph.incompleteCoverage) | set(head_graph.incompleteCoverage)
    )

    reason_codes: list[str] = []
    if base_graph.revision == head_graph.revision and base_digest == head_digest:
        reason_codes.append("SAME_REVISION")
    if added:
        reason_codes.append("EDGES_ADDED")
    if removed:
        reason_codes.append("EDGES_REMOVED")
    if not request.evidenceComplete:
        reason_codes.append("MISSING_EVIDENCE")
    if base_graph.incompleteCatalog or head_graph.incompleteCatalog:
        reason_codes.append("INCOMPLETE_CATALOG")
    if incomplete_coverage:
        reason_codes.append("UNMAPPED_CROSS_SYSTEM")
    if request.unsupportedSyntax:
        reason_codes.append("UNSUPPORTED_SYNTAX")
    if unknown_propagated or any(e.kind == "UNKNOWN" for e in head_graph.edges):
        reason_codes.append("UNKNOWN_EDGE_PROPAGATED")
    if bound_exceeded:
        reason_codes.append("BOUND_EXCEEDED")
    if unknowns and "UNKNOWNS_PRESENT" not in reason_codes:
        reason_codes.append("UNKNOWNS_PRESENT")

    has_uncertainty = bool(
        unknowns
        or incomplete_coverage
        or unknown_propagated
        or bound_exceeded
        or not request.evidenceComplete
        or request.unsupportedSyntax
        or base_graph.incompleteCatalog
        or head_graph.incompleteCatalog
        or any(e.kind == "UNKNOWN" for e in head_graph.edges)
    )

    analysis: Literal["OK", "INCONCLUSIVE", "ERROR"] = "INCONCLUSIVE" if has_uncertainty else "OK"
    if request.protected and has_uncertainty:
        decision: Literal["PASS", "BLOCK", "INCONCLUSIVE"] = "BLOCK"
        reason_codes.append("PROTECTED_FAIL_CLOSED")
    elif has_uncertainty:
        decision = "INCONCLUSIVE"
    else:
        decision = "PASS"

    if not request.evidenceComplete or base_graph.incompleteCatalog or head_graph.incompleteCatalog:
        completeness: Literal["COMPLETE", "PARTIAL", "INCOMPLETE"] = "INCOMPLETE"
    elif incomplete_coverage or unknowns or request.unsupportedSyntax or bound_exceeded:
        completeness = "PARTIAL"
    else:
        completeness = "COMPLETE"

    if completeness == "COMPLETE" and not unknown_propagated:
        confidence: Literal["HIGH", "MEDIUM", "LOW"] = "HIGH"
    elif completeness == "PARTIAL":
        confidence = "MEDIUM"
    else:
        confidence = "LOW"

    return TransitiveImpactResult(
        analysisStatus=analysis,
        policyDecision=decision,
        baseRevision=base_graph.revision,
        headRevision=head_graph.revision,
        baseGraphDigest=base_digest,
        headGraphDigest=head_digest,
        addedEdges=added,
        removedEdges=removed,
        affectedPaths=affected_paths,
        impactedNodes=sorted(impacted_nodes),
        unknowns=unknowns,
        incompleteCoverage=incomplete_coverage,
        completeness=completeness,
        confidence=confidence,
        reasonCodes=sorted(set(reason_codes)),
        evidenceRefs=[
            f"base:{base_graph.revision}:{base_digest[:12]}",
            f"head:{head_graph.revision}:{head_digest[:12]}",
        ],
        policyVersion=request.policyVersion,
    )
