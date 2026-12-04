from __future__ import annotations

import hashlib
import json
from typing import Any, Literal

from pydantic import BaseModel, Field


def canonical_sha256(payload: Any) -> str:
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class QualifiedFieldId(BaseModel):
    system: str = "default"
    catalog: str = ""
    schemaName: str = ""
    table: str
    column: str
    dialect: str = "generic"
    statementId: str | None = None
    jobId: str | None = None
    version: str = "v1"

    def canonical_key(self) -> str:
        parts = [p for p in (self.catalog, self.schemaName, self.table, self.column) if p]
        return f"{self.system}://{'.'.join(parts)}"

    def table_key(self) -> str:
        parts = [p for p in (self.catalog, self.schemaName, self.table) if p]
        return f"{self.system}://{'.'.join(parts)}"


class SourceProvenance(BaseModel):
    sourceRevision: str
    statementIndex: int = 0
    jobId: str | None = None
    filePath: str | None = None
    parserBackend: str = "polyglot-sql"
    parserVersion: str = "0.14.4"


class AuthorizedMapping(BaseModel):
    mappingId: str
    sourceSystem: str
    sourceTable: str
    sourceColumn: str
    targetSystem: str
    targetTable: str
    targetColumn: str
    evidenceRef: str
    approved: bool = True


class WorkflowEdge(BaseModel):
    source: QualifiedFieldId
    target: QualifiedFieldId
    kind: Literal["DIRECT", "INDIRECT", "UNKNOWN"] = "DIRECT"
    relation: str = "TRANSFORM"
    provenance: SourceProvenance
    authorizedMappingId: str | None = None


class GraphSnapshot(BaseModel):
    snapshotVersion: str = "workflow-graph/v1"
    revision: str
    nodes: list[QualifiedFieldId] = Field(default_factory=list)
    edges: list[WorkflowEdge] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    incompleteCatalog: bool = False
    incompleteCoverage: list[str] = Field(default_factory=list)
    catalogDigest: str = ""
    graphDigest: str = ""

    def compute_digest(self) -> str:
        payload = {
            "snapshotVersion": self.snapshotVersion,
            "revision": self.revision,
            "nodes": sorted(
                [n.model_dump(mode="json") for n in self.nodes],
                key=lambda item: (
                    item["system"],
                    item["catalog"],
                    item["schemaName"],
                    item["table"],
                    item["column"],
                ),
            ),
            "edges": sorted(
                [e.model_dump(mode="json") for e in self.edges],
                key=lambda item: (
                    item["source"]["system"],
                    item["source"]["table"],
                    item["source"]["column"],
                    item["target"]["system"],
                    item["target"]["table"],
                    item["target"]["column"],
                    item["kind"],
                    item["relation"],
                ),
            ),
            "unknowns": sorted(set(self.unknowns)),
            "incompleteCatalog": self.incompleteCatalog,
            "incompleteCoverage": sorted(set(self.incompleteCoverage)),
            "catalogDigest": self.catalogDigest,
        }
        return canonical_sha256(payload)


def _dedupe_nodes(nodes: list[QualifiedFieldId]) -> list[QualifiedFieldId]:
    seen: dict[str, QualifiedFieldId] = {}
    for node in nodes:
        key = node.canonical_key()
        if key not in seen:
            seen[key] = node
    return [seen[k] for k in sorted(seen.keys())]


def _edge_signature(edge: WorkflowEdge) -> tuple[str, str, str, str, str]:
    return (
        edge.source.canonical_key(),
        edge.target.canonical_key(),
        edge.kind,
        edge.relation,
        edge.authorizedMappingId or "",
    )


def stitch_workflow_graph(
    *,
    revision: str,
    edges: list[WorkflowEdge],
    authorized_mappings: list[AuthorizedMapping] | None = None,
    unknowns: list[str] | None = None,
    incomplete_catalog: bool = False,
    catalog_digest: str = "",
) -> GraphSnapshot:
    """Compose cross-statement/job/system lineage without guessing unmapped cross-system links."""

    mappings = [m for m in (authorized_mappings or []) if m.approved]
    mapping_index: dict[tuple[str, str, str, str, str, str], AuthorizedMapping] = {
        (
            m.sourceSystem,
            m.sourceTable,
            m.sourceColumn,
            m.targetSystem,
            m.targetTable,
            m.targetColumn,
        ): m
        for m in mappings
    }

    accepted_edges: list[WorkflowEdge] = []
    coverage_gaps: list[str] = []
    nodes: list[QualifiedFieldId] = []
    seen_edges: set[tuple[str, str, str, str, str]] = set()

    for edge in edges:
        nodes.append(edge.source)
        nodes.append(edge.target)
        if edge.source.system != edge.target.system:
            lookup = (
                edge.source.system,
                edge.source.table,
                edge.source.column,
                edge.target.system,
                edge.target.table,
                edge.target.column,
            )
            matched = mapping_index.get(lookup)
            if matched is None:
                coverage_gaps.append(
                    f"UNMAPPED_CROSS_SYSTEM:{edge.source.canonical_key()}->{edge.target.canonical_key()}"
                )
                continue
            edge = edge.model_copy(update={"authorizedMappingId": matched.mappingId})

        sig = _edge_signature(edge)
        if sig not in seen_edges:
            seen_edges.add(sig)
            accepted_edges.append(edge)

    # Also detect similarly named fields across distinct systems that lack an authorized mapping
    by_field_name: dict[tuple[str, str], list[QualifiedFieldId]] = {}
    for node in _dedupe_nodes(nodes):
        by_field_name.setdefault((node.table.lower(), node.column.lower()), []).append(node)
    for (tbl, col), group in by_field_name.items():
        systems = sorted({n.system for n in group})
        if len(systems) > 1:
            for i in range(len(systems)):
                for j in range(i + 1, len(systems)):
                    s1, s2 = systems[i], systems[j]
                    has_fwd = any(
                        m.sourceSystem == s1
                        and m.targetSystem == s2
                        and m.sourceTable.lower() == tbl
                        and m.sourceColumn.lower() == col
                        for m in mappings
                    )
                    has_rev = any(
                        m.sourceSystem == s2
                        and m.targetSystem == s1
                        and m.sourceTable.lower() == tbl
                        and m.sourceColumn.lower() == col
                        for m in mappings
                    )
                    if not (has_fwd or has_rev):
                        coverage_gaps.append(
                            f"UNMAPPED_CROSS_SYSTEM:{s1}->{s2}:{tbl}.{col}"
                        )

    snapshot = GraphSnapshot(
        revision=revision,
        nodes=_dedupe_nodes(nodes),
        edges=accepted_edges,
        unknowns=sorted(set(unknowns or [])),
        incompleteCatalog=incomplete_catalog,
        incompleteCoverage=sorted(set(coverage_gaps)),
        catalogDigest=catalog_digest,
    )
    snapshot.graphDigest = snapshot.compute_digest()
    return snapshot


def apply_incremental_update(
    base_snapshot: GraphSnapshot,
    *,
    new_revision: str,
    added_edges: list[WorkflowEdge] | None = None,
    removed_edges: list[WorkflowEdge] | None = None,
    authorized_mappings: list[AuthorizedMapping] | None = None,
    added_unknowns: list[str] | None = None,
    incomplete_catalog: bool | None = None,
    catalog_digest: str | None = None,
) -> GraphSnapshot:
    removed_sigs = {_edge_signature(e) for e in (removed_edges or [])}
    retained = [e for e in base_snapshot.edges if _edge_signature(e) not in removed_sigs]
    combined_edges = retained + list(added_edges or [])
    combined_unknowns = list(base_snapshot.unknowns) + list(added_unknowns or [])
    return stitch_workflow_graph(
        revision=new_revision,
        edges=combined_edges,
        authorized_mappings=authorized_mappings,
        unknowns=combined_unknowns,
        incomplete_catalog=(
            base_snapshot.incompleteCatalog
            if incomplete_catalog is None
            else incomplete_catalog
        ),
        catalog_digest=(
            base_snapshot.catalogDigest if catalog_digest is None else catalog_digest
        ),
    )
