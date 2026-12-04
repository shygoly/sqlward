"""Canonical contract discovery and normalized graph helpers shared across CLI, HTTP, and SDK."""

from __future__ import annotations

from typing import Any

from .dialects import IDENTIFIER_POLICIES, SUPPORTED_DIALECTS
from .models import ContractMetadataResponse, DialectsResponse, ParseColumnResponse
from .parser import CONTRACT_VERSION, EVIDENCE_VERSION, PARSER_VERSION


def build_dialects_response() -> DialectsResponse:
    """Return the canonical dialect and identifier policy discovery payload."""
    return DialectsResponse(
        dialects=list(SUPPORTED_DIALECTS),
        identifierPolicies={d: IDENTIFIER_POLICIES[d] for d in SUPPORTED_DIALECTS},
    )


def build_contract_metadata() -> ContractMetadataResponse:
    """Return versioned product contract metadata shared across CLI, HTTP, and SDK."""
    return ContractMetadataResponse(
        contractVersion=CONTRACT_VERSION,
        evidenceVersion=EVIDENCE_VERSION,
        parserVersion=PARSER_VERSION,
        dialects=list(SUPPORTED_DIALECTS),
        profiles=["private", "public"],
    )


def _edge_sort_key(edge: dict[str, Any]) -> tuple[str, str, str, str, str, str, str, bool]:
    return (
        edge["dependencyType"],
        edge["sourceTable"],
        edge["sourceColumn"],
        edge["targetTable"],
        edge["targetColumn"],
        edge["relation"],
        "" if edge["transformExpr"] is None else edge["transformExpr"],
        edge["maskingApplied"],
    )


def normalize_parse_response(response: ParseColumnResponse | dict[str, Any]) -> dict[str, Any]:
    """Return a canonical, transport-independent representation of a parse response.

    Matches ``normalizeParseResponse`` in the TypeScript SDK so equivalent requests
    executed via Python API, offline CLI, HTTP ``POST /v1/parse/column``, and the
    TypeScript SDK can be compared deterministically without coupling to server-side
    diagnostic prose or statement/edge ordering differences.
    """
    payload = response.model_dump() if isinstance(response, ParseColumnResponse) else response

    normalized_statements: list[dict[str, Any]] = []
    for stmt in payload.get("statements", []):
        edges = [
            {
                "sourceTable": edge["sourceTable"],
                "sourceColumn": edge["sourceColumn"],
                "targetTable": edge["targetTable"],
                "targetColumn": edge["targetColumn"],
                "dependencyType": edge["dependencyType"],
                "relation": edge["relation"],
                "transformExpr": edge.get("transformExpr"),
                "maskingApplied": bool(edge.get("maskingApplied", False)),
            }
            for edge in stmt.get("edges", [])
        ]
        edges.sort(key=_edge_sort_key)
        normalized_statements.append(
            {
                "targetTable": stmt["targetTable"],
                "edges": edges,
                "warningCount": len(stmt.get("warnings", [])),
            }
        )
    normalized_statements.sort(
        key=lambda s: (
            s["targetTable"],
            len(s["edges"]),
            s["warningCount"],
            tuple(_edge_sort_key(e) for e in s["edges"]),
        )
    )

    diagnostics = [
        {
            "code": diag["code"],
            "severity": diag["severity"],
            "statementIndex": diag.get("statementIndex"),
        }
        for diag in payload.get("diagnostics", [])
    ]

    raw_evidence = payload.get("evidence")
    normalized_evidence: dict[str, Any] | None = None
    if raw_evidence is not None:
        normalized_evidence = {
            "evidenceVersion": raw_evidence["evidenceVersion"],
            "contractVersion": raw_evidence["contractVersion"],
            "parserVersion": raw_evidence["parserVersion"],
            "dialect": raw_evidence["dialect"],
            "identifierPolicy": raw_evidence["identifierPolicy"],
            "profile": raw_evidence["profile"],
            "inputSha256": raw_evidence["inputSha256"],
            "effectiveLimitsSha256": raw_evidence["effectiveLimitsSha256"],
            "contextSha256": raw_evidence["contextSha256"],
            "statementCount": raw_evidence["statementCount"],
            "diagnosticCodes": list(raw_evidence["diagnosticCodes"]),
        }

    return {
        "status": payload["status"],
        "sqlHash": payload["sqlHash"],
        "statements": normalized_statements,
        "diagnostics": diagnostics,
        "evidence": normalized_evidence,
    }
