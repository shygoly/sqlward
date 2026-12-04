"""Golden graph benchmark & 8-dialect matrix verification with explicit per-dialect denominators."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any

import pytest

from lineage_agent import SUPPORTED_DIALECTS, ExecutionLimits, ParseColumnRequest, parse_column_lineage

GOLDEN_PATH = Path(__file__).resolve().parent / "golden" / "golden_cases.json"
GOLDEN_CASES: list[dict[str, Any]] = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))


def _extract_edge_sets(resp) -> tuple[set[tuple], set[tuple]]:
    direct: set[tuple] = set()
    indirect: set[tuple] = set()
    for stmt in resp.statements:
        for edge in stmt.edges:
            if edge.dependencyType == "DIRECT":
                direct.add(
                    (
                        edge.sourceTable,
                        edge.sourceColumn,
                        edge.targetTable,
                        edge.targetColumn,
                        edge.relation,
                        edge.maskingApplied,
                    )
                )
            else:
                indirect.add(
                    (
                        edge.sourceTable,
                        edge.sourceColumn,
                        edge.targetTable,
                        edge.targetColumn,
                        edge.relation,
                    )
                )
    return direct, indirect


def _ratio(num: int, den: int) -> float:
    return round(num / den, 6) if den > 0 else 1.0


def evaluate_subset(cases: list[dict[str, Any]]) -> dict[str, Any]:
    direct_tp = direct_fp = direct_fn = 0
    indirect_tp = indirect_fp = indirect_fn = 0
    status_correct = 0
    inconclusive_expected = 0
    inconclusive_actual = 0
    error_expected = 0
    error_actual = 0
    fabricated_edges_on_non_ok = 0
    dialects_covered: set[str] = set()
    by_dialect: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for case in cases:
        dialects_covered.add(case["dialect"])
        by_dialect[case["dialect"]].append(case)
        req = ParseColumnRequest(
            dialect=case["dialect"],
            sql=case["sql"],
            defaultSchema=case.get("defaultSchema"),
            catalogSchema=case.get("catalogSchema"),
        )
        resp = parse_column_lineage(req, limits=ExecutionLimits.for_profile("private"))
        got_direct, got_indirect = _extract_edge_sets(resp)
        exp_direct = {tuple(e) for e in case["expectedDirect"]}
        exp_indirect = {tuple(e) for e in case["expectedIndirect"]}

        if resp.status == case["expectedStatus"]:
            status_correct += 1
        if case["expectedStatus"] == "INCONCLUSIVE":
            inconclusive_expected += 1
        if resp.status == "INCONCLUSIVE":
            inconclusive_actual += 1
        if case["expectedStatus"] == "ERROR":
            error_expected += 1
        if resp.status == "ERROR":
            error_actual += 1

        if case["expectedStatus"] in {"INCONCLUSIVE", "ERROR"} and not exp_direct and not exp_indirect:
            fabricated_edges_on_non_ok += len(got_direct) + len(got_indirect)

        direct_tp += len(got_direct & exp_direct)
        direct_fp += len(got_direct - exp_direct)
        direct_fn += len(exp_direct - got_direct)

        indirect_tp += len(got_indirect & exp_indirect)
        indirect_fp += len(got_indirect - exp_indirect)
        indirect_fn += len(exp_indirect - got_indirect)

    total = len(cases)
    per_dialect: dict[str, Any] = {}
    if len(by_dialect) > 1:
        for d_name in sorted(by_dialect.keys()):
            sub = evaluate_subset(by_dialect[d_name])
            per_dialect[d_name] = {
                "cases": sub["totalCases"],
                "statusAccuracy": sub["statusAccuracy"],
                "directTp": sub["direct"]["tp"],
                "directGoldDenominator": sub["direct"]["goldDenominator"],
                "indirectTp": sub["indirect"]["tp"],
                "indirectGoldDenominator": sub["indirect"]["goldDenominator"],
                "inconclusiveActual": sub["unknownOrInconclusive"]["actualCount"],
                "fabricatedEdges": sub["fabricatedEdgesOnZeroEdgeNonOkCases"],
            }

    out: dict[str, Any] = {
        "totalCases": total,
        "dialectsCovered": sorted(dialects_covered),
        "statusAccuracy": _ratio(status_correct, total),
        "statusDenominator": total,
        "direct": {
            "tp": direct_tp,
            "fp": direct_fp,
            "fn": direct_fn,
            "precision": _ratio(direct_tp, direct_tp + direct_fp),
            "recall": _ratio(direct_tp, direct_tp + direct_fn),
            "predictedDenominator": direct_tp + direct_fp,
            "goldDenominator": direct_tp + direct_fn,
        },
        "indirect": {
            "tp": indirect_tp,
            "fp": indirect_fp,
            "fn": indirect_fn,
            "precision": _ratio(indirect_tp, indirect_tp + indirect_fp),
            "recall": _ratio(indirect_tp, indirect_tp + indirect_fn),
            "predictedDenominator": indirect_tp + indirect_fp,
            "goldDenominator": indirect_tp + indirect_fn,
        },
        "unknownOrInconclusive": {
            "expectedCount": inconclusive_expected,
            "actualCount": inconclusive_actual,
            "unknownRateOverAllCases": _ratio(inconclusive_actual, total),
            "denominator": total,
        },
        "errorCases": {
            "expectedCount": error_expected,
            "actualCount": error_actual,
        },
        "fabricatedEdgesOnZeroEdgeNonOkCases": fabricated_edges_on_non_ok,
    }
    if per_dialect:
        out["perDialect"] = per_dialect
    return out


def evaluate_golden_suite() -> dict[str, Any]:
    original = [c for c in GOLDEN_CASES if not c["id"].startswith("g27_") and int(c["id"][1:3]) <= 26]
    return {
        "original26": evaluate_subset(original),
        "expandedAll": evaluate_subset(GOLDEN_CASES),
    }


@pytest.mark.parametrize("case", GOLDEN_CASES, ids=[c["id"] for c in GOLDEN_CASES])
def test_golden_case(case: dict[str, Any]) -> None:
    req = ParseColumnRequest(
        dialect=case["dialect"],
        sql=case["sql"],
        defaultSchema=case.get("defaultSchema"),
        catalogSchema=case.get("catalogSchema"),
    )
    resp = parse_column_lineage(req, limits=ExecutionLimits.for_profile("private"))
    assert resp.status == case["expectedStatus"], f"{case['id']}: diagnostics={resp.diagnostics}"

    got_direct, got_indirect = _extract_edge_sets(resp)
    exp_direct = {tuple(e) for e in case["expectedDirect"]}
    exp_indirect = {tuple(e) for e in case["expectedIndirect"]}
    assert got_direct == exp_direct, f"{case['id']}: direct mismatch"
    assert got_indirect == exp_indirect, f"{case['id']}: indirect mismatch"

    expected_codes = case.get("expectedDiagnosticCodes")
    if expected_codes is not None:
        got_codes = [d.code for d in resp.diagnostics]
        for code in expected_codes:
            assert code in got_codes, f"{case['id']}: expected diagnostic {code}, got {got_codes}"

    assert resp.evidence is not None
    assert resp.evidence.dialect == case["dialect"]
    assert resp.evidence.inputSha256 == resp.sqlHash


def test_golden_suite_covers_all_supported_dialects_and_zero_fabrication() -> None:
    report = evaluate_golden_suite()
    metrics = report["expandedAll"]
    assert set(metrics["dialectsCovered"]) == set(SUPPORTED_DIALECTS)
    assert metrics["statusAccuracy"] == 1.0
    assert metrics["direct"]["precision"] == 1.0
    assert metrics["direct"]["recall"] == 1.0
    assert metrics["indirect"]["precision"] == 1.0
    assert metrics["indirect"]["recall"] == 1.0
    assert metrics["fabricatedEdgesOnZeroEdgeNonOkCases"] == 0


if __name__ == "__main__":
    print(json.dumps(evaluate_golden_suite(), indent=2, sort_keys=True))
