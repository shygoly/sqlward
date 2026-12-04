"""Contract tests for the versioned schema grounding report (binding-report/v1)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from lineage_agent import (
    BINDING_REPORT_VERSION,
    BindingReportRequest,
    ParseColumnRequest,
    build_binding_report,
    parse_column_lineage,
)
from lineage_agent.parser import schema_fingerprint

ENGINE_ROOT = Path(__file__).resolve().parents[1]


def build(
    sql: str,
    *,
    dialect: str = "postgres",
    catalog: dict[str, object] | None = None,
    default_schema: str | None = None,
) -> object:
    return build_binding_report(
        BindingReportRequest(
            dialect=dialect,
            sql=sql,
            catalogSchema=catalog,  # type: ignore[arg-type]
            defaultSchema=default_schema,
        )
    )


def states(report) -> list[str]:
    return [reference.state for reference in report.references]


def only(report, reference: str = None):
    matches = [item for item in report.references if reference is None or item.reference == reference]
    assert len(matches) == 1, [(item.reference, item.state) for item in report.references]
    return matches[0]


# --------------------------------------------------------------------------------------
# Envelope, identity and provenance
# --------------------------------------------------------------------------------------


def test_report_envelope_carries_versioned_source_snapshot_and_no_edges() -> None:
    sql = "SELECT id FROM ods.t"
    catalog = {"ods.t": ["id", "name"]}
    report = build(sql, catalog=catalog)

    assert report.contractVersion == BINDING_REPORT_VERSION == "binding-report/v1"
    assert report.status == "OK"
    assert report.sqlHash == hashlib.sha256(sql.encode("utf-8")).hexdigest()
    assert report.source.catalogState == "provided"
    assert report.source.catalogSha256 == schema_fingerprint(catalog)
    assert report.source.defaultSchema is None
    assert report.source.dialect == "postgres"
    assert report.source.dialectContext is None
    assert report.source.identifierPolicy == "postgres:unquoted-lower,quoted-case-sensitive"
    assert report.source.statementCount == 1

    reference = only(report, "id")
    assert reference.state == "BOUND"
    assert reference.table == "ods.t"
    assert reference.column == "id"
    assert reference.statementIndex == 0
    assert reference.completeness == "complete"
    assert reference.reason is None

    payload = report.model_dump()
    assert "edges" not in payload
    assert all("edges" not in item for item in payload["references"])


def test_absent_catalog_records_absent_snapshot() -> None:
    report = build("SELECT t.id FROM ods.t")
    assert report.source.catalogState == "absent"
    assert report.source.catalogSha256 is None


def test_multi_statement_reports_statement_index_per_reference() -> None:
    report = build(
        "SELECT a FROM t; SELECT b FROM u",
        catalog={"t": ["a"], "u": ["b"]},
    )
    assert report.source.statementCount == 2
    assert [(item.reference, item.statementIndex) for item in report.references] == [
        ("a", 0),
        ("b", 1),
    ]
    assert states(report) == ["BOUND", "BOUND"]


# --------------------------------------------------------------------------------------
# Unknown outcomes require authoritative completeness
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize("sql", ["SELECT t.missing FROM ods.t t", "SELECT missing FROM ods.t"])
def test_complete_catalog_missing_column_is_unknown_column(sql: str) -> None:
    report = build(sql, catalog={"ods.t": {"columns": ["id"], "complete": True}})
    reference = only(report)
    assert reference.state == "UNKNOWN_COLUMN"
    assert reference.completeness == "complete"
    assert report.status == "INCONCLUSIVE"


def test_partial_catalog_missing_column_is_inconclusive_schema() -> None:
    report = build(
        "SELECT t.missing FROM ods.t t",
        catalog={"ods.t": {"columns": ["id"], "complete": False}},
    )
    reference = only(report)
    assert reference.state == "INCONCLUSIVE_SCHEMA"
    assert reference.completeness == "partial"
    assert reference.table == "ods.t"
    assert reference.column == "missing"


def test_absent_catalog_missing_column_is_inconclusive_schema() -> None:
    report = build("SELECT t.id FROM ods.t t")
    reference = only(report)
    assert reference.state == "INCONCLUSIVE_SCHEMA"
    assert reference.completeness == "absent"
    assert "catalog was not supplied" in (reference.reason or "")
    assert report.status == "INCONCLUSIVE"


def test_supplied_catalog_with_unknown_table_is_unknown_table() -> None:
    report = build("SELECT t.id FROM ods.t t", catalog={"ods.other": ["id"]})
    reference = only(report)
    assert reference.state == "UNKNOWN_TABLE"
    assert reference.completeness == "absent"
    assert reference.table == "ods.t"
    assert reference.column == "id"


def test_ambiguous_unqualified_column_is_ambiguous_column() -> None:
    report = build(
        "SELECT id FROM ods.a a JOIN ods.b b ON a.k = b.k",
        catalog={"ods.a": ["id", "k"], "ods.b": ["id", "k"]},
    )
    ambiguous = only(report, "id")
    assert ambiguous.state == "AMBIGUOUS_COLUMN"
    assert ambiguous.table is None
    assert ambiguous.column == "id"
    assert ambiguous.completeness == "complete"
    qualified = [item for item in report.references if item.reference != "id"]
    assert {item.state for item in qualified} == {"BOUND"}


def test_ambiguous_unqualified_column_with_partial_sibling_is_not_bound() -> None:
    report = build(
        "SELECT id FROM ods.a a JOIN ods.b b ON a.k = b.k",
        catalog={"ods.a": ["id", "k"], "ods.b": {"columns": ["k"], "complete": False}},
    )
    ambiguous = only(report, "id")
    assert ambiguous.state == "AMBIGUOUS_COLUMN"
    assert ambiguous.completeness == "partial"


# --------------------------------------------------------------------------------------
# Quoted identity, search path and dialect
# --------------------------------------------------------------------------------------


def test_quoted_mixed_case_identity_is_preserved() -> None:
    catalog = {"MySchema.MyTable": ["MixedCase"]}
    report = build('SELECT "MixedCase" FROM "MySchema"."MyTable"', catalog=catalog)

    reference = only(report)
    assert reference.reference == '"MixedCase"'
    assert reference.state == "BOUND"
    assert reference.table == "MySchema.MyTable"
    assert reference.column == "MixedCase"
    assert report.status == "OK"


def test_quoted_default_schema_is_preserved() -> None:
    catalog = {'"MySchema"."MyTable"': ["MixedCase"]}
    report = build(
        'SELECT "MixedCase" FROM "MyTable"',
        catalog=catalog,
        default_schema='"MySchema"',
    )
    reference = only(report)
    assert reference.state == "BOUND"
    assert reference.table == "MySchema.MyTable"
    assert reference.column == "MixedCase"
    assert report.source.defaultSchema == '"MySchema"'
    assert report.source.defaultSchemaSha256 is not None


def test_unsupported_sqlglot_dialect_is_inconclusive_dialect_per_reference() -> None:
    report = build("SELECT a FROM t", dialect="snowflake")
    assert report.status == "INCONCLUSIVE"
    assert report.source.dialect == "snowflake"
    assert [item.state for item in report.references] == ["INCONCLUSIVE_DIALECT"]
    assert report.references[0].table is None
    assert report.references[0].column is None
    assert any(item.code == "INCONCLUSIVE_DIALECT" for item in report.diagnostics)


def test_unknown_dialect_is_inconclusive_dialect_without_invented_references() -> None:
    report = build("SELECT a FROM t", dialect="not-a-dialect")
    assert report.status == "INCONCLUSIVE"
    assert report.references == []
    assert report.diagnostics[0].code == "INCONCLUSIVE_DIALECT"


# --------------------------------------------------------------------------------------
# Construct coverage: stars, predicates, joins, CTEs, write targets
# --------------------------------------------------------------------------------------


def test_star_requires_a_complete_catalog() -> None:
    bound = build("SELECT * FROM ods.t", catalog={"ods.t": ["id", "name"]})
    assert only(bound).state == "BOUND"
    assert only(bound).column == "*"
    assert only(bound).table == "ods.t"

    partial = build("SELECT * FROM ods.t", catalog={"ods.t": {"columns": ["id"], "complete": False}})
    assert only(partial).state == "INCONCLUSIVE_SCHEMA"
    assert only(partial).completeness == "partial"

    absent = build("SELECT * FROM ods.t")
    assert only(absent).state == "INCONCLUSIVE_SCHEMA"
    assert only(absent).completeness == "absent"


def test_qualified_star_preserves_qualifier_identity() -> None:
    report = build("SELECT t.* FROM ods.t t", catalog={"ods.t": ["id"]})
    reference = only(report)
    assert reference.reference == "t.*"
    assert reference.state == "BOUND"
    assert reference.column == "*"


def test_predicates_joins_and_ctes_resolve_to_physical_columns() -> None:
    sql = """
    WITH recent AS (
      SELECT o.user_id, o.amount
      FROM ods.orders o
      WHERE o.status = 'PAID'
    )
    SELECT u.name, r.amount
    FROM recent r
    JOIN ods.users u ON r.user_id = u.id
    """
    catalog = {
        "ods.orders": ["user_id", "amount", "status"],
        "ods.users": ["id", "name"],
    }
    report = build(sql, catalog=catalog)
    assert report.status == "OK"
    resolved = {(item.table, item.column, item.state) for item in report.references}
    assert ("ods.orders", "status", "BOUND") in resolved
    assert ("ods.orders", "amount", "BOUND") in resolved
    assert ("ods.orders", "user_id", "BOUND") in resolved
    assert ("ods.users", "name", "BOUND") in resolved
    assert ("ods.users", "id", "BOUND") in resolved
    assert "edges" not in report.model_dump()


def test_write_target_columns_are_bound_without_lineage_edges() -> None:
    report = build(
        "INSERT INTO dws.t (a, b) SELECT x, y FROM ods.s",
        catalog={"ods.s": ["x", "y"], "dws.t": ["a", "b"]},
    )
    assert report.status == "OK"
    resolved = {(item.reference, item.table, item.column, item.state) for item in report.references}
    assert ("x", "ods.s", "x", "BOUND") in resolved
    assert ("y", "ods.s", "y", "BOUND") in resolved
    assert ("a", "dws.t", "a", "BOUND") in resolved
    assert ("b", "dws.t", "b", "BOUND") in resolved
    assert "edges" not in report.model_dump()


def test_derived_source_unknown_column_is_reported_without_inventing_edges() -> None:
    report = build(
        "SELECT s.missing FROM (SELECT x FROM ods.t) s",
        catalog={"ods.t": ["x"]},
    )
    reference = only(report, "s.missing")
    assert reference.state == "UNKNOWN_COLUMN"
    assert reference.table == "s"
    assert reference.column == "missing"


# --------------------------------------------------------------------------------------
# CLI and legacy contract preservation
# --------------------------------------------------------------------------------------


def _run_cli(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "lineage_agent", *args],
        cwd=ENGINE_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_bind_matches_python_api() -> None:
    sql = "SELECT id FROM ods.t"
    catalog = {"ods.t": ["id"]}
    completed = _run_cli(
        [
            "bind",
            "--dialect",
            "postgres",
            "--sql",
            sql,
            "--catalog-schema",
            json.dumps(catalog),
            "--pretty",
        ]
    )
    assert completed.returncode == 0, completed.stderr
    cli_report = json.loads(completed.stdout)
    api_report = build(sql, catalog=catalog).model_dump()
    assert cli_report == api_report
    assert cli_report["contractVersion"] == BINDING_REPORT_VERSION


def test_cli_bind_request_json_matches_individual_flags() -> None:
    payload = {"dialect": "postgres", "sql": "SELECT id FROM ods.t", "catalogSchema": {"ods.t": ["id"]}}
    completed = _run_cli(["bind", "--request-json", json.dumps(payload)])
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout) == build(
        payload["sql"], catalog=payload["catalogSchema"]
    ).model_dump()


def test_cli_bind_reports_unsupported_dialect_as_inconclusive_not_error() -> None:
    completed = _run_cli(["bind", "--dialect", "snowflake", "--sql", "SELECT a FROM t"])
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["status"] == "INCONCLUSIVE"
    assert payload["references"][0]["state"] == "INCONCLUSIVE_DIALECT"


def test_existing_column_lineage_contract_is_unchanged() -> None:
    response = parse_column_lineage(
        ParseColumnRequest(
            dialect="postgres",
            sql="INSERT INTO dws.t (a) SELECT x FROM ods.s",
        )
    )
    assert response.status == "OK"
    assert response.statements[0].targetTable == "dws.t"
    assert [(edge.sourceTable, edge.sourceColumn, edge.targetColumn) for edge in response.statements[0].edges] == [
        ("ods.s", "x", "a")
    ]
    assert response.evidence is not None
    assert response.evidence.contractVersion == "1.0.0"
    assert response.evidence.evidenceVersion == "1.2"
