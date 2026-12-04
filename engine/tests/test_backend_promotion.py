"""Parser backend promotion 2.5: explicit opt-in, parity shape and rollback.

The polyglot-sql backend is an optional dependency, so every backend-specific
assertion branches on availability instead of skipping. That keeps the recorded
skip set stable for the M1 audit and exercises the fail-closed path in CI.
"""

from __future__ import annotations

import importlib.util

from fastapi.testclient import TestClient

import pytest

from lineage_agent import parser
from lineage_agent.backends import get_backend
from lineage_agent.backends.promotion import BACKEND_ENV, promotion_state
from lineage_agent.http_app import app
from lineage_agent.limits import ExecutionLimits
from lineage_agent.models import ParseColumnRequest

INSERT_SQL = "INSERT INTO dws.t (a, b) SELECT s.x, s.y FROM ods.s s"
UPDATE_SQL = "UPDATE dws.t SET a = 1"


def _polyglot_available() -> bool:
    return importlib.util.find_spec("polyglot_sql") is not None


def _edge_keys(response) -> set[tuple[str, str, str, str, str]]:
    return {
        (e.sourceTable, e.sourceColumn, e.targetTable, e.targetColumn, e.relation)
        for statement in response.statements
        for e in statement.edges
    }


@pytest.fixture(autouse=True)
def _clear_backend_env(monkeypatch):
    monkeypatch.delenv(BACKEND_ENV, raising=False)


def test_default_backend_is_polyglot() -> None:
    assert promotion_state()["activeBackend"] == "polyglot-sql"
    response = parser.parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=INSERT_SQL))
    assert response.evidence is not None
    assert response._backend == "polyglot-sql"
    if not _polyglot_available():
        assert response.diagnostics[0].code == "POLYGLOT_BACKEND_UNAVAILABLE"
        return
    assert response.status == "OK"
    assert _edge_keys(response) == {
        ("ods.s", "x", "dws.t", "a", "COPY"),
        ("ods.s", "y", "dws.t", "b", "COPY"),
    }


def test_polyglot_backend_parses_insert_when_opted_in(monkeypatch) -> None:
    monkeypatch.setenv(BACKEND_ENV, "polyglot-sql")
    response = parser.parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=INSERT_SQL))
    assert response.evidence is not None
    assert response._backend == "polyglot-sql"
    if not _polyglot_available():
        assert response.status == "INCONCLUSIVE"
        assert response.diagnostics[0].code == "POLYGLOT_BACKEND_UNAVAILABLE"
        return
    assert response.status == "OK"
    assert _edge_keys(response) == {
        ("ods.s", "x", "dws.t", "a", "COPY"),
        ("ods.s", "y", "dws.t", "b", "COPY"),
    }


def test_polyglot_backend_keeps_unsupported_shapes_inconclusive(monkeypatch) -> None:
    monkeypatch.setenv(BACKEND_ENV, "polyglot-sql")
    response = parser.parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=UPDATE_SQL))
    assert response.status == "INCONCLUSIVE"
    assert response.statements == []
    expected = (
        "UNSUPPORTED_STATEMENT" if _polyglot_available() else "POLYGLOT_BACKEND_UNAVAILABLE"
    )
    assert [d.code for d in response.diagnostics] == [expected]


def test_rollback_restores_sqlglot(monkeypatch) -> None:
    assert promotion_state()["activeBackend"] == "polyglot-sql"

    monkeypatch.setenv(BACKEND_ENV, "sqlglot")
    assert parser.parse_column_lineage(
        ParseColumnRequest(dialect="postgres", sql=INSERT_SQL)
    )._backend == "sqlglot"

    monkeypatch.delenv(BACKEND_ENV, raising=False)
    assert promotion_state()["activeBackend"] == "polyglot-sql"


def test_unknown_backend_fails_closed(monkeypatch) -> None:
    monkeypatch.setenv(BACKEND_ENV, "duckdb")
    response = parser.parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=INSERT_SQL))
    assert response.status == "ERROR"
    assert response.diagnostics[0].code == "PARSER_BACKEND_UNKNOWN"
    assert response.statements == []


def test_sqlglot_backend_bypasses_polyglot_selection(monkeypatch) -> None:
    monkeypatch.setenv(BACKEND_ENV, "polyglot-sql")
    response = get_backend("sqlglot").parse_column_lineage(
        ParseColumnRequest(dialect="postgres", sql=INSERT_SQL)
    )
    assert response.evidence is not None
    assert response._backend == "sqlglot"


def test_public_profile_redacts_polyglot_diagnostics(monkeypatch) -> None:
    monkeypatch.setenv(BACKEND_ENV, "polyglot-sql")
    limits = ExecutionLimits(profile="public", isolate_process=True, max_memory_mb=256)
    response = parser.parse_column_lineage(
        ParseColumnRequest(dialect="postgres", sql=UPDATE_SQL),
        limits=limits,
    )
    assert response.status == "INCONCLUSIVE"
    assert response.diagnostics[0].message == "available evidence does not establish column lineage"


def test_http_endpoint_honors_backend_switch(monkeypatch) -> None:
    client = TestClient(app)
    body = {"dialect": "postgres", "sql": INSERT_SQL}

    polyglot = client.post("/v1/parse/column", json=body)
    assert polyglot.status_code == 200

    monkeypatch.setenv(BACKEND_ENV, "sqlglot")
    sqlglot = client.post("/v1/parse/column", json=body)
    assert sqlglot.status_code == 200
    if _polyglot_available():
        assert polyglot.json()["statements"] == sqlglot.json()["statements"]
