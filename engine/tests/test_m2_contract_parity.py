"""M2 cross-surface contract unification, parity, naming aliases, and explicit error tests."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import lineage_agent
import lineagekit
import sqlward
from app.main import app as compat_app
from lineage_agent import (
    CONTRACT_VERSION,
    EVIDENCE_VERSION,
    PARSER_VERSION,
    SUPPORTED_DIALECTS,
    CatalogTableSchema,
    DialectContext,
    ExecutionLimits,
    ParseColumnRequest,
    execute_parse,
    normalize_parse_response,
)
from lineage_agent.http_app import create_app

ENGINE_ROOT = Path(__file__).resolve().parents[1]
OPENAPI_PATH = ENGINE_ROOT / "contracts" / "openapi.json"


def _run_cli(module: str, args: list[str], stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", module, *args],
        cwd=ENGINE_ROOT,
        input=stdin_text,
        capture_output=True,
        text=True,
        check=False,
    )


def test_m2_lineagekit_namespace_preserves_upstream_compatibility() -> None:
    import importlib

    for mod, mod_name in ((lineagekit, "lineagekit"), (sqlward, "sqlward")):
        assert mod.__version__ == lineage_agent.__version__ == PARSER_VERSION
        assert mod.CONTRACT_VERSION == CONTRACT_VERSION == "1.0.0"
        assert mod.EVIDENCE_VERSION == EVIDENCE_VERSION == "1.2"
        assert mod.parse_column_lineage is lineage_agent.parse_column_lineage
        assert mod.execute_parse is lineage_agent.execute_parse
        assert mod.CatalogTableSchema is CatalogTableSchema
        assert mod.DialectContext is DialectContext
        assert mod.normalize_parse_response is normalize_parse_response
        assert mod.http_app.app is compat_app
        assert importlib.import_module(f"{mod_name}.http_app").app is compat_app


def test_m2_checked_in_openapi_matches_live_app_deterministically() -> None:
    live = create_app(ExecutionLimits.for_profile("private")).openapi()
    live["info"]["x-contract-version"] = CONTRACT_VERSION
    checked_in = json.loads(OPENAPI_PATH.read_text(encoding="utf-8"))
    assert live == checked_in
    assert "/health" in checked_in["paths"]
    assert "/v1/dialects" in checked_in["paths"]
    assert "/v1/contract" in checked_in["paths"]
    assert "/v1/parse/column" in checked_in["paths"]


def test_m2_discovery_endpoints_match_cli_and_lineagekit_alias() -> None:
    client = TestClient(create_app(ExecutionLimits.for_profile("private")))
    http_dialects = client.get("/v1/dialects")
    assert http_dialects.status_code == 200
    http_contract = client.get("/v1/contract")
    assert http_contract.status_code == 200

    for module in ("sqlward", "lineage_agent", "lineagekit"):
        cli_dialects = _run_cli(module, ["dialects"])
        assert cli_dialects.returncode == 0, cli_dialects.stderr
        assert json.loads(cli_dialects.stdout) == http_dialects.json()

        cli_contract = _run_cli(module, ["contract"])
        assert cli_contract.returncode == 0, cli_contract.stderr
        assert json.loads(cli_contract.stdout) == http_contract.json()


@pytest.mark.parametrize(
    "case_name,payload,expected_status",
    [
        (
            "postgres_ok_direct_and_indirect",
            {
                "dialect": "postgres",
                "sql": "INSERT INTO dws.t (a, b) SELECT x, SUM(y) FROM ods.s WHERE z > 0 GROUP BY x",
                "catalogSchema": {"ods.s": ["x", "y", "z"]},
            },
            "OK",
        ),
        (
            "mysql_with_dialect_context",
            {
                "dialect": "mysql",
                "sql": "INSERT INTO t (x) SELECT aa.x FROM a Aa",
                "dialectContext": {"lowerCaseTableNames": 1},
            },
            "OK",
        ),
        (
            "partial_catalog_star_inconclusive",
            {
                "dialect": "postgres",
                "sql": "INSERT INTO dws.t (x) SELECT * FROM ods.s",
                "catalogSchema": {"ods.s": {"columns": ["x"], "complete": False}},
            },
            "INCONCLUSIVE",
        ),
        (
            "tsql_case_collision_inconclusive",
            {
                "dialect": "tsql",
                "sql": "INSERT INTO [dws].[t] ([a], [b]) SELECT [Amount], [amount] FROM [ods].[s]",
            },
            "INCONCLUSIVE",
        ),
        (
            "syntax_error_explicit",
            {
                "dialect": "postgres",
                "sql": "INSERT INTO SELECT FROM WHERE ((",
            },
            "ERROR",
        ),
    ],
)
def test_m2_equivalent_requests_match_across_python_cli_and_http(
    case_name: str, payload: dict, expected_status: str
) -> None:
    limits = ExecutionLimits.for_profile("private")
    http_client = TestClient(create_app(limits))

    py_resp = execute_parse(ParseColumnRequest.model_validate(payload), limits=limits)
    http_resp = http_client.post("/v1/parse/column", json=payload)
    assert http_resp.status_code == 200, (case_name, http_resp.text)
    http_data = http_resp.json()

    cli_agent = _run_cli("lineage_agent", ["parse", "--request-json", json.dumps(payload)])
    cli_kit = _run_cli("lineagekit", ["parse", "--request-json", "-"], stdin_text=json.dumps(payload))

    expected_rc = 1 if expected_status == "ERROR" else 0
    assert cli_agent.returncode == expected_rc, (case_name, cli_agent.stderr)
    assert cli_kit.returncode == expected_rc, (case_name, cli_kit.stderr)

    agent_data = json.loads(cli_agent.stdout)
    kit_data = json.loads(cli_kit.stdout)

    assert py_resp.status == expected_status
    assert normalize_parse_response(py_resp) == normalize_parse_response(http_data)
    assert normalize_parse_response(agent_data) == normalize_parse_response(http_data)
    assert normalize_parse_response(kit_data) == normalize_parse_response(http_data)
    assert py_resp.evidence is not None
    assert (
        py_resp.evidence.contextSha256
        == http_data["evidence"]["contextSha256"]
        == agent_data["evidence"]["contextSha256"]
        == kit_data["evidence"]["contextSha256"]
    )


@pytest.mark.parametrize("dialect", SUPPORTED_DIALECTS)
def test_m2_all_dialects_request_json_matches_flag_cli(dialect: str, capsys: pytest.CaptureFixture[str]) -> None:
    from lineage_agent.cli import main as cli_main

    payload = {
        "dialect": dialect,
        "sql": "INSERT INTO dws.t (a, b) SELECT x, y + 1 FROM ods.s WHERE z = 1",
    }
    rc_flags = cli_main(["parse", "--dialect", dialect, "--sql", payload["sql"]])
    out_flags = capsys.readouterr().out
    rc_json = cli_main(["parse", "--request-json", json.dumps(payload)])
    out_json = capsys.readouterr().out
    assert rc_flags == 0 and rc_json == 0
    assert normalize_parse_response(json.loads(out_flags)) == normalize_parse_response(json.loads(out_json))


def test_m2_unsupported_inputs_are_explicit_and_sanitized() -> None:
    canary = "SYNTHETIC_M2_UNSUPPORTED_CANARY_777"
    client = TestClient(create_app(ExecutionLimits.for_profile("public")))

    # HTTP 422 on unsupported dialect, invalid dialectContext, and extra CatalogTableSchema key
    for bad_payload in (
        {"dialect": "db2", "sql": f"SELECT '{canary}'"},
        {"dialect": "mysql", "sql": f"SELECT '{canary}'", "dialectContext": {"unknownKey": 1}},
        {"dialect": "postgres", "sql": f"SELECT '{canary}'", "catalogSchema": {"s.t": {"columns": ["a"], "complete": True, "extra": 1}}},
        {"dialect": "postgres", "sql": ""},
    ):
        resp = client.post("/v1/parse/column", json=bad_payload)
        assert resp.status_code == 422
        body = resp.json()
        assert body["status"] == "ERROR"
        assert body["code"] == "VALIDATION_ERROR"
        assert canary not in resp.text

    # Offline CLI explicit error codes & public profile sanitization
    bad_json_cli = _run_cli("lineagekit", ["parse", "--profile", "public", "--request-json", f"{{not-json {canary}"])
    assert bad_json_cli.returncode == 1
    assert json.loads(bad_json_cli.stderr) == {
        "status": "ERROR",
        "code": "INVALID_JSON",
        "message": "invalid JSON request",
    }
    assert canary not in bad_json_cli.stderr

    bad_dialect_cli = _run_cli(
        "lineagekit",
        ["parse", "--profile", "public", "--request-json", json.dumps({"dialect": "db2", "sql": f"SELECT '{canary}'"})],
    )
    assert bad_dialect_cli.returncode == 1
    assert json.loads(bad_dialect_cli.stderr) == {
        "status": "ERROR",
        "code": "VALIDATION_ERROR",
        "message": "request validation failed",
    }
    assert canary not in bad_dialect_cli.stderr

    conflict_cli = _run_cli(
        "lineagekit",
        [
            "parse",
            "--profile",
            "public",
            "--sql",
            f"SELECT '{canary}'",
            "--request-json",
            json.dumps({"dialect": "postgres", "sql": f"SELECT '{canary}'"}),
        ],
    )
    assert conflict_cli.returncode == 1
    assert json.loads(conflict_cli.stderr)["code"] == "INVALID_INPUT"
    assert canary not in conflict_cli.stderr


def test_m2_inline_request_json_over_255_bytes_and_multistmt_normalization(capsys: pytest.CaptureFixture[str]) -> None:
    from lineage_agent.cli import main as cli_main

    long_sql = (
        "INSERT INTO dws.t (a) SELECT UPPER(x) FROM ods.s; "
        "INSERT INTO dws.t (a) SELECT ABS(x) FROM ods.s; "
        "-- " + ("padding_" * 40)
    )
    payload_str = json.dumps({"dialect": "postgres", "sql": long_sql})
    assert len(payload_str) > 350
    rc = cli_main(["parse", "--request-json", payload_str])
    assert rc == 0
    parsed = json.loads(capsys.readouterr().out)
    norm = normalize_parse_response(parsed)
    assert [s["edges"][0]["transformExpr"] for s in norm["statements"]] == ["ABS(s.x)", "UPPER(s.x)"]

    # Public profile tie-break by maskingApplied when transformExpr is null on both
    r1 = execute_parse(
        ParseColumnRequest(
            dialect="postgres",
            sql="INSERT INTO dws.t (a) SELECT MD5(x) FROM ods.s; INSERT INTO dws.t (a) SELECT UPPER(x) FROM ods.s",
        ),
        limits=ExecutionLimits.for_profile("private"),
    )
    dumped = r1.model_dump()
    for stmt in dumped["statements"]:
        for edge in stmt["edges"]:
            edge["transformExpr"] = None
    norm_masked = normalize_parse_response(dumped)
    assert [s["edges"][0]["maskingApplied"] for s in norm_masked["statements"]] == [False, True]
