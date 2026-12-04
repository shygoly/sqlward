"""Security, resource exhaustion, fail-closed isolation, IPC, log redaction, and CLI parity tests (T1.3 / T1-R3)."""

from __future__ import annotations

import json
import logging
import subprocess
import sys
import threading
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lineage_agent import ExecutionLimits, ParseColumnRequest, execute_parse, parse_column_lineage
from lineage_agent.http_app import create_app


def _bounded_client(**overrides) -> TestClient:
    limits = replace(ExecutionLimits.for_profile("private"), **overrides)
    return TestClient(create_app(limits))


def test_http_body_limit_enforced_before_json_decoding() -> None:
    client = _bounded_client(max_http_body_bytes=512)
    canary = "CANARY_OVERSIZED_BODY_SECRET_999"
    oversized_body = json.dumps({"dialect": "postgres", "sql": f"SELECT '{canary}' -- " + ("x" * 1024)})
    resp = client.post("/v1/parse/column", content=oversized_body, headers={"Content-Type": "application/json"})
    assert resp.status_code == 413
    body = resp.json()
    assert body["status"] == "ERROR"
    assert body["code"] == "PAYLOAD_TOO_LARGE"
    assert canary not in resp.text


def test_http_chunked_streaming_body_without_content_length_returns_413() -> None:
    """Verify BodySizeLimitMiddleware rejects streamed/chunked bodies lacking Content-Length."""
    canary = "CANARY_CHUNKED_STREAM_SECRET_111"

    def _chunks():
        yield b'{"dialect":"postgres","sql":"SELECT \''
        yield canary.encode("utf-8")
        for _ in range(32):
            yield b"a" * 64
        yield b'\'"}'

    client = _bounded_client(max_http_body_bytes=512)
    resp = client.post("/v1/parse/column", content=_chunks(), headers={"Content-Type": "application/json"})
    assert resp.status_code == 413
    assert resp.json()["code"] == "PAYLOAD_TOO_LARGE"
    assert canary not in resp.text


def test_public_profile_sql_byte_cap_64kib() -> None:
    limits = ExecutionLimits.for_profile("public")
    assert limits.max_sql_bytes == 65_536
    sql = "INSERT INTO dws.t (a) SELECT x FROM ods.s -- " + ("a" * 70_000)
    resp = parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=sql), limits=limits)
    assert resp.status == "ERROR"
    assert resp.statements == []
    assert resp.diagnostics[0].code == "SQL_TOO_LARGE"
    assert resp.evidence is not None
    assert resp.evidence.profile == "public"


def test_schema_table_and_column_limits() -> None:
    limits = replace(ExecutionLimits.for_profile("public"), max_schema_tables=2, max_schema_columns_per_table=3)
    too_many_tables = {f"ods.t{i}": ["a"] for i in range(3)}
    resp1 = parse_column_lineage(
        ParseColumnRequest(dialect="postgres", sql="INSERT INTO dws.t (a) SELECT x FROM ods.s", catalogSchema=too_many_tables),
        limits=limits,
    )
    assert resp1.status == "ERROR"
    assert resp1.diagnostics[0].code == "SCHEMA_LIMIT_EXCEEDED"
    assert resp1.statements == []

    too_many_cols = {"ods.s": ["c1", "c2", "c3", "c4"]}
    resp2 = parse_column_lineage(
        ParseColumnRequest(dialect="postgres", sql="INSERT INTO dws.t (a) SELECT x FROM ods.s", catalogSchema=too_many_cols),
        limits=limits,
    )
    assert resp2.status == "ERROR"
    assert resp2.diagnostics[0].code == "SCHEMA_LIMIT_EXCEEDED"
    assert resp2.statements == []


def test_preparse_nesting_token_and_statement_bounds() -> None:
    limits = replace(
        ExecutionLimits.for_profile("public"),
        max_nesting_depth=6,
        max_tokens=40,
        max_statements=2,
    )
    deep_sql = "INSERT INTO dws.t (a) SELECT " + ("(" * 10) + "x" + (")" * 10) + " FROM ods.s"
    r_nest = parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=deep_sql), limits=limits)
    assert r_nest.status == "ERROR"
    assert r_nest.diagnostics[0].code == "NESTING_LIMIT_EXCEEDED"
    assert r_nest.statements == []

    many_stmts = "SELECT 1; SELECT 2; SELECT 3"
    r_stmt = parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=many_stmts), limits=limits)
    assert r_stmt.status == "ERROR"
    assert r_stmt.diagnostics[0].code == "STATEMENT_LIMIT_EXCEEDED"
    assert r_stmt.statements == []

    many_tokens = "INSERT INTO dws.t (a) SELECT " + " + ".join(["x"] * 30) + " FROM ods.s"
    r_tok = parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=many_tokens), limits=limits)
    assert r_tok.status == "ERROR"
    assert r_tok.diagnostics[0].code == "TOKEN_LIMIT_EXCEEDED"
    assert r_tok.statements == []


def test_ast_node_limit_rejects_without_partial_ok() -> None:
    limits = replace(ExecutionLimits.for_profile("public"), max_ast_nodes=12)
    sql = "INSERT INTO dws.t (a, b, c) SELECT x + 1, y + 2, z + 3 FROM ods.s WHERE k = 1 AND m = 2"
    resp = parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=sql), limits=limits)
    assert resp.status == "ERROR"
    assert resp.diagnostics[0].code == "AST_LIMIT_EXCEEDED"
    assert resp.statements == []


def test_cartesian_edge_cap_refuses_truncated_ok() -> None:
    cols = [f"c{i}" for i in range(10)]
    filters = " AND ".join([f"f{j} > 0" for j in range(5)])
    sql = f"INSERT INTO dws.wide ({', '.join(cols)}) SELECT {', '.join(cols)} FROM ods.src WHERE {filters}"
    limits = replace(ExecutionLimits.for_profile("public"), max_edges=25)
    resp = parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=sql), limits=limits)
    assert resp.status == "ERROR"
    assert resp.diagnostics[0].code == "EDGE_LIMIT_EXCEEDED"
    assert resp.statements == []


def test_no_raw_sql_or_schema_leaked_in_errors_evidence_or_logs(caplog: pytest.LogCaptureFixture) -> None:
    canary_lit = "CANARY_SECRET_PATIENT_ID_987654321"
    canary_ident = "CANARY_QUOTED_COL_444"
    canary_schema = "CANARY_PRIV_SCHEMA_555"
    client = _bounded_client()

    with caplog.at_level(logging.DEBUG, logger="lineage_agent.http"):
        ok_resp = client.post(
            "/v1/parse/column",
            json={
                "dialect": "postgres",
                "defaultSchema": canary_schema,
                "catalogSchema": {f"{canary_schema}.tbl": [canary_ident]},
                "sql": f'INSERT INTO dws.t (a) SELECT "{canary_ident}" FROM {canary_schema}.tbl WHERE secret_col = \'{canary_lit}\'',
            },
        )
        assert ok_resp.status_code == 200
        ev_blob = json.dumps(ok_resp.json()["evidence"])
        assert canary_lit not in ev_blob
        assert canary_ident not in ev_blob
        assert canary_schema not in ev_blob

        err_resp = client.post(
            "/v1/parse/column",
            json={"dialect": "postgres", "sql": f'INSERT INTO SELECT "{canary_ident}", \'{canary_lit}\' FROM ((('},
        )
        assert err_resp.status_code == 200
        assert err_resp.json()["status"] == "ERROR"
        assert canary_lit not in err_resp.text
        assert canary_ident not in err_resp.text

        val_resp = client.post(
            "/v1/parse/column",
            json={"dialect": "unsupported_db", "sql": f"SELECT '{canary_lit}' FROM {canary_schema}.s"},
        )
        assert val_resp.status_code == 422
        assert canary_lit not in val_resp.text
        assert canary_schema not in val_resp.text

    log_blob = "\n".join(rec.getMessage() for rec in caplog.records)
    assert canary_lit not in log_blob
    assert canary_ident not in log_blob
    assert canary_schema not in log_blob


def test_isolated_worker_timeout_terminates_and_recovers() -> None:
    tight_limits = replace(
        ExecutionLimits.for_profile("private"),
        isolate_process=True,
        max_memory_mb=0,
        timeout_seconds=0.001,
    )
    req = ParseColumnRequest(dialect="postgres", sql="INSERT INTO dws.t (a) SELECT x FROM ods.s")
    timed_out = execute_parse(req, limits=tight_limits)
    assert timed_out.status == "ERROR"
    assert timed_out.statements == []
    assert timed_out.diagnostics[0].code == "PARSE_TIMEOUT"
    assert timed_out.evidence is not None
    assert timed_out.evidence.runtimeEnvironment is not None

    normal_limits = replace(
        ExecutionLimits.for_profile("private"),
        isolate_process=True,
        max_memory_mb=0,
        timeout_seconds=5.0,
    )
    recovered = execute_parse(req, limits=normal_limits)
    assert recovered.status == "OK"
    assert len(recovered.statements) == 1


def test_isolated_worker_oversized_ipc_result_rejected_cleanly() -> None:
    limits = replace(
        ExecutionLimits.for_profile("private"),
        isolate_process=True,
        max_memory_mb=0,
        max_ipc_result_bytes=128,
        timeout_seconds=5.0,
    )
    req = ParseColumnRequest(dialect="postgres", sql="INSERT INTO dws.t (a) SELECT x FROM ods.s")
    resp = execute_parse(req, limits=limits)
    assert resp.status == "ERROR"
    assert resp.statements == []
    assert resp.diagnostics[0].code == "RESULT_TOO_LARGE"


def test_isolated_worker_abrupt_eof_and_invalid_ipc_recover(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeProc:
        def __init__(self, exitcode: int):
            self.exitcode = exitcode
            self.pid = 99999

        def start(self):
            pass

        def is_alive(self):
            return False

        def join(self, timeout=None):
            pass

        def close(self):
            pass

    req = ParseColumnRequest(dialect="postgres", sql="INSERT INTO dws.t (a) SELECT x FROM ods.s")
    limits = replace(ExecutionLimits.for_profile("private"), isolate_process=True, max_concurrency=1)

    for behavior, exitcode, expected_code in [
        ("eof", 1, "WORKER_FAILED"),
        ("eof", -9, "WORKER_KILLED"),
        ("bad_json", 0, "WORKER_IPC_INVALID"),
        ("garbage", 0, "WORKER_IPC_INVALID"),
    ]:
        def read_frame(*args, **kwargs):
            if behavior == "eof":
                raise EOFError
            if behavior == "bad_json":
                return bytearray(b"OK:{not-valid-json")
            return bytearray(b"GARBAGE_FRAME")

        class FakeCtx:
            def Process(self, *args, **kwargs):
                return FakeProc(exitcode)

        monkeypatch.setattr("lineage_agent.worker._read_frame", read_frame)
        monkeypatch.setattr("lineage_agent.worker.multiprocessing.get_context", lambda _: FakeCtx())
        resp = execute_parse(req, limits=limits)
        assert resp.status == "ERROR"
        assert resp.statements == []
        assert resp.diagnostics[0].code == expected_code

    monkeypatch.undo()
    recovered = execute_parse(req, limits=replace(limits, isolate_process=False))
    assert recovered.status == "OK"


def test_concurrency_limit_returns_429(monkeypatch: pytest.MonkeyPatch) -> None:
    started = threading.Event()
    release = threading.Event()

    def slow_parse(request: ParseColumnRequest, limits: ExecutionLimits | None = None):
        started.set()
        release.wait(timeout=3.0)
        return parse_column_lineage(request, limits=limits)

    monkeypatch.setattr("lineage_agent.worker.parse_column_lineage", slow_parse)
    client = _bounded_client(max_concurrency=1, isolate_process=False)

    results: list[int] = []

    def first_call() -> None:
        r = client.post("/v1/parse/column", json={"dialect": "postgres", "sql": "INSERT INTO dws.t (a) SELECT x FROM ods.s"})
        results.append(r.status_code)

    t = threading.Thread(target=first_call)
    t.start()
    assert started.wait(timeout=2.0)
    try:
        second = client.post(
            "/v1/parse/column",
            json={"dialect": "postgres", "sql": "INSERT INTO dws.t (a) SELECT x FROM ods.s"},
        )
        assert second.status_code == 429
        assert second.json()["status"] == "ERROR"
        assert second.json()["code"] == "CONCURRENCY_LIMIT_EXCEEDED"
    finally:
        release.set()
        t.join(timeout=3.0)
    assert results == [200]


def test_unhandled_500_is_sanitized_without_canary_echo(monkeypatch: pytest.MonkeyPatch) -> None:
    canary = "CANARY_INTERNAL_EXCEPTION_500"

    def boom(*args, **kwargs):
        raise RuntimeError(f"boom {canary}")

    monkeypatch.setattr("lineage_agent.http_app.execute_parse", boom)
    client = TestClient(create_app(ExecutionLimits.for_profile("private")), raise_server_exceptions=False)
    resp = client.post(
        "/v1/parse/column",
        json={"dialect": "postgres", "sql": "INSERT INTO dws.t (a) SELECT x FROM ods.s"},
    )
    assert resp.status_code == 500
    body = resp.json()
    assert body == {"status": "ERROR", "code": "INTERNAL_ERROR", "message": "internal parser failure"}
    assert canary not in resp.text


def test_cli_parity_and_versioned_evidence_and_bundled_lock() -> None:
    sql = "INSERT INTO dws.t (a, b) SELECT x, SUM(y) FROM ods.s WHERE z = 1 GROUP BY x"
    schema = {"ods.s": ["x", "y", "z"]}

    http_client = TestClient(create_app(ExecutionLimits.for_profile("private")))
    http_resp = http_client.post(
        "/v1/parse/column",
        json={"dialect": "postgres", "sql": sql, "catalogSchema": schema},
    )
    assert http_resp.status_code == 200
    http_data = http_resp.json()

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "lineage_agent",
            "parse",
            "--dialect",
            "postgres",
            "--sql",
            sql,
            "--catalog-schema",
            json.dumps(schema),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    cli_data = json.loads(proc.stdout)
    assert cli_data == http_data

    ev = cli_data["evidence"]
    assert ev["evidenceVersion"] == "1.2"
    assert ev["contractVersion"] == "1.0.0"
    assert ev["parserVersion"] == "0.2.0"
    assert ev["dialect"] == "postgres"
    assert ev["inputSha256"] == cli_data["sqlHash"]
    assert ev["schemaSha256"] is not None
    assert ev["dependencyLockDigest"].startswith("sha256:")
    assert ev["contextSha256"]

    # Ensure bundled package lockfile matches project root lockfile byte-for-byte
    root = Path(__file__).resolve().parents[1]
    assert (root / "requirements.lock").read_bytes() == (root / "lineage_agent" / "requirements.lock").read_bytes()
