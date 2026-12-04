"""Synthetic acceptance cases for the second LineageKit review."""

from __future__ import annotations

import inspect
import logging
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from ipc_fixture import _fault_fixture

from lineage_agent import worker
from lineage_agent.http_app import create_app
from lineage_agent.limits import ExecutionLimits
from lineage_agent.models import ParseColumnRequest
from lineage_agent.parser import parse_column_lineage

SERVICE = Path(__file__).resolve().parents[1]
A_TO_T = "INSERT INTO t (x) SELECT x FROM a"


def parse(sql=A_TO_T, **kwargs):
    return parse_column_lineage(ParseColumnRequest(**({"dialect": "postgres", "sql": sql} | kwargs)))


def test_f01_receive_uses_a_deadline_for_the_entire_frame():
    # The production path must not hand a ready descriptor to a blocking message read.
    assert ".recv_bytes(" not in inspect.getsource(worker._execute_in_subprocess)


def test_f02_source_changes_are_bound_to_the_context(tmp_path):
    def evidence(root):
        code = (
            "from lineage_agent.models import ParseColumnRequest; "
            "from lineage_agent.parser import parse_column_lineage; "
            "r=parse_column_lineage(ParseColumnRequest(dialect='postgres',sql='SELECT 1')); "
            "print(r.evidence.buildSourceIdentity,r.evidence.contextSha256)"
        )
        return subprocess.check_output([sys.executable, "-c", code], cwd=root, text=True).split()

    for name in ("first", "second"):
        for package in ("lineage_agent", "app"):
            shutil.copytree(SERVICE / package, tmp_path / name / package)
    changed = tmp_path / "second" / "lineage_agent" / "parser.py"
    changed.write_bytes(changed.read_bytes() + b"\n# Second build fixture\n")

    first = evidence(tmp_path / "first")
    assert first == evidence(tmp_path / "first")
    second = evidence(tmp_path / "second")
    assert first[0] != second[0]
    assert first[1] != second[1]


@pytest.mark.parametrize("sql,request_args", [
    ("INSERT INTO t (x) SELECT x FROM c1.s.a a JOIN c2.s.a b ON a.k = b.k", {}),
    ("INSERT INTO c1.s.t (x) SELECT a.x FROM c2.s.a a", {}),
    ('INSERT INTO s.t (x) SELECT x FROM "s.a"', {}),
    (A_TO_T, {"defaultSchema": "c1.s"}),
    (A_TO_T, {"catalogSchema": {"c1.s.a": ["x"], "c2.s.a": ["y"]}}),
    ("INSERT INTO t (x) SELECT wrong.a.x FROM s.a", {}),
])
def test_f07_unrepresentable_or_mismatched_namespace(sql, request_args):
    result = parse(sql, **request_args)
    assert result.status == "INCONCLUSIVE"
    assert not result.statements


def test_f07_schema_qualification_and_default_schema():
    result = parse("INSERT INTO t (x) SELECT s.a.x FROM s.a", defaultSchema="s")
    edge = result.statements[0].edges[0]
    assert (edge.sourceTable, edge.targetTable) == ("s.a", "s.t")


@pytest.mark.parametrize("b,expected", [
    (None, "INCONCLUSIVE"),
    ({"columns": ["k"], "complete": False}, "INCONCLUSIVE"),
    (["k"], "OK"),
    (["k", "id"], "INCONCLUSIVE"),
])
def test_f08_absence_requires_complete_evidence(b, expected):
    catalog = {"a": ["id", "k"]}
    if b is not None:
        catalog["b"] = b
    result = parse("INSERT INTO t (x) SELECT id FROM a JOIN b ON a.k = b.k", catalogSchema=catalog)
    assert result.status == expected
    if expected == "OK":
        assert result.statements[0].edges[0].sourceTable == "a"
    else:
        assert not result.statements


def test_f08_explicit_binding_and_partial_star():
    catalog = {"a": {"columns": ["x"], "complete": False}}
    assert parse("INSERT INTO t (x) SELECT a.x FROM a", catalogSchema=catalog).status == "OK"
    assert parse("INSERT INTO t (x) SELECT * FROM a", catalogSchema=catalog).status == "INCONCLUSIVE"
    assert parse("INSERT INTO t (x) SELECT a.x FROM a", catalogSchema={"a": ["y"]}).status == "INCONCLUSIVE"


@pytest.mark.parametrize("sql", [
    "WITH v AS (SELECT a AS id, b AS id FROM s) INSERT INTO t (x) SELECT id FROM v",
    "INSERT INTO t (x) SELECT id FROM (SELECT a AS id, b AS id FROM s) v",
    "INSERT INTO t (x) SELECT id FROM (SELECT a AS id, b AS id FROM s UNION ALL SELECT c, d FROM z) v",
])
def test_f09_duplicate_derived_output_does_not_pick_first(sql):
    result = parse(sql)
    assert result.status == "INCONCLUSIVE"
    assert not result.statements


@pytest.mark.parametrize("sql", [
    "WITH v (one, two) AS (SELECT a AS id, b AS id FROM s) INSERT INTO t (x) SELECT two FROM v",
    "INSERT INTO t (x) SELECT two FROM (SELECT a AS id, b AS id FROM s) v(one, two)",
    "INSERT INTO t (x,y) SELECT a AS id, b AS id FROM s",
])
def test_f09_explicit_positions_remain_valid(sql):
    assert parse(sql).status == "OK"


@pytest.mark.parametrize("dialect,context0,context1", [
    ("mysql", {"lowerCaseTableNames": 0}, {"lowerCaseTableNames": 1}),
    ("tsql", {"collation": "Latin1_General_100_BIN2"}, {"collation": "Latin1_General_100_CI_AS"}),
])
def test_f10_dialect_context_changes_binding_and_evidence(dialect, context0, context1):
    sql = "INSERT INTO t (x) SELECT aa.x FROM a Aa"
    results = [parse(sql, dialect=dialect, dialectContext=c) for c in (context0, context1, None)]
    assert [r.status for r in results] == ["INCONCLUSIVE", "OK", "INCONCLUSIVE"]
    assert len({r.evidence.contextSha256 for r in results}) == 3


def test_f11_public_diagnostics_and_cli_errors_have_no_input_names(tmp_path, caplog):
    client = TestClient(create_app(ExecutionLimits.for_profile("public")))
    marker = "SYNTHETIC_PRIVATE_IDENTIFIER"
    result = client.post("/v1/parse/column", json={
        "dialect": "postgres", "sql": "SELECT 1", "catalogSchema": {marker: 5},
    })
    assert result.status_code == 422
    assert marker not in result.text + caplog.text

    request = ParseColumnRequest(dialect="postgres", sql=f"INSERT INTO t (x) SELECT * FROM {marker}")
    limits = ExecutionLimits.for_profile("public")
    with caplog.at_level(logging.WARNING):
        response = parse_column_lineage(request, limits=limits)
        assert response.status == "INCONCLUSIVE"
        assert marker.lower() not in response.model_dump_json().lower()
        parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=f"SHOW {marker}"), limits=limits)
        assert marker not in caplog.text

    cli = subprocess.run([
        sys.executable, "-m", "lineage_agent", "parse", "--profile", "public", "--dialect",
        "postgres", "--file", str(tmp_path / marker),
    ], cwd=SERVICE, capture_output=True, text=True)
    assert cli.returncode == 1
    assert marker not in cli.stdout + cli.stderr


def test_f11_public_result_warning_and_expression_privacy():
    marker = "SYNTHETIC_PRIVATE_IDENTIFIER"
    req = ParseColumnRequest(dialect="postgres", sql=f"""
        INSERT INTO t ({marker}, y) SELECT 1, x + 2 FROM a WHERE x::text <> '{marker}'
    """)
    result = parse_column_lineage(req, limits=ExecutionLimits.for_profile("public"))
    assert result.status == "OK"
    statement = result.statements[0]
    assert any(e.targetColumn.lower() == marker.lower() for e in statement.edges)
    assert all(e.transformExpr is None for e in statement.edges)
    assert all(marker.lower() not in w.lower() for w in statement.warnings)


def _fixture_executor(monkeypatch, mode, pids):
    import os
    import signal

    spawn = worker.multiprocessing.get_context("spawn")
    progress = spawn.RawValue("b", 0)

    class FixtureProcess:
        def __init__(self, *, target, args, daemon):
            self.process = spawn.Process(target=_fault_fixture, args=(*args, mode, progress), daemon=daemon)

        def __getattr__(self, name):
            return getattr(self.process, name)

        def start(self):
            self.process.start()
            pids.append(self.pid)
            if mode == "killed":
                os.kill(self.pid, signal.SIGKILL)

    class FixtureContext:
        Process = FixtureProcess

    monkeypatch.setattr(worker.multiprocessing, "get_context", lambda _: FixtureContext())
    return progress


@pytest.mark.parametrize("mode", ["short_header", "short_body"])
def test_f01_short_reads_are_bounded_and_reaped(monkeypatch, mode):
    import os
    import time
    from dataclasses import replace

    limits = replace(ExecutionLimits.for_profile("private"), isolate_process=True,
                     max_concurrency=1, timeout_seconds=0.85)
    request = ParseColumnRequest(dialect="postgres", sql=A_TO_T)
    elapsed = []
    pids = []
    with monkeypatch.context() as patch:
        progress = _fixture_executor(patch, mode, pids)
        for _ in range(20):
            progress.value = 0
            started = time.monotonic()
            result = worker.execute_parse(request, limits)
            elapsed.append(time.monotonic() - started)
            assert result.diagnostics[0].code == "PARSE_TIMEOUT"
            assert progress.value == 1, "fixture did not reach the short read"
            with pytest.raises(ProcessLookupError):
                os.kill(pids[-1], 0)
    budget = limits.timeout_seconds + worker._CLEANUP_BUDGET_SECONDS
    assert max(elapsed) < budget + 0.15
    print(f"{mode}: n={len(elapsed)} min={min(elapsed):.3f}s max={max(elapsed):.3f}s "
          f"execution={limits.timeout_seconds:.2f}s cleanup={worker._CLEANUP_BUDGET_SECONDS:.2f}s")
    assert worker.execute_parse(request, replace(limits, timeout_seconds=2)).status == "OK"


@pytest.mark.parametrize("mode,code", [
    ("oversize", "RESULT_TOO_LARGE"),
    ("eof", "WORKER_FAILED"),
    ("exception", "WORKER_FAILED"),
    ("killed", "WORKER_KILLED"),
    ("normal", None),
    ("timeout", "PARSE_TIMEOUT"),
])
def test_f01_f03_process_outcomes_and_capacity(monkeypatch, mode, code):
    import os
    from dataclasses import replace

    settings = dict(isolate_process=True, max_concurrency=1, timeout_seconds=2)
    if mode == "oversize":
        settings["max_ipc_result_bytes"] = 4096
    limits = replace(ExecutionLimits.for_profile("private"), **settings)
    request = ParseColumnRequest(dialect="postgres", sql=A_TO_T)
    pids = []
    with monkeypatch.context() as patch:
        _fixture_executor(patch, mode, pids)
        response = worker.execute_parse(request, limits)
    assert [d.code for d in response.diagnostics] == ([code] if code else [])
    with pytest.raises(ProcessLookupError):
        os.kill(pids[0], 0)
    assert worker.execute_parse(request, limits).status == "OK"


@pytest.mark.skipif(sys.platform != "linux", reason="requires an enforceable Linux address-space limit")
def test_f03_real_linux_memory_failure_and_recovery(monkeypatch):
    request = ParseColumnRequest(dialect="postgres", sql=A_TO_T)
    active = ExecutionLimits.for_profile("public")
    with monkeypatch.context() as patch:
        _fixture_executor(patch, "memory", [])
        response = worker.execute_parse(request, active)
    assert [d.code for d in response.diagnostics] == ["MEMORY_LIMIT_EXCEEDED"]
    assert worker.execute_parse(request, active).status == "OK"


def test_f07_three_part_tsql_identity_and_defaults():
    sql = """INSERT INTO warehouse.dbo.outlet (x,y)
             SELECT c1.dbo.items.id, b.id
             FROM c1.dbo.items JOIN c2.dbo.items b ON c1.dbo.items.key_id=b.key_id"""
    result = parse(sql, dialect="tsql", catalogSchema={
        "c1.dbo.items": ["id", "key_id"], "c2.dbo.items": ["id", "key_id"],
    })
    assert result.status == "OK", result.diagnostics
    assert {(e.sourceTable, e.targetTable) for e in result.statements[0].edges} == {
        ("c1.dbo.items", "warehouse.dbo.outlet"), ("c2.dbo.items", "warehouse.dbo.outlet"),
    }
    result = parse(A_TO_T, dialect="tsql", defaultSchema="warehouse.dbo")
    assert result.status == "OK", result.diagnostics
    edge = result.statements[0].edges[0]
    assert (edge.sourceTable, edge.targetTable) == ("warehouse.dbo.a", "warehouse.dbo.t")


def test_f08_known_presence_propagates_through_cte():
    sql = """WITH v AS (SELECT id FROM a)
             INSERT INTO t (x) SELECT id FROM v JOIN b ON v.id=b.key_id"""
    assert parse(sql, catalogSchema={"a": ["id"], "b": ["key_id"]}).status == "OK"
    assert parse(sql, catalogSchema={"a": ["id"], "b": {"columns": ["key_id"], "complete": False}}).status == "INCONCLUSIVE"


def test_f10_mysql_setting_two_is_distinct_and_resolves_aliases():
    sql = "INSERT INTO t (x) SELECT aa.x FROM a Aa"
    first, second = [parse(sql, dialect="mysql", dialectContext={"lowerCaseTableNames": s}) for s in (1, 2)]
    assert first.status == second.status == "OK"
    assert first.evidence.contextSha256 != second.evidence.contextSha256


def live_fixture_app():
    """Loopback-only test factory that uses the production handlers for every HTTP status."""
    from lineage_agent.http_app import ConcurrencyLimitError
    from lineage_agent import http_app

    def fixture_parse(request, *, limits, **kwargs):
        if request.sql == "SELECT 'fixture_busy'":
            raise ConcurrencyLimitError
        if request.sql == "SELECT 'fixture_fault'":
            raise RuntimeError("SYNTHETIC_UNHANDLED_FAILURE")
        return worker.execute_parse(request, limits, **kwargs)

    http_app.execute_parse = fixture_parse
    return create_app(ExecutionLimits(max_http_body_bytes=4096))


def test_live_fixture_double_accepts_additive_admission_kwargs(monkeypatch):
    """The CI live fixture replaces http_app.execute_parse; additive kwargs must stay compatible."""
    from lineage_agent import http_app

    original = http_app.execute_parse
    monkeypatch.setattr(http_app, "execute_parse", original)
    client = TestClient(live_fixture_app())

    busy = client.post("/v1/parse/column", json={"dialect": "postgres", "sql": "SELECT 'fixture_busy'"})
    assert busy.status_code == 429
    assert busy.json()["code"] == "CONCURRENCY_LIMIT_EXCEEDED"

    fault = client.post("/v1/parse/column", json={"dialect": "postgres", "sql": "SELECT 'fixture_fault'"})
    assert fault.status_code == 500
    assert fault.json()["code"] == "INTERNAL_ERROR"


def test_f01_result_is_discarded_when_decode_finishes_after_deadline(monkeypatch):
    import time

    response = parse()
    validate = worker.ParseColumnResponse.model_validate_json

    def delayed_decode(raw):
        time.sleep(0.06)
        return validate(raw)

    class ExitedProcess:
        exitcode = 0

        def join(self, timeout):
            pass

    monkeypatch.setattr(worker, "_read_frame", lambda *args: bytearray(b"OK:" + response.model_dump_json().encode()))
    monkeypatch.setattr(worker.ParseColumnResponse, "model_validate_json", delayed_decode)
    with pytest.raises(TimeoutError):
        worker._receive_response(None, ExitedProcess(), ExecutionLimits(), time.monotonic() + 0.03)


def test_cleanup_failure_keeps_capacity_until_the_worker_is_closed(monkeypatch):
    import threading
    from dataclasses import replace

    capacity = threading.BoundedSemaphore(1)
    exited = threading.Event()
    closed = threading.Event()

    class DelayedExit:
        pid = 10

        def start(self):
            pass

        def is_alive(self):
            return not exited.is_set()

        def terminate(self):
            pass

        def kill(self):
            pass

        def join(self, timeout):
            exited.wait(timeout)

        def close(self):
            assert exited.is_set()
            closed.set()

    class Context:
        def Process(self, **kwargs):
            return DelayedExit()

    limits = replace(ExecutionLimits(), isolate_process=True, max_concurrency=1)
    request = ParseColumnRequest(dialect="postgres", sql=A_TO_T)
    monkeypatch.setattr(worker, "_get_semaphore", lambda _: capacity)
    with monkeypatch.context() as patch:
        patch.setattr(worker.multiprocessing, "get_context", lambda _: Context())
        patch.setattr(worker, "_receive_response", lambda *args: (None, "PARSE_TIMEOUT"))
        try:
            response = worker.execute_parse(request, limits)
            assert response.diagnostics[0].code == "WORKER_CLEANUP_FAILED"
            assert not closed.is_set()
            with pytest.raises(worker.ConcurrencyLimitError):
                worker.execute_parse(request, limits)
        finally:
            exited.set()
        assert closed.wait(timeout=2)
        assert capacity.acquire(timeout=2)
        capacity.release()
    assert worker.execute_parse(request, limits).status == "OK"
