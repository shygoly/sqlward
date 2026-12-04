"""M6 resource-isolation acceptance tests.

Covers: pre-AST rejection within budget, UTF-8 transport caps, hard config ceilings,
fail-closed env parsing, reserved per-tenant capacity, quota retention until cleanup is
confirmed, no unsafe in-process fallback, no orphan worker, and in-process state isolation.

Every assertion is deterministic and time-bounded; no wall-clock race is asserted.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lineage_agent import ExecutionLimits, ParseColumnRequest, execute_parse, parse_column_lineage
from lineage_agent import worker
from lineage_agent.http_app import create_app
from lineage_agent.limits import HARD_CEILINGS

SERVICE_ROOT = Path(__file__).resolve().parents[1]
A_TO_T = "INSERT INTO dws.t (x) SELECT x FROM ods.s"


def _request(sql: str = A_TO_T) -> ParseColumnRequest:
    return ParseColumnRequest(dialect="postgres", sql=sql)


# --------------------------------------------------------------------------------------
# Pre-AST rejection / transport bounds
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("overrides", "sql", "code"),
    [
        ({"max_sql_bytes": 256}, "INSERT INTO dws.t (x) SELECT '" + ("a" * 400) + "' FROM ods.s", "SQL_TOO_LARGE"),
        ({"max_tokens": 5}, "SELECT a, b, c, d, e, f FROM t", "TOKEN_LIMIT_EXCEEDED"),
        ({"max_nesting_depth": 3}, "SELECT (((((a))))) FROM t", "NESTING_LIMIT_EXCEEDED"),
        ({"max_statements": 1}, "SELECT 1; SELECT 2", "STATEMENT_LIMIT_EXCEEDED"),
    ],
)
def test_adversarial_input_rejected_before_ast_parse(
    monkeypatch: pytest.MonkeyPatch,
    overrides: dict[str, int],
    sql: str,
    code: str,
) -> None:
    ast_calls: list[int] = []

    def forbidden_ast(*args, **kwargs):
        ast_calls.append(1)
        raise AssertionError("AST parsing must not run for rejected input")

    monkeypatch.setattr("lineage_agent.parser.sqlglot.parse", forbidden_ast)
    limits = replace(ExecutionLimits.for_profile("private"), **overrides)

    started = time.monotonic()
    response = parse_column_lineage(_request(sql), limits=limits)
    elapsed = time.monotonic() - started

    assert response.status == "ERROR"
    assert response.diagnostics[0].code == code
    assert response.statements == []
    assert ast_calls == []
    # A single bounded scan over a tiny payload; generous ceiling, no flaky micro-timing.
    assert elapsed < 2.0


def test_http_body_cap_counts_utf8_bytes_before_json_decode() -> None:
    limits = replace(ExecutionLimits.for_profile("private"), max_http_body_bytes=512)
    client = TestClient(create_app(limits))
    # 300 two-byte characters: under 512 characters but over 512 UTF-8 bytes.
    canary = "\u00e9" * 300
    body = json.dumps({"dialect": "postgres", "sql": canary}, ensure_ascii=False)
    assert len(body) < 512 and len(body.encode("utf-8")) > 512

    response = client.post("/v1/parse/column", content=body, headers={"Content-Type": "application/json"})
    assert response.status_code == 413
    assert response.json()["code"] == "PAYLOAD_TOO_LARGE"
    assert canary not in response.text


def test_cli_rejects_oversized_file_before_reading_it_entirely(tmp_path: Path) -> None:
    oversized = tmp_path / "oversized.sql"
    with oversized.open("wb") as stream:
        stream.truncate(256 * 1024 * 1024)  # sparse file, far beyond max_sql_bytes

    started = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-m", "lineage_agent", "parse", "--dialect", "postgres", "--file", str(oversized)],
        cwd=SERVICE_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    elapsed = time.monotonic() - started

    assert proc.returncode == 1
    payload = json.loads(proc.stderr.strip().splitlines()[-1])
    assert payload["status"] == "ERROR"
    assert payload["code"] == "INVALID_INPUT"
    assert "exceeds configured limit" in payload["message"]
    assert "oversized.sql" not in proc.stderr
    assert elapsed < 10.0


# --------------------------------------------------------------------------------------
# Hard ceilings and fail-closed configuration
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize("field", sorted(HARD_CEILINGS))
def test_config_above_hard_ceiling_is_rejected(field: str) -> None:
    ceiling = HARD_CEILINGS[field]
    value = ceiling + (1.0 if isinstance(ceiling, float) else 1)
    with pytest.raises(ValueError, match="hard ceiling"):
        ExecutionLimits(**{field: value})  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("name", "raw"),
    [
        ("LINEAGE_MAX_SQL_BYTES", "0"),
        ("LINEAGE_MAX_SQL_BYTES", str(HARD_CEILINGS["max_sql_bytes"] + 1)),
        ("LINEAGE_MAX_SQL_BYTES", "not-a-number"),
        ("LINEAGE_MAX_CONCURRENCY", str(HARD_CEILINGS["max_concurrency"] + 1)),
        ("LINEAGE_MAX_MEMORY_MB", "-1"),
        ("LINEAGE_TIMEOUT_SECONDS", "inf"),
        ("LINEAGE_TIMEOUT_SECONDS", "0"),
        ("LINEAGE_ISOLATE_PROCESS", "maybe"),
    ],
)
def test_env_config_fails_closed_instead_of_clamping(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    raw: str,
) -> None:
    monkeypatch.setenv(name, raw)
    with pytest.raises(ValueError):
        ExecutionLimits.from_env()


def test_env_config_accepts_valid_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LINEAGE_MAX_SQL_BYTES", "512")
    monkeypatch.setenv("LINEAGE_ISOLATE_PROCESS", "off")
    limits = ExecutionLimits.from_env()
    assert limits.max_sql_bytes == 512
    assert limits.isolate_process is False


def test_derived_tenant_capacity_reserves_headroom() -> None:
    assert replace(ExecutionLimits.for_profile("private"), max_concurrency=16).effective_tenant_concurrency() == 14
    assert replace(ExecutionLimits.for_profile("private"), max_concurrency=4).effective_tenant_concurrency() == 3
    assert replace(ExecutionLimits.for_profile("private"), max_concurrency=2).effective_tenant_concurrency() == 1
    assert replace(ExecutionLimits.for_profile("private"), max_concurrency=1).effective_tenant_concurrency() == 1


# --------------------------------------------------------------------------------------
# Bounded admission and reserved tenant capacity
# --------------------------------------------------------------------------------------


def test_capacity_limiter_reserves_headroom_and_releases_once() -> None:
    limiter = worker.CapacityLimiter(max_concurrency=4, max_per_tenant=3)

    leases = [limiter.acquire("tenant-a") for _ in range(4)]
    assert sum(lease is not None for lease in leases) == 3
    assert limiter.inflight == 3

    other = limiter.acquire("tenant-b")
    assert other is not None
    assert limiter.acquire("tenant-b") is None  # global capacity full
    assert limiter.inflight == 4

    leases[0].release()
    leases[0].release()  # idempotent: must not over-release
    assert limiter.inflight == 3

    reserved = limiter.acquire("tenant-b")
    assert reserved is not None  # headroom released by tenant-a remains usable
    assert limiter.acquire("tenant-a") is None  # global capacity full again

    reserved.release()
    recovered = limiter.acquire("tenant-a")
    assert recovered is not None

    for lease in leases:
        if lease is not None:
            lease.release()
    for lease in (other, recovered):
        lease.release()
    assert limiter.inflight == 0
    assert limiter.active_buckets == 0


def test_capacity_limiter_rejects_invalid_configuration() -> None:
    with pytest.raises(ValueError):
        worker.CapacityLimiter(max_concurrency=4, max_per_tenant=5)
    with pytest.raises(ValueError):
        worker.CapacityLimiter(max_concurrency=0, max_per_tenant=1)
    limiter = worker.CapacityLimiter(max_concurrency=2, max_per_tenant=1)
    with pytest.raises(ValueError):
        limiter.acquire("x" * 129)


def test_tenant_saturation_cannot_starve_reserved_capacity(monkeypatch: pytest.MonkeyPatch) -> None:
    release = threading.Event()
    started: list[str] = []
    lock = threading.Lock()

    def blocking_parse(request: ParseColumnRequest, limits: ExecutionLimits | None = None):
        with lock:
            started.append(request.sql)
        release.wait(timeout=10)
        return parse_column_lineage(request, limits=limits)

    monkeypatch.setattr("lineage_agent.worker.parse_column_lineage", blocking_parse)
    limits = replace(ExecutionLimits.for_profile("private"), max_concurrency=4)
    limiter = worker.CapacityLimiter(limits.max_concurrency, limits.effective_tenant_concurrency())

    def run(tenant: str, sql: str) -> str:
        return execute_parse(_request(sql), limits=limits, tenant_id=tenant, admission=limiter).status

    try:
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = [pool.submit(run, "tenant-a", f"SELECT {index}") for index in range(3)]
            deadline = time.monotonic() + 5
            while len(started) < 3 and time.monotonic() < deadline:
                time.sleep(0.005)
            assert len(started) == 3

            # A saturated tenant is rejected immediately; it never queues or steals reserved slots.
            denied_at = time.monotonic()
            with pytest.raises(worker.ConcurrencyLimitError):
                execute_parse(_request("SELECT 99"), limits=limits, tenant_id="tenant-a", admission=limiter)
            assert time.monotonic() - denied_at < 1.0

            # The reserved slot still admits another tenant.
            futures.append(pool.submit(run, "tenant-b", "SELECT 100"))
            deadline = time.monotonic() + 5
            while len(started) < 4 and time.monotonic() < deadline:
                time.sleep(0.005)
            assert len(started) == 4
            release.set()
            statuses = [future.result(timeout=10) for future in futures]
    finally:
        release.set()

    assert all(status in {"OK", "INCONCLUSIVE"} for status in statuses)
    assert limiter.inflight == 0


def test_cleanup_failure_retains_tenant_quota_until_confirmed(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeProcess:
        pid = None

        def start(self) -> None:
            pass

        def close(self) -> None:
            pass

    class FakeContext:
        def Process(self, **kwargs):
            return FakeProcess()

    deferred: list[worker.CapacityLease] = []
    monkeypatch.setattr(worker.multiprocessing, "get_context", lambda _: FakeContext())
    monkeypatch.setattr(worker, "_receive_response", lambda *args: (None, "PARSE_TIMEOUT"))
    monkeypatch.setattr(worker, "_reap_process", lambda proc: False)
    monkeypatch.setattr(worker, "_defer_cleanup", lambda proc, lease: deferred.append(lease))

    limits = replace(
        ExecutionLimits.for_profile("private"), isolate_process=True, max_concurrency=2, timeout_seconds=2,
    )
    limiter = worker.CapacityLimiter(limits.max_concurrency, limits.effective_tenant_concurrency())

    failed = execute_parse(_request(), limits=limits, tenant_id="tenant-a", admission=limiter)
    assert failed.status == "ERROR"
    assert failed.diagnostics[0].code == "WORKER_CLEANUP_FAILED"
    assert len(deferred) == 1

    # Quota stays occupied for the affected tenant until process-tree cleanup is confirmed.
    with pytest.raises(worker.ConcurrencyLimitError):
        execute_parse(_request(), limits=limits, tenant_id="tenant-a", admission=limiter)

    # The other tenant can still use the reserved slot while cleanup is pending.
    other_limits = replace(limits, isolate_process=False)
    assert execute_parse(_request(), limits=other_limits, tenant_id="tenant-b", admission=limiter).status in {
        "OK",
        "INCONCLUSIVE",
    }
    with pytest.raises(worker.ConcurrencyLimitError):
        execute_parse(_request(), limits=other_limits, tenant_id="tenant-a", admission=limiter)

    # Simulate the reaper confirming exit; the retained quota is returned exactly once.
    deferred[0].release()
    deferred[0].release()
    assert execute_parse(_request(), limits=other_limits, tenant_id="tenant-a", admission=limiter).status in {
        "OK",
        "INCONCLUSIVE",
    }
    assert limiter.inflight == 0


def test_spawn_infrastructure_failure_fails_closed_without_in_process_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unavailable(_: str):
        raise OSError("spawn unavailable")

    monkeypatch.setattr(worker.multiprocessing, "get_context", unavailable)
    monkeypatch.setattr(
        "lineage_agent.worker.parse_column_lineage",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("must not fall back in-process")),
    )

    limits = replace(ExecutionLimits.for_profile("private"), isolate_process=True, max_concurrency=2)
    limiter = worker.CapacityLimiter(limits.max_concurrency, limits.effective_tenant_concurrency())

    for _ in range(3):
        response = execute_parse(_request(), limits=limits, admission=limiter)
        assert response.status == "ERROR"
        assert response.statements == []
        assert response.diagnostics[0].code == "WORKER_SPAWN_FAILED"
        assert limiter.inflight == 0

    monkeypatch.undo()
    inline = replace(limits, isolate_process=False)
    assert execute_parse(_request(), limits=inline, admission=limiter).status in {"OK", "INCONCLUSIVE"}
    assert limiter.inflight == 0


# --------------------------------------------------------------------------------------
# Worker lifecycle and in-process tenant isolation
# --------------------------------------------------------------------------------------


def test_reap_terminates_real_worker_without_orphan() -> None:
    import multiprocessing

    context = multiprocessing.get_context("spawn")
    proc = context.Process(target=time.sleep, args=(60,), daemon=True)
    proc.start()
    pid = proc.pid
    assert pid is not None
    try:
        assert worker._reap_process(proc) is True
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
    finally:
        try:
            if proc.is_alive():
                proc.kill()
                proc.join(timeout=2)
        except ValueError:
            pass  # already reaped and closed


def test_concurrent_in_process_parses_do_not_share_tenant_state() -> None:
    limits = ExecutionLimits.for_profile("private")
    barrier = threading.Barrier(8)

    def parse_for(index: int):
        table = f"tenant_{index}.src"
        sql = f"INSERT INTO out_{index} (x) SELECT x FROM {table}"
        barrier.wait(timeout=10)
        return index, table, parse_column_lineage(
            ParseColumnRequest(dialect="postgres", sql=sql, catalogSchema={table: ["x"]}),
            limits=limits,
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(parse_for, range(8)))

    for index, table, response in results:
        assert response.status == "OK", response.diagnostics
        assert response.statements[0].targetTable == f"out_{index}"
        direct = {(edge.sourceTable, edge.sourceColumn) for edge in response.statements[0].edges}
        assert direct == {(table, "x")}


def test_http_tenant_resolver_wires_reserved_capacity(monkeypatch: pytest.MonkeyPatch) -> None:
    release = threading.Event()
    started: list[str] = []
    lock = threading.Lock()

    def blocking_parse(request: ParseColumnRequest, limits: ExecutionLimits | None = None):
        with lock:
            started.append(request.sql)
        release.wait(timeout=10)
        return parse_column_lineage(request, limits=limits)

    monkeypatch.setattr("lineage_agent.worker.parse_column_lineage", blocking_parse)
    limits = replace(ExecutionLimits.for_profile("private"), max_concurrency=2)
    app = create_app(limits, tenant_resolver=lambda request: request.headers.get("x-lineage-tenant"))
    client = TestClient(app)
    canary_a = "CANARY_HTTP_TENANT_A"
    canary_b = "CANARY_HTTP_TENANT_B"

    def post(tenant: str, canary: str) -> int:
        return client.post(
            "/v1/parse/column",
            json={"dialect": "postgres", "sql": f"SELECT '{canary}'"},
            headers={"X-Lineage-Tenant": tenant},
        ).status_code

    statuses: list[int] = []
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(post, "tenant-a", canary_a)
            deadline = time.monotonic() + 5
            while len(started) < 1 and time.monotonic() < deadline:
                time.sleep(0.005)
            assert len(started) == 1

            assert post("tenant-a", canary_a) == 429

            second = pool.submit(post, "tenant-b", canary_b)
            deadline = time.monotonic() + 5
            while len(started) < 2 and time.monotonic() < deadline:
                time.sleep(0.005)
            assert len(started) == 2
            release.set()
            statuses = [first.result(timeout=10), second.result(timeout=10)]
    finally:
        release.set()

    assert statuses == [200, 200]
