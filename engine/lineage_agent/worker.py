"""Fail-closed, process-isolated worker execution with bounded IPC and full lifecycle cleanup (R3)."""

from __future__ import annotations

import logging
import math
import multiprocessing
import platform
import select
import socket
import struct
import threading
import time
from dataclasses import asdict
from pathlib import Path

from pydantic import ValidationError

from .dialects import to_sqlglot_dialect
from .limits import ExecutionLimits
from .models import Diagnostic, ParseColumnRequest, ParseColumnResponse
from .parser import build_evidence, parse_column_lineage, sql_hash

logger = logging.getLogger("lineage_agent.worker")

_CLEANUP_BUDGET_SECONDS = 0.50
_TERMINATE_GRACE_SECONDS = 0.10
_FRAME_HEADER = struct.Struct("!I")


class ConcurrencyLimitError(Exception):
    """Raised when concurrent parser capacity is exhausted."""


class LimitEnforcementError(Exception):
    """Raised in public profile when required OS/container resource limits cannot be enforced."""


_SEMAPHORE_LOCK = threading.Lock()
_SEMAPHORES: dict[int, threading.BoundedSemaphore] = {}

_TENANT_ID_MAX_CHARS = 128


def _get_semaphore(max_concurrency: int) -> threading.BoundedSemaphore:
    with _SEMAPHORE_LOCK:
        sem = _SEMAPHORES.get(max_concurrency)
        if sem is None:
            sem = threading.BoundedSemaphore(max_concurrency)
            _SEMAPHORES[max_concurrency] = sem
        return sem


class CapacityLease:
    """One admitted parse. ``release`` is idempotent and frees capacity exactly once."""

    __slots__ = ("_limiter", "_key", "_released", "_lock")

    def __init__(self, limiter: CapacityLimiter, key: tuple[object, ...]) -> None:
        self._limiter = limiter
        self._key = key
        self._released = False
        self._lock = threading.Lock()

    def release(self) -> None:
        with self._lock:
            if self._released:
                return
            self._released = True
        self._limiter._release(self._key)


class CapacityLimiter:
    """Non-blocking admission with a global ceiling and a per-tenant fair-share cap.

    The queue length is zero by design: an overloaded tenant receives ``ConcurrencyLimitError``
    immediately instead of waiting in an unbounded queue. The per-tenant cap leaves reserved
    global headroom so one saturating tenant cannot starve another.
    """

    def __init__(
        self,
        max_concurrency: int,
        max_per_tenant: int,
        *,
        semaphore: threading.BoundedSemaphore | None = None,
        registry: dict[tuple[object, ...], int] | None = None,
        registry_lock: threading.Lock | None = None,
        key_prefix: tuple[object, ...] = (),
    ) -> None:
        if max_concurrency < 1 or max_per_tenant < 1 or max_per_tenant > max_concurrency:
            raise ValueError("invalid concurrency capacity configuration")
        self._max_concurrency = max_concurrency
        self._max_per_tenant = max_per_tenant
        self._explicit_semaphore = semaphore
        # A shared registry keeps counters across short-lived limiter instances (process default);
        # a private registry scopes counters to one adapter/app instance.
        self._registry: dict[tuple[object, ...], int] = {} if registry is None else registry
        self._lock = threading.Lock() if registry_lock is None else registry_lock
        self._key_prefix = key_prefix

    @staticmethod
    def _tenant_key(tenant_id: str | None) -> str | None:
        if tenant_id is None:
            return None
        if not isinstance(tenant_id, str):
            raise ValueError("tenant_id must be a string or None")
        normalized = tenant_id.strip()
        if not normalized:
            return None
        if len(normalized) > _TENANT_ID_MAX_CHARS:
            raise ValueError("tenant_id exceeds the supported length")
        return normalized

    def acquire(self, tenant_id: str | None = None) -> CapacityLease | None:
        key = (*self._key_prefix, self._tenant_key(tenant_id))
        semaphore = self._explicit_semaphore or _get_semaphore(self._max_concurrency)
        with self._lock:
            if self._registry.get(key, 0) >= self._max_per_tenant:
                return None
            if not semaphore.acquire(blocking=False):
                return None
            self._registry[key] = self._registry.get(key, 0) + 1
        return CapacityLease(self, key)

    def _release(self, key: tuple[object, ...]) -> None:
        semaphore = self._explicit_semaphore or _get_semaphore(self._max_concurrency)
        with self._lock:
            count = self._registry.get(key, 0)
            if count <= 1:
                self._registry.pop(key, None)
            else:
                self._registry[key] = count - 1
        semaphore.release()

    @property
    def inflight(self) -> int:
        with self._lock:
            return sum(self._registry.values())

    @property
    def active_buckets(self) -> int:
        with self._lock:
            return len(self._registry)


_PROCESS_REGISTRY: dict[tuple[object, ...], int] = {}
_PROCESS_REGISTRY_LOCK = threading.Lock()


def _process_limiter(limits: ExecutionLimits) -> CapacityLimiter:
    """Default process-wide admission, re-reading ``_get_semaphore`` per acquire for patchability."""
    per_tenant = limits.effective_tenant_concurrency()
    return CapacityLimiter(
        limits.max_concurrency,
        per_tenant,
        registry=_PROCESS_REGISTRY,
        registry_lock=_PROCESS_REGISTRY_LOCK,
        key_prefix=(limits.max_concurrency, per_tenant),
    )


def _has_verified_linux_cgroup_memory_limit(max_memory_mb: int) -> bool:
    """Verify an actual Linux cgroup v2/v1 memory ceiling <= requested limit."""
    if platform.system() != "Linux":
        return False
    expected_bytes = max_memory_mb * 1024 * 1024
    for path in (
        Path("/sys/fs/cgroup/memory.max"),
        Path("/sys/fs/cgroup/memory/memory.limit_in_bytes"),
    ):
        try:
            if not path.is_file():
                continue
            raw = path.read_text(encoding="ascii").strip()
            if not raw or raw == "max":
                continue
            val = int(raw)
            if 0 < val <= expected_bytes:
                return True
        except (OSError, ValueError):
            continue
    return False


def _apply_child_rlimits(limits: ExecutionLimits) -> bool:
    """Enforce CPU and memory limits inside the worker process.

    Public profile MUST fail closed if CPU or memory limits cannot be enforced via OS rlimits
    or verified Linux container cgroup limits (no silent fallback).
    """
    strict = limits.profile == "public"
    try:
        import resource
    except ImportError as err:
        if strict:
            raise LimitEnforcementError("resource module unavailable in public profile") from err
        return False

    cpu_secs = max(1, math.ceil(limits.timeout_seconds) + 1)
    try:
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_secs, cpu_secs))
    except (OSError, ValueError) as err:
        if strict:
            raise LimitEnforcementError("failed to enforce RLIMIT_CPU in public profile") from err

    enforced = False
    if limits.max_memory_mb > 0:
        mem_bytes = limits.max_memory_mb * 1024 * 1024
        if hasattr(resource, "RLIMIT_AS"):
            try:
                resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
                enforced = True
            except (OSError, ValueError):
                enforced = False
        if not enforced and _has_verified_linux_cgroup_memory_limit(limits.max_memory_mb):
            enforced = True
        if strict and not enforced:
            raise LimitEnforcementError(
                "enforceable memory limit (RLIMIT_AS or verified Linux cgroup memory.max) unavailable in public profile"
            )


    return enforced


def _send_frame(channel: socket.socket, payload: bytes) -> None:
    channel.sendall(_FRAME_HEADER.pack(len(payload)))
    channel.sendall(payload)


def _worker_main(request_json: str, limits_dict: dict, channel: socket.socket) -> None:
    memory_enforced = False
    with channel:
        try:
            limits = ExecutionLimits(**limits_dict)
            memory_enforced = _apply_child_rlimits(limits)
            req = ParseColumnRequest.model_validate_json(request_json)
            resp = parse_column_lineage(req, limits=limits)
            payload = resp.model_dump_json().encode("utf-8")
            frame = b"ERR:RESULT_TOO_LARGE" if len(payload) > limits.max_ipc_result_bytes else b"OK:" + payload
        except LimitEnforcementError:
            frame = b"ERR:LIMIT_ENFORCEMENT_FAILED"
        except MemoryError:
            frame = b"ERR:MEMORY_LIMIT_EXCEEDED" if memory_enforced else b"ERR:WORKER_FAILED"
        except Exception:
            frame = b"ERR:WORKER_FAILED"
        try:
            _send_frame(channel, frame)
        except OSError:
            # The parent can close the channel at its deadline.
            pass


def _error_response(
    *,
    request: ParseColumnRequest,
    limits: ExecutionLimits,
    code: str,
    message: str,
) -> ParseColumnResponse:
    digest = sql_hash(request.sql)
    dialect = to_sqlglot_dialect(request.dialect)
    diags = [Diagnostic(code=code, severity="ERROR", message=message)]
    return ParseColumnResponse(
        status="ERROR",
        sqlHash=digest,
        statements=[],
        diagnostics=diags,
        evidence=build_evidence(
            dialect=dialect,
            digest=digest,
            default_schema_raw=request.defaultSchema,
            catalog_schema_raw=request.catalogSchema,
            dialect_context=request.dialectContext,
            limits=limits,
            statement_count=0,
            diagnostics=diags,
            include_runtime_env=True,
        ),
    )


def execute_parse(
    request: ParseColumnRequest,
    limits: ExecutionLimits | None = None,
    *,
    tenant_id: str | None = None,
    admission: CapacityLimiter | None = None,
) -> ParseColumnResponse:
    """Execute column-level lineage parsing under fail-closed isolation and resource bounds.

    ``tenant_id`` is supplied by an authenticated adapter (never trusted from raw client input);
    ``admission`` scopes capacity to one app instance. Both are internal, additive knobs.
    """
    active = limits or ExecutionLimits.for_profile("private")

    # Public profile fails closed if process isolation or positive memory ceiling is disabled.
    if active.profile == "public":
        if not active.isolate_process:
            return _error_response(
                request=request,
                limits=active,
                code="ISOLATION_UNAVAILABLE",
                message="public profile requires isolated worker execution (isolate_process=True)",
            )
        if active.max_memory_mb <= 0:
            return _error_response(
                request=request,
                limits=active,
                code="LIMIT_ENFORCEMENT_FAILED",
                message="public profile requires a positive memory limit (max_memory_mb > 0)",
            )

    limiter = admission if admission is not None else _process_limiter(active)
    lease = limiter.acquire(tenant_id)
    if lease is None:
        raise ConcurrencyLimitError(f"maximum concurrent parses ({active.max_concurrency}) reached")

    if active.isolate_process:
        return _execute_in_subprocess(request, active, lease)
    try:
        return parse_column_lineage(request, limits=active)
    finally:
        lease.release()


class FrameSizeError(Exception):
    pass


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


def _read_exact(channel: socket.socket, size: int, deadline: float) -> bytearray:
    data = bytearray(size)
    offset = 0
    with memoryview(data) as view:
        while offset < size:
            if not select.select([channel], [], [], _remaining(deadline))[0]:
                raise TimeoutError
            try:
                count = channel.recv_into(view[offset:])
            except BlockingIOError:
                continue
            if count == 0:
                raise EOFError
            offset += count
    _remaining(deadline)
    return data


def _read_frame(channel: socket.socket, max_size: int, deadline: float) -> bytearray:
    (size,) = _FRAME_HEADER.unpack(_read_exact(channel, _FRAME_HEADER.size, deadline))
    if size == 0:
        raise ValueError("empty IPC frame")
    if size > max_size:
        raise FrameSizeError
    return _read_exact(channel, size, deadline)


def _reap_process(proc: multiprocessing.Process) -> bool:
    """Return true only after the process has exited and its handle has closed."""
    if proc.pid is None:
        return True

    deadline = time.monotonic() + _CLEANUP_BUDGET_SECONDS
    try:
        for signal, grace in (("terminate", _TERMINATE_GRACE_SECONDS), ("kill", _CLEANUP_BUDGET_SECONDS)):
            if not proc.is_alive():
                break
            try:
                getattr(proc, signal)()
            except OSError:
                # The process can exit between liveness observation and signal delivery.
                pass
            proc.join(timeout=max(0.0, min(grace, deadline - time.monotonic())))
        if proc.is_alive():
            return False
        proc.close()
    except (OSError, ValueError):
        return False
    return True


def _defer_cleanup(proc: multiprocessing.Process, lease: CapacityLease) -> None:
    """Transfer ownership of the worker and its occupied slot to a bounded retry loop."""
    logger.error("isolated worker cleanup failed; capacity remains occupied")

    def reap_until_closed() -> None:
        while not _reap_process(proc):
            time.sleep(_CLEANUP_BUDGET_SECONDS)
        lease.release()

    try:
        threading.Thread(target=reap_until_closed, name="lineage-worker-reaper", daemon=True).start()
    except RuntimeError:
        # If the host cannot start a reaper, fail closed and keep the slot occupied.
        logger.error("isolated worker reaper could not start; capacity remains occupied")


_WORKER_MESSAGES = {
    "LIMIT_ENFORCEMENT_FAILED": "required OS/container resource limits could not be enforced in public profile",
    "MEMORY_LIMIT_EXCEEDED": "isolated parser reported allocation failure under an enforced memory limit",
    "RESULT_TOO_LARGE": "isolated parser response exceeded the configured IPC limit",
    "WORKER_FAILED": "isolated parser worker failed",
    "WORKER_CLEANUP_FAILED": "isolated parser worker cleanup could not be confirmed",
    "WORKER_KILLED": "isolated parser worker was killed without a confirmed cause",
    "WORKER_IPC_INVALID": "isolated parser worker returned an invalid response",
    "WORKER_SPAWN_FAILED": "failed to start isolated parser worker",
    "PARSE_TIMEOUT": "isolated parser exceeded the execution deadline",
}


def _receive_response(
    channel: socket.socket, proc: multiprocessing.Process, limits: ExecutionLimits, deadline: float,
) -> tuple[ParseColumnResponse | None, str]:
    try:
        raw = _read_frame(channel, max(limits.max_ipc_result_bytes + 3, 64), deadline)
    except FrameSizeError:
        return None, "RESULT_TOO_LARGE"
    except TimeoutError:
        raise
    except ValueError:
        return None, "WORKER_IPC_INVALID"
    except (EOFError, OSError):
        raw = None

    # Observe the worker's natural exit before teardown can change the exit code.
    proc.join(timeout=_remaining(deadline))
    _remaining(deadline)
    if proc.exitcode in {-9, 137}:
        return None, "WORKER_KILLED"
    if raw is None or proc.exitcode != 0:
        return None, "WORKER_FAILED"

    if raw.startswith(b"OK:"):
        if len(raw) - 3 > limits.max_ipc_result_bytes:
            return None, "RESULT_TOO_LARGE"
        del raw[:3]
        _remaining(deadline)
        # The decoder consumes at most the configured frame limit. Never accept a result
        # if decoding crosses the same deadline used for transport and worker exit.
        try:
            result = ParseColumnResponse.model_validate_json(raw)
        except (ValidationError, ValueError):
            _remaining(deadline)
            return None, "WORKER_IPC_INVALID"
        _remaining(deadline)
        return result, ""
    if raw.startswith(b"ERR:"):
        code = raw[4:].decode("ascii", errors="replace")
        if code in {"LIMIT_ENFORCEMENT_FAILED", "MEMORY_LIMIT_EXCEEDED", "RESULT_TOO_LARGE", "WORKER_FAILED"}:
            return None, code
    return None, "WORKER_IPC_INVALID"


def _execute_in_subprocess(
    request: ParseColumnRequest,
    limits: ExecutionLimits,
    lease: CapacityLease,
) -> ParseColumnResponse:
    deadline = time.monotonic() + limits.timeout_seconds
    proc = None
    result: ParseColumnResponse | None = None
    code = ""
    try:
        try:
            ctx = multiprocessing.get_context("spawn")
            parent, child = socket.socketpair()
        except Exception:
            # Isolation infrastructure is unavailable: fail closed without falling back to
            # in-process parsing, and release the slot because no worker exists.
            logger.error("isolated worker infrastructure unavailable profile=%s", limits.profile)
            lease.release()
            return _error_response(
                request=request,
                limits=limits,
                code="WORKER_SPAWN_FAILED",
                message=_WORKER_MESSAGES["WORKER_SPAWN_FAILED"],
            )
        with parent, child:
            parent.setblocking(False)
            try:
                proc = ctx.Process(
                    target=_worker_main, args=(request.model_dump_json(), asdict(limits), child), daemon=True,
                )
                proc.start()
            except Exception:
                logger.error("isolated worker failed to start profile=%s", limits.profile)
                result, code = None, "WORKER_SPAWN_FAILED"
            else:
                child.close()
                try:
                    result, code = _receive_response(parent, proc, limits, deadline)
                except TimeoutError:
                    result, code = None, "PARSE_TIMEOUT"
    finally:
        if proc is None or _reap_process(proc):
            lease.release()
        else:
            _defer_cleanup(proc, lease)
            result, code = None, "WORKER_CLEANUP_FAILED"

    if result is not None:
        return result
    return _error_response(request=request, limits=limits, code=code, message=_WORKER_MESSAGES[code])
