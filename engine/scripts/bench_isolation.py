"""Measure cold isolated-worker vs warm in-process parse latency for M6 isolation evidence.

This is a measurement harness, not a pytest gate. It reports observed percentiles; it does not
assert thresholds, and it does not claim a warm worker pool (none is implemented).

Usage (from any directory):
    python engine/scripts/bench_isolation.py --out evidence/m6/isolation/isolation-benchmark.json
"""

from __future__ import annotations

import argparse
import json
import math
import platform
import sys
import time
from dataclasses import replace
from pathlib import Path

ENGINE_ROOT = Path(__file__).resolve().parents[1]
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from lineage_agent import ExecutionLimits, ParseColumnRequest, __version__, parse_column_lineage  # noqa: E402
from lineage_agent import worker  # noqa: E402

SQL = "INSERT INTO dws.t (a, b) SELECT x, SUM(y) FROM ods.s WHERE z = 1 GROUP BY x"
REQUEST = ParseColumnRequest(dialect="postgres", sql=SQL)

# 1.9M characters is below ParseColumnRequest.max_length but far above the rejection threshold;
# it exercises real transport-sized input through validation and the lexical scan only.
OVERSIZED_SQL = "SELECT '" + ("a" * 1_900_000) + "'"
OVERSIZED_LIMITS = replace(ExecutionLimits.for_profile("private"), max_sql_bytes=1024)


def _percentile(values: list[float], quantile: float) -> float:
    ordered = sorted(values)
    index = max(0, math.ceil(quantile * len(ordered)) - 1)
    return ordered[index]


def _summary(values: list[float]) -> dict[str, float | int]:
    return {
        "n": len(values),
        "minMs": round(min(values) * 1000, 3),
        "p50Ms": round(_percentile(values, 0.50) * 1000, 3),
        "p95Ms": round(_percentile(values, 0.95) * 1000, 3),
        "maxMs": round(max(values) * 1000, 3),
    }


def _measure(call, iterations: int) -> list[float]:
    call()  # warm import / spawn machinery, excluded from samples
    samples: list[float] = []
    for _ in range(iterations):
        started = time.perf_counter()
        response = call()
        samples.append(time.perf_counter() - started)
        if response.status not in {"OK", "INCONCLUSIVE"}:
            raise SystemExit(f"unexpected parse status: {response.status} {response.diagnostics}")
    return samples


def _measure_rejection(iterations: int) -> list[float]:
    samples: list[float] = []
    for _ in range(iterations):
        started = time.perf_counter()
        response = parse_column_lineage(
            ParseColumnRequest(dialect="postgres", sql=OVERSIZED_SQL), limits=OVERSIZED_LIMITS,
        )
        samples.append(time.perf_counter() - started)
        codes = [diagnostic.code for diagnostic in response.diagnostics]
        if response.status != "ERROR" or codes != ["SQL_TOO_LARGE"] or response.statements:
            raise SystemExit(f"oversized input was not rejected before AST: {response.status} {codes}")
    return samples


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure M6 isolation latency (cold worker vs warm in-process).")
    parser.add_argument("--warm-iterations", type=int, default=30)
    parser.add_argument("--cold-iterations", type=int, default=8)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    private = ExecutionLimits.for_profile("private")
    warm = _measure(lambda: parse_column_lineage(REQUEST, limits=private), args.warm_iterations)

    isolated = replace(private, isolate_process=True, max_concurrency=1024)
    cold = _measure(lambda: worker.execute_parse(REQUEST, limits=isolated), args.cold_iterations)
    rejection = _measure_rejection(max(10, args.warm_iterations // 2))

    receipt = {
        "parserVersion": __version__,
        "pythonVersion": platform.python_version(),
        "platform": platform.platform(),
        "sqlBytes": len(SQL.encode("utf-8")),
        "profiles": {
            "warmInProcess": {
                "description": "parse_column_lineage in-process; no process spawn",
                "isolateProcess": False,
                **_summary(warm),
            },
            "coldIsolatedWorker": {
                "description": "fresh spawn worker + bounded IPC + teardown per request",
                "isolateProcess": True,
                "timeoutSeconds": isolated.timeout_seconds,
                **_summary(cold),
            },
            "oversizedRejectionBeforeAst": {
                "description": "1.9M-char SQL rejected by pre-AST byte cap (max_sql_bytes=1024)",
                "inputChars": len(OVERSIZED_SQL),
                "maxSqlBytes": OVERSIZED_LIMITS.max_sql_bytes,
                **_summary(rejection),
            },
        },
        "warmWorkerPool": {
            "status": "NOT_RUN",
            "reason": (
                "No prewarmed pool is implemented. Enabling one requires isolation-parity evidence "
                "(reset/recycle, no cross-tenant state, cleanup on kill) that is out of scope here."
            ),
        },
        "observations": {
            "coldOverWarmP95Ratio": round(_percentile(cold, 0.95) / _percentile(warm, 0.95), 3),
            "note": "Host-dependent measurements; not a security proof and not compared across machines.",
        },
    }
    rendered = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
