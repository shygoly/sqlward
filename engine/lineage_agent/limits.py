"""Execution profiles and pre-parse / pre-expansion resource safety bounds."""

from __future__ import annotations

import math
import os
from dataclasses import asdict, dataclass, replace
from typing import Literal

from .models import CatalogSchema, CatalogTableSchema

Profile = Literal["private", "public"]

# Absolute upper bounds for operator-configurable limits. Values above these are rejected
# (fail closed) instead of silently clamped, so an environment override can never disable
# a safety bound or make a single parse hold a concurrency slot indefinitely.
HARD_CEILINGS: dict[str, int | float] = {
    "max_http_body_bytes": 64 * 1024 * 1024,
    "max_sql_bytes": 16 * 1024 * 1024,
    "max_schema_tables": 100_000,
    "max_schema_columns_per_table": 100_000,
    "max_schema_total_columns": 2_000_000,
    "max_statements": 10_000,
    "max_tokens": 5_000_000,
    "max_nesting_depth": 10_000,
    "max_ast_nodes": 5_000_000,
    "max_scope_depth": 10_000,
    "max_edges": 5_000_000,
    "max_ipc_result_bytes": 256 * 1024 * 1024,
    "timeout_seconds": 300.0,
    "max_concurrency": 1_024,
    "max_memory_mb": 65_536,
}


@dataclass(frozen=True)
class ExecutionLimits:
    """Resource and execution limits for bounded, isolated SQL lineage parsing."""

    profile: Profile = "private"
    max_http_body_bytes: int = 4 * 1024 * 1024
    max_sql_bytes: int = 2_000_000
    max_schema_tables: int = 500
    max_schema_columns_per_table: int = 500
    max_schema_total_columns: int = 20_000
    max_statements: int = 100
    max_tokens: int = 250_000
    max_nesting_depth: int = 64
    max_ast_nodes: int = 100_000
    max_scope_depth: int = 40
    max_edges: int = 50_000
    max_ipc_result_bytes: int = 32 * 1024 * 1024
    timeout_seconds: float = 10.0
    max_concurrency: int = 16
    max_memory_mb: int = 0
    isolate_process: bool = False

    def __post_init__(self) -> None:
        if self.profile not in {"private", "public"}:
            raise ValueError(f"unsupported profile: {self.profile}")
        for field_name in (
            "max_http_body_bytes",
            "max_sql_bytes",
            "max_schema_tables",
            "max_schema_columns_per_table",
            "max_schema_total_columns",
            "max_statements",
            "max_tokens",
            "max_nesting_depth",
            "max_ast_nodes",
            "max_scope_depth",
            "max_edges",
            "max_ipc_result_bytes",
            "max_concurrency",
        ):
            if getattr(self, field_name) < 1:
                raise ValueError(f"{field_name} must be >= 1")
        if not math.isfinite(self.timeout_seconds) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be > 0")
        if self.max_memory_mb < 0:
            raise ValueError("max_memory_mb must be >= 0")
        for field_name, ceiling in HARD_CEILINGS.items():
            value = getattr(self, field_name)
            if value > ceiling:
                raise ValueError(f"{field_name} exceeds hard ceiling ({ceiling})")

    def effective_tenant_concurrency(self) -> int:
        """Per-tenant admission cap that always leaves reserved headroom.

        A single tenant can never consume every global slot when ``max_concurrency > 1``:
        at least ``max(1, max_concurrency // 8)`` slots are reserved for other tenants.
        A single-slot deployment cannot partition capacity; it stays fail-fast.
        """
        if self.max_concurrency <= 1:
            return 1
        reserved = max(1, self.max_concurrency // 8)
        return max(1, self.max_concurrency - reserved)

    def to_evidence_dict(self) -> dict[str, int | float | bool | str]:
        return asdict(self)

    @classmethod
    def for_profile(cls, profile: Profile = "private") -> ExecutionLimits:
        if profile == "public":
            return cls(
                profile="public",
                max_http_body_bytes=131_072,  # 128 KiB JSON request envelope
                max_sql_bytes=65_536,  # 64 KiB SQL input cap
                max_schema_tables=64,
                max_schema_columns_per_table=256,
                max_schema_total_columns=2_048,
                max_statements=10,
                max_tokens=10_000,
                max_nesting_depth=24,
                max_ast_nodes=15_000,
                max_scope_depth=20,
                max_edges=2_000,
                max_ipc_result_bytes=4 * 1024 * 1024,  # 4 MiB bounded IPC payload
                timeout_seconds=2.0,
                max_concurrency=4,
                max_memory_mb=256,
                isolate_process=True,
            )
        if profile != "private":
            raise ValueError(f"unsupported profile: {profile}")
        return cls(profile="private")

    @classmethod
    def from_env(cls) -> ExecutionLimits:
        raw_profile = os.environ.get("LINEAGE_PROFILE", "private").strip().lower()
        profile: Profile = "public" if raw_profile == "public" else "private"
        base = cls.for_profile(profile)

        def _int(name: str, field: str, default: int) -> int:
            raw = os.environ.get(name)
            if raw is None or not raw.strip():
                return default
            try:
                value = int(raw.strip())
            except ValueError as err:
                raise ValueError(f"{name} must be an integer") from err
            if value < 1:
                raise ValueError(f"{name} must be >= 1")
            if value > HARD_CEILINGS[field]:
                raise ValueError(f"{name} exceeds hard ceiling ({HARD_CEILINGS[field]})")
            return value

        def _int_nonneg(name: str, field: str, default: int) -> int:
            raw = os.environ.get(name)
            if raw is None or not raw.strip():
                return default
            try:
                value = int(raw.strip())
            except ValueError as err:
                raise ValueError(f"{name} must be an integer") from err
            if value < 0:
                raise ValueError(f"{name} must be >= 0")
            if value > HARD_CEILINGS[field]:
                raise ValueError(f"{name} exceeds hard ceiling ({HARD_CEILINGS[field]})")
            return value

        def _float(name: str, field: str, default: float) -> float:
            raw = os.environ.get(name)
            if raw is None or not raw.strip():
                return default
            try:
                value = float(raw.strip())
            except ValueError as err:
                raise ValueError(f"{name} must be a number") from err
            if not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be a finite number > 0")
            if value > HARD_CEILINGS[field]:
                raise ValueError(f"{name} exceeds hard ceiling ({HARD_CEILINGS[field]})")
            return value

        def _bool(name: str, default: bool) -> bool:
            raw = os.environ.get(name)
            if raw is None or not raw.strip():
                return default
            normalized = raw.strip().lower()
            if normalized in {"1", "true", "yes", "on"}:
                return True
            if normalized in {"0", "false", "no", "off"}:
                return False
            raise ValueError(f"{name} must be a boolean (true/false)")

        return replace(
            base,
            max_http_body_bytes=_int("LINEAGE_MAX_HTTP_BODY_BYTES", "max_http_body_bytes", base.max_http_body_bytes),
            max_sql_bytes=_int("LINEAGE_MAX_SQL_BYTES", "max_sql_bytes", base.max_sql_bytes),
            max_schema_tables=_int("LINEAGE_MAX_SCHEMA_TABLES", "max_schema_tables", base.max_schema_tables),
            max_schema_columns_per_table=_int(
                "LINEAGE_MAX_SCHEMA_COLUMNS_PER_TABLE",
                "max_schema_columns_per_table",
                base.max_schema_columns_per_table,
            ),
            max_schema_total_columns=_int(
                "LINEAGE_MAX_SCHEMA_TOTAL_COLUMNS", "max_schema_total_columns", base.max_schema_total_columns
            ),
            max_statements=_int("LINEAGE_MAX_STATEMENTS", "max_statements", base.max_statements),
            max_tokens=_int("LINEAGE_MAX_TOKENS", "max_tokens", base.max_tokens),
            max_nesting_depth=_int("LINEAGE_MAX_NESTING_DEPTH", "max_nesting_depth", base.max_nesting_depth),
            max_ast_nodes=_int("LINEAGE_MAX_AST_NODES", "max_ast_nodes", base.max_ast_nodes),
            max_scope_depth=_int("LINEAGE_MAX_SCOPE_DEPTH", "max_scope_depth", base.max_scope_depth),
            max_edges=_int("LINEAGE_MAX_EDGES", "max_edges", base.max_edges),
            max_ipc_result_bytes=_int(
                "LINEAGE_MAX_IPC_RESULT_BYTES", "max_ipc_result_bytes", base.max_ipc_result_bytes
            ),
            timeout_seconds=_float("LINEAGE_TIMEOUT_SECONDS", "timeout_seconds", base.timeout_seconds),
            max_concurrency=_int("LINEAGE_MAX_CONCURRENCY", "max_concurrency", base.max_concurrency),
            max_memory_mb=_int_nonneg("LINEAGE_MAX_MEMORY_MB", "max_memory_mb", base.max_memory_mb),
            isolate_process=_bool("LINEAGE_ISOLATE_PROCESS", base.isolate_process),
        )


def check_preparse_bounds(
    sql: str,
    catalog_schema: CatalogSchema | None,
    limits: ExecutionLimits,
) -> tuple[str, str] | None:
    """Validate SQL byte size, schema bounds, token/nesting/statement caps before AST parsing.

    Returns ``(code, sanitized_message)`` on violation, or ``None`` when within bounds.
    Never echoes raw SQL text or schema values in messages.
    """
    sql_bytes = len(sql.encode("utf-8"))
    if sql_bytes > limits.max_sql_bytes:
        return (
            "SQL_TOO_LARGE",
            f"SQL input size ({sql_bytes} bytes) exceeds limit ({limits.max_sql_bytes} bytes)",
        )

    if catalog_schema:
        table_count = len(catalog_schema)
        if table_count > limits.max_schema_tables:
            return (
                "SCHEMA_LIMIT_EXCEEDED",
                f"catalogSchema table count ({table_count}) exceeds limit ({limits.max_schema_tables})",
            )
        total_cols = 0
        for cols in catalog_schema.values():
            col_count = len(cols.columns if isinstance(cols, CatalogTableSchema) else cols)
            if col_count > limits.max_schema_columns_per_table:
                return (
                    "SCHEMA_LIMIT_EXCEEDED",
                    f"catalogSchema columns per table ({col_count}) exceeds limit ({limits.max_schema_columns_per_table})",
                )
            total_cols += col_count
            if total_cols > limits.max_schema_total_columns:
                return (
                    "SCHEMA_LIMIT_EXCEEDED",
                    f"catalogSchema total columns exceeds limit ({limits.max_schema_total_columns})",
                )

    return _scan_lexical_bounds(sql, limits)


def _scan_lexical_bounds(sql: str, limits: ExecutionLimits) -> tuple[str, str] | None:
    """Single-pass lexical scan enforcing token, parenthesis nesting, and statement bounds."""
    n = len(sql)
    i = 0
    tokens = 0
    depth = 0
    statements = 0
    in_stmt = False

    while i < n:
        ch = sql[i]

        if ch.isspace():
            i += 1
            continue

        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            nl = sql.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue

        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue

        if ch in {"'", '"', "`"}:
            quote = ch
            i += 1
            while i < n:
                if sql[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if sql[i] == quote:
                    if i + 1 < n and sql[i + 1] == quote:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            tokens += 1
            in_stmt = True
            if tokens > limits.max_tokens:
                return (
                    "TOKEN_LIMIT_EXCEEDED",
                    f"SQL token count exceeds limit ({limits.max_tokens})",
                )
            continue

        if ch == ";":
            if in_stmt:
                statements += 1
                in_stmt = False
                if statements > limits.max_statements:
                    return (
                        "STATEMENT_LIMIT_EXCEEDED",
                        f"SQL statement count exceeds limit ({limits.max_statements})",
                    )
            i += 1
            continue

        if ch == "(":
            depth += 1
            if depth > limits.max_nesting_depth:
                return (
                    "NESTING_LIMIT_EXCEEDED",
                    f"SQL parenthesis nesting depth exceeds limit ({limits.max_nesting_depth})",
                )
            tokens += 1
            in_stmt = True
            i += 1
        elif ch == ")":
            if depth > 0:
                depth -= 1
            tokens += 1
            in_stmt = True
            i += 1
        elif ch.isalnum() or ch in {"_", "$"}:
            i += 1
            while i < n and (sql[i].isalnum() or sql[i] in {"_", "$"}):
                i += 1
            tokens += 1
            in_stmt = True
        else:
            tokens += 1
            in_stmt = True
            i += 1

        if tokens > limits.max_tokens:
            return (
                "TOKEN_LIMIT_EXCEEDED",
                f"SQL token count exceeds limit ({limits.max_tokens})",
            )

    if in_stmt:
        statements += 1
        if statements > limits.max_statements:
            return (
                "STATEMENT_LIMIT_EXCEEDED",
                f"SQL statement count exceeds limit ({limits.max_statements})",
            )

    return None
