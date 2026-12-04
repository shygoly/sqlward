"""Canonical SQL dialect mapping and documented identifier-folding policies."""

from __future__ import annotations

_DIALECT_MAP: dict[str, str] = {
    "postgres": "postgres",
    "mysql": "mysql",
    "doris": "doris",
    "starrocks": "starrocks",
    "oracle": "oracle",
    "spark": "spark",
    "hive": "hive",
    "tsql": "tsql",
}

_ALIASES: dict[str, str] = {
    "postgresql": "postgres",
    "pg": "postgres",
    "sparksql": "spark",
    "mssql": "tsql",
    "sqlserver": "tsql",
}

# Documented per-dialect identifier resolution policy recorded in ParseEvidence.
IDENTIFIER_POLICIES: dict[str, str] = {
    "postgres": "postgres:unquoted-lower,quoted-case-sensitive",
    "oracle": "oracle:unquoted-upper,quoted-case-sensitive",
    "mysql": "mysql:table-setting-dependent,column-case-insensitive,reject-case-collision",
    "doris": "doris:table-setting-dependent,column-case-insensitive,reject-case-collision",
    "starrocks": "starrocks:table-setting-dependent,column-case-insensitive,reject-case-collision",
    "tsql": "tsql:collation-dependent,reject-case-collision",
    "spark": "spark:setting-dependent,reject-case-collision",
    "hive": "hive:metastore-case-insensitive,reject-case-collision",
}

SUPPORTED_DIALECTS: tuple[str, ...] = tuple(_DIALECT_MAP)


def normalize_dialect(name: str | None) -> str | None:
    """Return the canonical dialect name, or ``None`` when unsupported."""
    if not name:
        return None
    key = name.strip().lower()
    key = _ALIASES.get(key, key)
    return key if key in _DIALECT_MAP else None


def to_sqlglot_dialect(name: str) -> str:
    """Return the SQLGlot dialect identifier for a supported dialect."""
    normalized = normalize_dialect(name)
    if normalized is None:
        raise ValueError(f"unsupported dialect: {name}")
    return _DIALECT_MAP[normalized]


def identifier_policy(dialect: str) -> str:
    """Return the documented identifier resolution policy string for a supported dialect."""
    normalized = normalize_dialect(dialect)
    if normalized is None:
        raise ValueError(f"unsupported dialect: {dialect}")
    return IDENTIFIER_POLICIES[normalized]
