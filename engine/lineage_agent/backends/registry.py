from __future__ import annotations

from .base import BackendKind, ParseBackend
from .polyglot_backend import PolyglotSqlBackend
from .sqlglot_backend import SqlglotBackend

_BACKENDS: dict[BackendKind, ParseBackend] = {
    "sqlglot": SqlglotBackend(),
    "polyglot-sql": PolyglotSqlBackend(),
}


def list_backends() -> list[BackendKind]:
    return list(_BACKENDS.keys())


def get_backend(kind: BackendKind = "sqlglot") -> ParseBackend:
    try:
        return _BACKENDS[kind]
    except KeyError as exc:  # pragma: no cover
        raise ValueError(f"unknown parser backend: {kind!r}") from exc
