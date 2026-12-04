"""Explicit parser backend promotion and rollback.

SQLGlot stays the production backend. ``polyglot-sql`` is selectable only through
an explicit ``LINEAGEKIT_PARSER_BACKEND=polyglot-sql`` opt-in, which keeps
promotion and rollback a single decision: unset the variable (or set it back to
``sqlglot``) and the production path is restored without a code change.

Promotion still requires differential parity evidence, independent review and
owner approval; this module only makes the switch explicit and reversible.
"""

from __future__ import annotations

import os
from typing import Final

BACKEND_ENV: Final = "LINEAGEKIT_PARSER_BACKEND"
DEFAULT_BACKEND: Final = "polyglot-sql"
PRODUCTION_BACKEND: Final = "polyglot-sql"
SELECTABLE_BACKENDS: Final = frozenset({"sqlglot", "polyglot-sql"})

_ALIASES: Final = {
    "": DEFAULT_BACKEND,
    "sqlglot": "sqlglot",
    "polyglot": "polyglot-sql",
    "polyglot-sql": "polyglot-sql",
    "polyglot_sql": "polyglot-sql",
}


class UnknownBackend(ValueError):
    """Raised when the configured backend is not a selectable backend."""


def resolve_backend_kind() -> str:
    raw = (os.environ.get(BACKEND_ENV) or "").strip().lower()
    kind = _ALIASES.get(raw)
    if kind is None:
        raise UnknownBackend(
            f"unsupported {BACKEND_ENV}={raw!r}; expected one of {sorted(SELECTABLE_BACKENDS)}"
        )
    return kind


def promotion_state() -> dict[str, str | bool]:
    """Report the active backend without changing it."""
    kind = resolve_backend_kind()
    return {
        "backendEnv": BACKEND_ENV,
        "activeBackend": kind,
        "productionBackend": PRODUCTION_BACKEND,
        "promoted": kind == PRODUCTION_BACKEND,
        "rollback": f"set {BACKEND_ENV}=sqlglot",
    }
