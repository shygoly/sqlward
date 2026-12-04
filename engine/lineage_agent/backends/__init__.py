"""Versioned parser backend boundary for polyglot migration.

Production remains the SQLGlot-backed analyzer until differential acceptance,
independent review and owner approval authorize a switch. Polyglot backends are
shadow/oracle only and MUST NOT silently replace production results.
"""

from .base import BackendKind, ParseBackend, ShadowObservation
from .registry import get_backend, list_backends

__all__ = [
    "BackendKind",
    "ParseBackend",
    "ShadowObservation",
    "get_backend",
    "list_backends",
]
