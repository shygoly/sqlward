"""Compatibility shim re-exporting ``lineage_agent.dialects``."""

from __future__ import annotations

from lineage_agent.dialects import SUPPORTED_DIALECTS, normalize_dialect, to_sqlglot_dialect

__all__ = ["SUPPORTED_DIALECTS", "normalize_dialect", "to_sqlglot_dialect"]
