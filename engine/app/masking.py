"""Compatibility shim re-exporting ``lineage_agent.masking``."""

from __future__ import annotations

from lineage_agent.masking import (
    MASKING_TOKENS,
    column_is_masked,
    function_tokens,
    is_masking_function,
)

__all__ = ["MASKING_TOKENS", "column_is_masked", "function_tokens", "is_masking_function"]
