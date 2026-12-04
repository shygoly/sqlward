"""Compatibility shim re-exporting ``lineage_agent.parser``."""

from __future__ import annotations

from lineage_agent.parser import (
    CONTRACT_VERSION,
    NO_SCHEMA,
    PARSER_VERSION,
    Catalog,
    Inconclusive,
    Leaf,
    ResourceLimitExceeded,
    StatementAnalyzer,
    analyze_statement,
    build_evidence,
    dependency_lock_digest,
    parse_column_lineage,
    schema_fingerprint,
    sql_hash,
)

__all__ = [
    "CONTRACT_VERSION",
    "NO_SCHEMA",
    "PARSER_VERSION",
    "Catalog",
    "Inconclusive",
    "Leaf",
    "ResourceLimitExceeded",
    "StatementAnalyzer",
    "analyze_statement",
    "build_evidence",
    "dependency_lock_digest",
    "parse_column_lineage",
    "schema_fingerprint",
    "sql_hash",
]
