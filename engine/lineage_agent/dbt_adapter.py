"""Offline, bounded, deterministic dbt project and artifact adapter (``dbt-project-analysis/v1``).

Design constraints (constitution C1-C10 and OpenSpec ``implement-dbt-project-adapter``):

* Strictly offline static analysis over pinned local dbt artifacts (``manifest.json``,
  ``catalog.json``, ``run_results.json``, ``sources.json``). Never invokes dbt, never
  renders Jinja/macros, never resolves packages, never accesses the network, and never
  executes SQL.
* Reuses the existing SQLGlot-backed lineage parser
  (:func:`lineage_agent.parser.parse_column_lineage`), schema grounding engine
  (:func:`lineage_agent.grounding.build_binding_report`), dialect policies, and
  :class:`lineage_agent.models.DialectContext`. Does not introduce a second SQL parser.
* Strictly separates three namespaces:
  1. ``edges.declared`` — manifest dependency graph (``depends_on`` / ``parent_map``).
  2. ``edges.inferred`` — column lineage derived strictly from ``compiled_code``.
  3. ``observed`` — observation-only execution/freshness statuses from ``run_results`` /
     ``sources``. Never promoted into lineage edges or completeness claims.
* Enforces downward-only resource budgets (per-file bytes, total bundle bytes, JSON depth,
  JSON node count, graph node/edge limits, traversal hops/nodes/bytes/time) and fails closed
  on path traversal, symlink escape, zip-slip archives, duplicate JSON keys, non-UTF-8
  inputs, unknown major artifact schema versions, and mixed project/target bundles.
* Sanitizes all diagnostics: never leaks raw SQL, owner/email, descriptions, ``meta``,
  ``tags``, or local filesystem paths.
"""

from __future__ import annotations

import hashlib
import io
import json
import math
import os
import re
import stat
import tarfile
import time
import zipfile
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Literal

import sqlglot
from pydantic import BaseModel, ConfigDict, Field
from sqlglot import exp
from sqlglot.errors import ParseError, SqlglotError, TokenError

from .dialects import IDENTIFIER_POLICIES, SUPPORTED_DIALECTS, identifier_policy, normalize_dialect, to_sqlglot_dialect
from .grounding import BindingReportRequest, build_binding_report
from .limits import ExecutionLimits, Profile, check_preparse_bounds
from .models import CatalogSchema, CatalogTableSchema, DialectContext, ParseColumnRequest
from .parser import PARSER_VERSION, _fold_single_identifier, parse_column_lineage
from .receipt import DECISION_IR_VERSION

DBT_ANALYSIS_CONTRACT_VERSION = "dbt-project-analysis/v1"
DBT_ADAPTER_VERSION = "0.1.0"
DBT_IR_VERSION = DECISION_IR_VERSION
DBT_ENGINE_VERSION = PARSER_VERSION

# Frozen supported dbt artifact schema URIs and major version allowlist.
SUPPORTED_ARTIFACT_SCHEMAS: dict[str, dict[int, str]] = {
    "manifest": {
        10: "https://schemas.getdbt.com/dbt/manifest/v10.json",
        11: "https://schemas.getdbt.com/dbt/manifest/v11.json",
        12: "https://schemas.getdbt.com/dbt/manifest/v12.json",
    },
    "catalog": {
        1: "https://schemas.getdbt.com/dbt/catalog/v1.json",
    },
    "run_results": {
        4: "https://schemas.getdbt.com/dbt/run-results/v4.json",
        5: "https://schemas.getdbt.com/dbt/run-results/v5.json",
        6: "https://schemas.getdbt.com/dbt/run-results/v6.json",
    },
    "sources": {
        3: "https://schemas.getdbt.com/dbt/sources/v3.json",
    },
}

_SCHEMA_URI_PATTERNS: dict[str, re.Pattern[str]] = {
    "manifest": re.compile(r"^https://schemas\.getdbt\.com/dbt/manifest/v(\d+)\.json$"),
    "catalog": re.compile(r"^https://schemas\.getdbt\.com/dbt/catalog/v(\d+)\.json$"),
    "run_results": re.compile(r"^https://schemas\.getdbt\.com/dbt/run-results/v(\d+)\.json$"),
    "sources": re.compile(r"^https://schemas\.getdbt\.com/dbt/sources/v(\d+)\.json$"),
}

_ARTIFACT_FILENAMES: dict[str, str] = {
    "manifest": "manifest.json",
    "catalog": "catalog.json",
    "run_results": "run_results.json",
    "sources": "sources.json",
}

SUPPORTED_RESOURCE_TYPES: frozenset[str] = frozenset(
    {"source", "model", "seed", "snapshot", "test", "exposure"}
)

# Top-level known keys per artifact kind used to count additive unknown fields deterministically.
_KNOWN_TOP_LEVEL_KEYS: dict[str, frozenset[str]] = {
    "manifest": frozenset(
        {
            "metadata",
            "nodes",
            "sources",
            "macros",
            "docs",
            "exposures",
            "metrics",
            "groups",
            "selectors",
            "disabled",
            "parent_map",
            "child_map",
            "group_map",
            "saved_queries",
            "semantic_models",
            "unit_tests",
        }
    ),
    "catalog": frozenset({"metadata", "nodes", "sources", "errors", "_compile_results"}),
    "run_results": frozenset({"metadata", "results", "elapsed_time", "args"}),
    "sources": frozenset({"metadata", "results", "elapsed_time"}),
}

_KNOWN_METADATA_KEYS: frozenset[str] = frozenset(
    {
        "dbt_schema_version",
        "dbt_version",
        "generated_at",
        "invocation_id",
        "invocation_started_at",
        "env",
        "project_id",
        "project_name",
        "user_id",
        "send_anonymous_usage_stats",
        "adapter_type",
        "quoting",
        "target_name",
        "target_id",
    }
)

_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_JINJA_OR_TEMPLATE_RE = re.compile(r"\{\{|\{%|\{#|\$\{|#\{|<%")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SAFE_STATUS_TOKENS: frozenset[str] = frozenset(
    {"success", "pass", "fail", "error", "warn", "skipped", "runtime error", "unknown"}
)

_OBSERVED_DISCLAIMER = (
    "Observed execution and freshness statuses are observation-only metadata; "
    "they are never lineage evidence or proof of manifest validity."
)
_IMPACT_DISCLAIMER = (
    "Dependency paths are structural traversal results, not causal proof; "
    "unknown edges do not imply absence of impact."
)

# Hard upper ceilings for dbt bundle ingestion and traversal (configurable only downward).
DBT_HARD_CEILINGS: dict[str, int | float] = {
    "max_file_bytes": 32 * 1024 * 1024,
    "max_total_bundle_bytes": 64 * 1024 * 1024,
    "max_json_depth": 64,
    "max_json_nodes": 1_000_000,
    "max_nodes": 50_000,
    "max_edges": 500_000,
    "max_traversal_hops": 128,
    "max_traversal_nodes": 20_000,
    "max_traversal_bytes": 16 * 1024 * 1024,
    "max_time_seconds": 60.0,
}

# Static sanitized error catalog (never echoes raw SQL, filesystem paths, emails, or identifiers).
DBT_ERROR_MESSAGES: dict[str, str] = {
    "REMOTE_ARTIFACT_FORBIDDEN": "remote artifact URLs are forbidden; only local immutable artifacts are allowed",
    "UNSAFE_ARTIFACT_PATH": "artifact path rejected by bundle sandbox policy",
    "SYMLINK_ESCAPE_FORBIDDEN": "symbolic links are rejected by bundle sandbox policy",
    "ARCHIVE_ESCAPE_FORBIDDEN": "archive entry rejected by sandbox validation",
    "INVALID_ARCHIVE": "bundle archive is invalid or unreadable",
    "BUNDLE_NOT_FOUND": "artifact bundle location does not exist or is not readable",
    "MANIFEST_REQUIRED": "required manifest.json artifact is missing from the bundle",
    "FILE_SIZE_LIMIT_EXCEEDED": "artifact file exceeds configured byte ceiling",
    "BUNDLE_SIZE_LIMIT_EXCEEDED": "total artifact bundle exceeds configured byte ceiling",
    "INVALID_UTF8": "artifact contains invalid UTF-8 byte sequences",
    "INVALID_JSON": "artifact is not valid strict JSON",
    "DUPLICATE_JSON_KEY": "artifact JSON contains duplicate object keys",
    "JSON_DEPTH_LIMIT_EXCEEDED": "artifact JSON exceeds configured nesting depth ceiling",
    "JSON_NODE_LIMIT_EXCEEDED": "artifact JSON exceeds configured node count ceiling",
    "MISSING_ARTIFACT_SCHEMA_VERSION": "artifact metadata is missing dbt_schema_version",
    "UNSUPPORTED_ARTIFACT_VERSION": "artifact declares an unsupported schema URI or major version",
    "PROJECT_ID_MISMATCH": "artifact project identity disagrees with the requested project_id",
    "MIXED_PROJECT_BUNDLE": "bundle artifacts disagree on project identity",
    "MIXED_TARGET_BUNDLE": "bundle artifacts disagree on target identity",
    "DIALECT_MISMATCH": "artifact adapter_type disagrees with the requested SQL dialect",
    "NODE_LIMIT_EXCEEDED": "dbt project node count exceeds configured ceiling",
    "EDGE_LIMIT_EXCEEDED": "dbt project edge count exceeds configured ceiling",
    "TIME_BUDGET_EXCEEDED": "dbt adapter analysis exceeded configured wall-clock time budget",
    "INVALID_SNAPSHOT": "snapshot envelope failed contract or digest verification",
    "INVALID_REQUEST": "dbt adapter request parameters are invalid",
    "DBT_ADAPTER_DISABLED": "dbt adapter is disabled by configuration; non-dbt contracts remain unaffected",
}


def is_dbt_adapter_enabled(enabled: bool | None = None) -> bool:
    """Return True unless explicitly disabled by caller or ``LINEAGEKIT_DBT_ADAPTER_ENABLED``."""
    if enabled is not None:
        return bool(enabled)
    raw = os.environ.get("LINEAGEKIT_DBT_ADAPTER_ENABLED", "1").strip().lower()
    return raw not in {"0", "false", "no", "off", "disabled"}


def _require_dbt_adapter_enabled(enabled: bool | None = None) -> None:
    if not is_dbt_adapter_enabled(enabled):
        raise DbtAdapterError("DBT_ADAPTER_DISABLED")


class DbtAdapterError(Exception):
    """Typed, sanitized failure raised when offline bundle ingestion or validation fails closed."""

    def __init__(self, code: str, message: str | None = None) -> None:
        if code not in DBT_ERROR_MESSAGES:
            code = "INVALID_REQUEST"
        safe_message = message if message is not None else DBT_ERROR_MESSAGES[code]
        super().__init__(safe_message)
        self.code = code
        self.message = safe_message


@dataclass(frozen=True)
class DbtBundleLimits:
    """Bounded resource ceilings for dbt bundle ingestion and graph traversal.

    Configurable only downward from :data:`DBT_HARD_CEILINGS`. Any attempt to set a
    value above the hard ceiling or <= 0 fails closed with :class:`ValueError`.
    """

    profile: Profile = "private"
    max_file_bytes: int = 8 * 1024 * 1024
    max_total_bundle_bytes: int = 16 * 1024 * 1024
    max_json_depth: int = 32
    max_json_nodes: int = 200_000
    max_nodes: int = 5_000
    max_edges: int = 50_000
    max_traversal_hops: int = 32
    max_traversal_nodes: int = 2_000
    max_traversal_bytes: int = 4 * 1024 * 1024
    max_time_seconds: float = 10.0

    def __post_init__(self) -> None:
        if self.profile not in {"private", "public"}:
            raise ValueError("unsupported profile")
        for field_name, ceiling in DBT_HARD_CEILINGS.items():
            value = getattr(self, field_name)
            if isinstance(ceiling, float):
                if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value) or value <= 0:
                    raise ValueError(f"{field_name} must be a finite positive number")
            else:
                if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                    raise ValueError(f"{field_name} must be an integer >= 1")
            if value > ceiling:
                raise ValueError(f"{field_name} exceeds hard ceiling ({ceiling})")
        if self.max_file_bytes > self.max_total_bundle_bytes:
            raise ValueError("max_file_bytes cannot exceed max_total_bundle_bytes")

    @classmethod
    def for_profile(cls, profile: Profile = "private") -> DbtBundleLimits:
        if profile == "public":
            return cls(
                profile="public",
                max_file_bytes=2 * 1024 * 1024,
                max_total_bundle_bytes=4 * 1024 * 1024,
                max_json_depth=24,
                max_json_nodes=50_000,
                max_nodes=1_000,
                max_edges=10_000,
                max_traversal_hops=16,
                max_traversal_nodes=500,
                max_traversal_bytes=1 * 1024 * 1024,
                max_time_seconds=3.0,
            )
        return cls(profile="private")


# --------------------------------------------------------------------------------------
# Versioned Contract Models (dbt-project-analysis/v1)
# --------------------------------------------------------------------------------------


class DbtQuotingPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    database: bool = False
    schema_quoted: bool = Field(default=False, alias="schema")
    identifier: bool = False


class DbtTargetMapping(BaseModel):
    """Caller-supplied trusted target mapping (never read from warehouse credentials)."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    database: str | None = Field(default=None, max_length=256)
    schema_name: str | None = Field(default=None, alias="schema", max_length=256)
    quoting: DbtQuotingPolicy = Field(default_factory=DbtQuotingPolicy)
    dialect_context: DialectContext | None = None


class DbtRelationIdentity(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    database: str | None = None
    schema_name: str | None = Field(default=None, alias="schema")
    identifier: str | None = None
    quoting: DbtQuotingPolicy
    case_policy: str
    qualified_name: str | None = None


class DbtArtifactProvenance(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_type: Literal["catalog", "manifest", "run_results", "sources"]
    present: bool
    schema_uri: str | None = None
    schema_major_version: int | None = None
    sha256: str | None = None
    size_bytes: int = 0
    dbt_version: str | None = None
    invocation_id: str | None = None
    generated_at: str | None = None
    project_id: str | None = None
    target_id: str | None = None
    ignored_additive_fields: int = 0


class DbtNode(BaseModel):
    model_config = ConfigDict(extra="forbid")

    unique_id: str
    resource_type: Literal[
        "source", "model", "seed", "snapshot", "test", "exposure", "UNSUPPORTED_RESOURCE"
    ]
    original_resource_type: str
    supported: bool
    name: str | None = None
    alias: str | None = None
    version: int | str | None = None
    latest_version: int | str | None = None
    materialization: str | None = None
    relation: DbtRelationIdentity | None = None
    depends_on: list[str] = Field(default_factory=list)
    source_location: str | None = None
    compiled_sql_sha256: str | None = None
    ephemeral_resolution: Literal["NOT_APPLICABLE", "EPHEMERAL_NODE", "RESOLVED_VIA_CTE", "INCONCLUSIVE"] | None = None


class DbtDeclaredEdge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    namespace: Literal["declared"] = "declared"
    from_node: str
    to_node: str
    relation: Literal["DIRECT", "INDIRECT", "UNKNOWN"] = "DIRECT"
    reason: str = "MANIFEST_DEPENDS_ON"


class DbtInferredEdge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    namespace: Literal["inferred"] = "inferred"
    from_node: str | None = None
    from_relation: str | None = None
    from_column: str | None = None
    to_node: str
    to_relation: str | None = None
    to_column: str
    relation: Literal["DIRECT", "INDIRECT", "UNKNOWN"]
    detail: str | None = None
    reason: str | None = None
    masking_applied: bool = False


class DbtEdges(BaseModel):
    model_config = ConfigDict(extra="forbid")

    declared: list[DbtDeclaredEdge] = Field(default_factory=list)
    inferred: list[DbtInferredEdge] = Field(default_factory=list)


class DbtObservedRunResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    execution_time_seconds: float | None = None
    observation_only: Literal[True] = True


class DbtObservedSourceFreshness(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    max_loaded_at: str | None = None
    snapshotted_at: str | None = None
    observation_only: Literal[True] = True


class DbtObservedBlock(BaseModel):
    model_config = ConfigDict(extra="forbid")

    observation_only: Literal[True] = True
    disclaimer: str = _OBSERVED_DISCLAIMER
    run_results: dict[str, DbtObservedRunResult] = Field(default_factory=dict)
    source_freshness: dict[str, DbtObservedSourceFreshness] = Field(default_factory=dict)


class DbtScopeCompleteness(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope_id: str
    level: Literal["complete", "partial", "inconclusive", "unknown"]
    reason: str | None = None


class DbtCompleteness(BaseModel):
    model_config = ConfigDict(extra="forbid")

    overall: Literal["complete", "partial", "inconclusive", "unknown"]
    declared_catalog_completeness: Literal["complete", "partial", "unknown"]
    catalog_present: bool
    catalog_freshness: Literal["ABSENT", "SAME_INVOCATION", "DIFFERENT_INVOCATION", "STALE", "UNKNOWN"]
    requires_caller_acceptance: bool
    capability_gaps: list[str] = Field(default_factory=list)
    scopes: list[DbtScopeCompleteness] = Field(default_factory=list)


class DbtDiagnostic(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str
    severity: Literal["INFO", "INCONCLUSIVE", "ERROR"]
    message: str
    scope_id: str | None = None


class DbtProjectSnapshot(BaseModel):
    """Canonical ``dbt-project-analysis/v1`` analysis snapshot."""

    model_config = ConfigDict(extra="forbid")

    contract_version: Literal["dbt-project-analysis/v1"] = DBT_ANALYSIS_CONTRACT_VERSION
    operation: Literal["analyze", "diff", "impact"] = "analyze"
    status: Literal["OK", "INCONCLUSIVE", "ERROR"]
    snapshot_id: str
    artifacts: list[DbtArtifactProvenance]
    project_id: str
    revision: str
    target_id: str
    dialect: str
    identifier_policy: str
    nodes: list[DbtNode]
    edges: DbtEdges
    observed: DbtObservedBlock
    completeness: DbtCompleteness
    diagnostics: list[DbtDiagnostic]
    evidence_id: str
    adapter_version: str = DBT_ADAPTER_VERSION
    ir_version: str = DBT_IR_VERSION
    engine_version: str = DBT_ENGINE_VERSION
    protected_decision_allowed: bool
    unsupported_resource_counts: dict[str, int] = Field(default_factory=dict)
    ignored_additive_field_count: int = 0


class DbtProjectAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(min_length=1, max_length=256)
    revision: str = Field(min_length=1, max_length=256)
    target_id: str = Field(min_length=1, max_length=256)
    dialect: str = Field(min_length=1, max_length=64)
    bundle_dir: str | None = None
    bundle_archive: str | None = None
    artifacts: dict[str, str | bytes] | None = None
    artifact_paths: dict[str, str] | None = None
    target_mapping: DbtTargetMapping | None = None
    completeness_declaration: Literal["complete", "partial", "unknown"] = "unknown"
    protected: bool = False
    accept_stale_catalog: bool = False
    max_catalog_age_seconds: int = Field(default=3600, ge=0, le=31_536_000)


class DbtChangedNode(BaseModel):
    model_config = ConfigDict(extra="forbid")

    unique_id: str
    changed_fields: list[str]


class DbtChangedInferredEdge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    from_relation: str | None
    from_column: str | None
    to_node: str
    to_column: str
    base_relation: Literal["DIRECT", "INDIRECT", "UNKNOWN"]
    head_relation: Literal["DIRECT", "INDIRECT", "UNKNOWN"]
    base_detail: str | None
    head_detail: str | None


class DbtDownstreamPath(BaseModel):
    model_config = ConfigDict(extra="forbid")

    start_node: str
    target_node: str
    target_resource_type: str
    path: list[str]
    hops: int


class DbtSnapshotDiff(BaseModel):
    model_config = ConfigDict(extra="forbid")

    contract_version: Literal["dbt-project-analysis/v1"] = DBT_ANALYSIS_CONTRACT_VERSION
    operation: Literal["diff"] = "diff"
    status: Literal["OK", "INCONCLUSIVE", "ERROR"]
    protected_decision: Literal["PASS", "BLOCK", "INCONCLUSIVE"]
    base_snapshot_id: str
    head_snapshot_id: str
    base_evidence_id: str
    head_evidence_id: str
    base_artifact_digests: dict[str, str | None]
    head_artifact_digests: dict[str, str | None]
    nodes_added: list[str] = Field(default_factory=list)
    nodes_removed: list[str] = Field(default_factory=list)
    nodes_changed: list[DbtChangedNode] = Field(default_factory=list)
    declared_edges_added: list[DbtDeclaredEdge] = Field(default_factory=list)
    declared_edges_removed: list[DbtDeclaredEdge] = Field(default_factory=list)
    inferred_edges_added: list[DbtInferredEdge] = Field(default_factory=list)
    inferred_edges_removed: list[DbtInferredEdge] = Field(default_factory=list)
    inferred_edges_changed: list[DbtChangedInferredEdge] = Field(default_factory=list)
    downstream_models: list[str] = Field(default_factory=list)
    downstream_tests: list[str] = Field(default_factory=list)
    downstream_exposures: list[str] = Field(default_factory=list)
    downstream_paths: list[DbtDownstreamPath] = Field(default_factory=list)
    unknown_coverage: list[str] = Field(default_factory=list)
    truncated: bool = False
    diagnostics: list[DbtDiagnostic] = Field(default_factory=list)
    diff_digest: str
    adapter_version: str = DBT_ADAPTER_VERSION
    ir_version: str = DBT_IR_VERSION
    engine_version: str = DBT_ENGINE_VERSION


class DbtImpactEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str
    resource_type: str
    direction: Literal["forward", "backward"]
    hops: int
    path: list[str]


class DbtInferredImpactEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    direction: Literal["forward", "backward"]
    hops: int
    from_node: str | None
    from_relation: str | None
    from_column: str | None
    to_node: str
    to_relation: str | None
    to_column: str
    relation: Literal["DIRECT", "INDIRECT", "UNKNOWN"]
    detail: str | None = None
    reason: str | None = None


class DbtImpactResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    contract_version: Literal["dbt-project-analysis/v1"] = DBT_ANALYSIS_CONTRACT_VERSION
    operation: Literal["impact"] = "impact"
    status: Literal["OK", "INCONCLUSIVE", "ERROR"]
    snapshot_id: str
    evidence_id: str
    target_node_id: str
    target_column: str | None = None
    direction: Literal["forward", "backward", "both"]
    coverage: Literal["COMPLETE", "PARTIAL", "TRUNCATED", "UNKNOWN"]
    truncated: bool = False
    disclaimer: str = _IMPACT_DISCLAIMER
    declared_impact: list[DbtImpactEntry] = Field(default_factory=list)
    inferred_impact: list[DbtInferredImpactEntry] = Field(default_factory=list)
    unknown_impact: list[str] = Field(default_factory=list)
    diagnostics: list[DbtDiagnostic] = Field(default_factory=list)
    impact_digest: str
    adapter_version: str = DBT_ADAPTER_VERSION
    ir_version: str = DBT_IR_VERSION
    engine_version: str = DBT_ENGINE_VERSION


class DbtEvidenceVerification(BaseModel):
    model_config = ConfigDict(extra="forbid")

    contract_version: Literal["dbt-project-analysis/v1"] = DBT_ANALYSIS_CONTRACT_VERSION
    status: Literal["VERIFIED", "UNVERIFIABLE", "REJECTED"]
    snapshot_id: str
    evidence_id: str
    expected_snapshot_id: str | None = None
    expected_evidence_id: str | None = None
    reason_codes: list[str] = Field(default_factory=list)
    adapter_version: str = DBT_ADAPTER_VERSION
    ir_version: str = DBT_IR_VERSION
    engine_version: str = DBT_ENGINE_VERSION


# --------------------------------------------------------------------------------------
# Canonical JSON, Hashing, and Sanitization Helpers
# --------------------------------------------------------------------------------------


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_canonical(obj: Any) -> str:
    return _sha256_bytes(_canonical_json(obj).encode("utf-8"))


def _check_deadline(deadline: float) -> None:
    if time.monotonic() > deadline:
        raise DbtAdapterError("TIME_BUDGET_EXCEEDED")


def _sanitize_token(value: Any, *, fallback: str = "unknown") -> str:
    if not isinstance(value, str):
        return fallback
    cleaned = value.strip().lower()
    if _SAFE_TOKEN_RE.match(cleaned):
        return cleaned
    return fallback


def _sanitize_status(value: Any) -> str:
    if not isinstance(value, str):
        return "unknown"
    lowered = value.strip().lower()
    return lowered if lowered in _SAFE_STATUS_TOKENS else "unknown"


def _sanitize_source_location(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip().replace("\\", "/")
    if _URL_SCHEME_RE.match(raw) or "\x00" in raw:
        return None
    parts = [p for p in PurePosixPath(raw).parts if p not in ("", ".", "/")]
    if not parts or any(p == ".." for p in parts):
        return None
    return "/".join(parts)[:512]


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _quote_ident(name: str, dialect: str) -> str:
    if dialect in {"mysql", "doris", "starrocks"}:
        return "`" + name.replace("`", "``") + "`"
    return '"' + name.replace('"', '""') + '"'


def _format_part(name: str, quoted: bool, dialect: str) -> str:
    return _quote_ident(name, dialect) if quoted else name


def _build_relation_identity(
    *,
    database: str | None,
    schema_name: str | None,
    identifier: str | None,
    quoting: DbtQuotingPolicy,
    dialect: str,
) -> DbtRelationIdentity:
    norm_dialect = normalize_dialect(dialect)
    policy = IDENTIFIER_POLICIES[norm_dialect] if norm_dialect is not None else "unsupported-dialect"
    effective_dialect = norm_dialect or "postgres"
    parts: list[str] = []
    if database:
        parts.append(_format_part(database, quoting.database, effective_dialect))
    if schema_name:
        parts.append(_format_part(schema_name, quoting.schema_quoted, effective_dialect))
    if identifier:
        parts.append(_format_part(identifier, quoting.identifier, effective_dialect))
    qualified = ".".join(parts) if parts else None
    return DbtRelationIdentity(
        database=database,
        schema=schema_name,
        identifier=identifier,
        quoting=quoting,
        case_policy=policy,
        qualified_name=qualified,
    )


def _extract_quoting(
    raw_node: dict[str, Any],
    target_mapping: DbtTargetMapping | None,
    manifest_quoting: dict[str, Any] | None,
) -> DbtQuotingPolicy:
    base = target_mapping.quoting if target_mapping is not None else DbtQuotingPolicy()
    db_q = base.database
    sc_q = base.schema_quoted
    id_q = base.identifier

    for source in (manifest_quoting, raw_node.get("config", {}).get("quoting") if isinstance(raw_node.get("config"), dict) else None, raw_node.get("quoting")):
        if isinstance(source, dict):
            if isinstance(source.get("database"), bool):
                db_q = source["database"]
            if isinstance(source.get("schema"), bool):
                sc_q = source["schema"]
            if isinstance(source.get("identifier"), bool):
                id_q = source["identifier"]
    return DbtQuotingPolicy(database=db_q, schema=sc_q, identifier=id_q)


# --------------------------------------------------------------------------------------
# Bounded, Sandboxed Offline Reader & Strict JSON Parser
# --------------------------------------------------------------------------------------


def _reject_url(value: str) -> None:
    if _URL_SCHEME_RE.match(value.strip()):
        raise DbtAdapterError("REMOTE_ARTIFACT_FORBIDDEN")


def _validate_relative_name(rel: str) -> PurePosixPath:
    if not isinstance(rel, str) or not rel.strip():
        raise DbtAdapterError("UNSAFE_ARTIFACT_PATH")
    _reject_url(rel)
    if "\x00" in rel or "\\" in rel:
        raise DbtAdapterError("UNSAFE_ARTIFACT_PATH")
    if rel.startswith("/") or (len(rel) >= 2 and rel[1] == ":"):
        raise DbtAdapterError("UNSAFE_ARTIFACT_PATH")
    posix = PurePosixPath(rel)
    if posix.is_absolute() or not posix.parts or any(part in ("..", "") for part in posix.parts):
        raise DbtAdapterError("UNSAFE_ARTIFACT_PATH")
    return posix


def _check_no_symlink_components(root: Path, rel: PurePosixPath) -> Path:
    """Walk every path segment from ``root`` to ``root / rel`` rejecting symlinks before open."""
    try:
        root_lstat = root.lstat()
    except OSError:
        raise DbtAdapterError("BUNDLE_NOT_FOUND") from None
    if stat.S_ISLNK(root_lstat.st_mode):
        raise DbtAdapterError("SYMLINK_ESCAPE_FORBIDDEN")
    if not stat.S_ISDIR(root_lstat.st_mode):
        raise DbtAdapterError("BUNDLE_NOT_FOUND")

    root_resolved = root.resolve(strict=True)
    current = root
    for part in rel.parts:
        current = current / part
        try:
            st = current.lstat()
        except FileNotFoundError:
            raise
        except OSError:
            raise DbtAdapterError("UNSAFE_ARTIFACT_PATH") from None
        if stat.S_ISLNK(st.st_mode):
            raise DbtAdapterError("SYMLINK_ESCAPE_FORBIDDEN")

    try:
        resolved = current.resolve(strict=True)
    except OSError:
        raise DbtAdapterError("UNSAFE_ARTIFACT_PATH") from None
    if not resolved.is_relative_to(root_resolved):
        raise DbtAdapterError("SYMLINK_ESCAPE_FORBIDDEN")
    final_stat = current.lstat()
    if not stat.S_ISREG(final_stat.st_mode):
        raise DbtAdapterError("UNSAFE_ARTIFACT_PATH")
    return resolved


def _read_bounded_file(path: Path, max_bytes: int) -> bytes:
    try:
        with path.open("rb") as stream:
            data = stream.read(max_bytes + 1)
    except OSError:
        raise DbtAdapterError("BUNDLE_NOT_FOUND") from None
    if len(data) > max_bytes:
        raise DbtAdapterError("FILE_SIZE_LIMIT_EXCEEDED")
    return data


def _read_bundle_directory(
    bundle_dir: str,
    artifact_paths: dict[str, str] | None,
    limits: DbtBundleLimits,
    deadline: float,
) -> dict[str, bytes]:
    _reject_url(bundle_dir)
    if "\x00" in bundle_dir:
        raise DbtAdapterError("UNSAFE_ARTIFACT_PATH")
    root = Path(bundle_dir)
    try:
        root_stat = root.lstat()
    except OSError:
        raise DbtAdapterError("BUNDLE_NOT_FOUND") from None
    if stat.S_ISLNK(root_stat.st_mode):
        raise DbtAdapterError("SYMLINK_ESCAPE_FORBIDDEN")
    if not stat.S_ISDIR(root_stat.st_mode):
        raise DbtAdapterError("BUNDLE_NOT_FOUND")

    mapping = dict(_ARTIFACT_FILENAMES)
    if artifact_paths:
        for key, rel_path in artifact_paths.items():
            if key not in _ARTIFACT_FILENAMES:
                raise DbtAdapterError("INVALID_REQUEST")
            _validate_relative_name(rel_path)
            mapping[key] = rel_path

    raw_artifacts: dict[str, bytes] = {}
    total_bytes = 0
    for artifact_type in sorted(mapping):
        _check_deadline(deadline)
        rel = _validate_relative_name(mapping[artifact_type])
        try:
            target = _check_no_symlink_components(root, rel)
        except FileNotFoundError:
            if artifact_paths and artifact_type in artifact_paths:
                # Explicitly requested path does not exist.
                raise DbtAdapterError("BUNDLE_NOT_FOUND") from None
            continue
        data = _read_bounded_file(target, limits.max_file_bytes)
        total_bytes += len(data)
        if total_bytes > limits.max_total_bundle_bytes:
            raise DbtAdapterError("BUNDLE_SIZE_LIMIT_EXCEEDED")
        raw_artifacts[artifact_type] = data
    return raw_artifacts


def _validate_zip_entry_name(name: str) -> PurePosixPath:
    if not name or "\x00" in name or "\\" in name:
        raise DbtAdapterError("ARCHIVE_ESCAPE_FORBIDDEN")
    if name.startswith("/") or (len(name) >= 2 and name[1] == ":"):
        raise DbtAdapterError("ARCHIVE_ESCAPE_FORBIDDEN")
    posix = PurePosixPath(name)
    if posix.is_absolute() or any(part == ".." for part in posix.parts):
        raise DbtAdapterError("ARCHIVE_ESCAPE_FORBIDDEN")
    return posix


def _read_bundle_archive(
    archive_path: str,
    artifact_paths: dict[str, str] | None,
    limits: DbtBundleLimits,
    deadline: float,
) -> dict[str, bytes]:
    _reject_url(archive_path)
    if "\x00" in archive_path:
        raise DbtAdapterError("UNSAFE_ARTIFACT_PATH")
    path = Path(archive_path)
    try:
        st = path.lstat()
    except OSError:
        raise DbtAdapterError("BUNDLE_NOT_FOUND") from None
    if stat.S_ISLNK(st.st_mode):
        raise DbtAdapterError("SYMLINK_ESCAPE_FORBIDDEN")
    if not stat.S_ISREG(st.st_mode):
        raise DbtAdapterError("INVALID_ARCHIVE")
    if st.st_size > limits.max_total_bundle_bytes:
        raise DbtAdapterError("BUNDLE_SIZE_LIMIT_EXCEEDED")

    expected_names: dict[str, str] = {}
    for artifact_type, default_name in _ARTIFACT_FILENAMES.items():
        if artifact_paths and artifact_type in artifact_paths:
            expected_names[artifact_type] = _validate_relative_name(artifact_paths[artifact_type]).as_posix()
        else:
            expected_names[artifact_type] = default_name

    name_to_type = {v: k for k, v in expected_names.items()}
    raw_artifacts: dict[str, bytes] = {}
    total_bytes = 0

    def _consume_archive_member(raw_name: str, declared_size: int, reader: Any) -> None:
        nonlocal total_bytes
        posix = _validate_zip_entry_name(raw_name)
        if declared_size > limits.max_file_bytes:
            raise DbtAdapterError("FILE_SIZE_LIMIT_EXCEEDED")
        normalized = posix.as_posix()
        artifact_type = name_to_type.get(normalized)
        if artifact_type is None and len(posix.parts) == 2 and not artifact_paths:
            # Allow single top-level bundle folder inside archive if unambiguous.
            artifact_type = name_to_type.get(posix.parts[1])
        if artifact_type is None:
            return
        if artifact_type in raw_artifacts:
            raise DbtAdapterError("INVALID_ARCHIVE")
        data = reader(limits.max_file_bytes + 1)
        if len(data) > limits.max_file_bytes:
            raise DbtAdapterError("FILE_SIZE_LIMIT_EXCEEDED")
        total_bytes += len(data)
        if total_bytes > limits.max_total_bundle_bytes:
            raise DbtAdapterError("BUNDLE_SIZE_LIMIT_EXCEEDED")
        raw_artifacts[artifact_type] = data

    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, mode="r") as zf:
                infos = zf.infolist()
                # Validate every archive member up front (fail closed on any zip-slip or symlink entry).
                for info in infos:
                    _check_deadline(deadline)
                    if info.is_dir():
                        _validate_zip_entry_name(info.filename.rstrip("/") or "dir")
                        continue
                    _validate_zip_entry_name(info.filename)
                    unix_mode = (info.external_attr >> 16) & 0o170000
                    if unix_mode == stat.S_IFLNK:
                        raise DbtAdapterError("ARCHIVE_ESCAPE_FORBIDDEN")
                    if info.file_size > limits.max_file_bytes:
                        raise DbtAdapterError("FILE_SIZE_LIMIT_EXCEEDED")
                for info in infos:
                    _check_deadline(deadline)
                    if info.is_dir():
                        continue
                    with zf.open(info, mode="r") as member:
                        _consume_archive_member(info.filename, info.file_size, member.read)
        elif tarfile.is_tarfile(path):
            with tarfile.open(path, mode="r:*") as tf:
                members = tf.getmembers()
                for member in members:
                    _check_deadline(deadline)
                    if member.issym() or member.islnk() or member.ischr() or member.isblk() or member.isfifo():
                        raise DbtAdapterError("ARCHIVE_ESCAPE_FORBIDDEN")
                    if member.isdir():
                        _validate_zip_entry_name(member.name.rstrip("/") or "dir")
                        continue
                    if not member.isfile():
                        raise DbtAdapterError("ARCHIVE_ESCAPE_FORBIDDEN")
                    _validate_zip_entry_name(member.name)
                    if member.size > limits.max_file_bytes:
                        raise DbtAdapterError("FILE_SIZE_LIMIT_EXCEEDED")
                for member in members:
                    _check_deadline(deadline)
                    if member.isdir():
                        continue
                    stream = tf.extractfile(member)
                    if stream is None:
                        raise DbtAdapterError("INVALID_ARCHIVE")
                    with stream:
                        _consume_archive_member(member.name, member.size, stream.read)
        else:
            raise DbtAdapterError("INVALID_ARCHIVE")
    except DbtAdapterError:
        raise
    except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError, RuntimeError):
        raise DbtAdapterError("INVALID_ARCHIVE") from None

    return raw_artifacts


def _read_inline_artifacts(
    artifacts: dict[str, str | bytes],
    limits: DbtBundleLimits,
    deadline: float,
) -> dict[str, bytes]:
    raw_artifacts: dict[str, bytes] = {}
    total_bytes = 0
    for key in sorted(artifacts):
        _check_deadline(deadline)
        if key not in _ARTIFACT_FILENAMES:
            raise DbtAdapterError("INVALID_REQUEST")
        value = artifacts[key]
        if isinstance(value, str):
            data = value.encode("utf-8")
        elif isinstance(value, (bytes, bytearray)):
            data = bytes(value)
        else:
            raise DbtAdapterError("INVALID_REQUEST")
        if len(data) > limits.max_file_bytes:
            raise DbtAdapterError("FILE_SIZE_LIMIT_EXCEEDED")
        total_bytes += len(data)
        if total_bytes > limits.max_total_bundle_bytes:
            raise DbtAdapterError("BUNDLE_SIZE_LIMIT_EXCEEDED")
        raw_artifacts[key] = data
    return raw_artifacts


def _prescan_json_depth(text: str, max_depth: int, deadline: float) -> None:
    """Linear-time structural pre-scan rejecting JSON depth bombs before ``json.loads``."""
    depth = 0
    in_string = False
    escaped = False
    for idx, ch in enumerate(text):
        if (idx & 0xFFFF) == 0:
            _check_deadline(deadline)
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise DbtAdapterError("JSON_DEPTH_LIMIT_EXCEEDED")
        elif ch in "}]":
            depth = max(0, depth - 1)


def _count_json_nodes_bounded(obj: Any, max_nodes: int, deadline: float) -> int:
    """Iterative node counter enforcing ``max_nodes`` without risking recursion."""
    count = 0
    stack: list[Any] = [obj]
    while stack:
        current = stack.pop()
        count += 1
        if count > max_nodes:
            raise DbtAdapterError("JSON_NODE_LIMIT_EXCEEDED")
        if (count & 0x3FFF) == 0:
            _check_deadline(deadline)
        if isinstance(current, dict):
            for value in current.values():
                stack.append(value)
        elif isinstance(current, list):
            stack.extend(current)
    return count


def _parse_strict_json(raw_bytes: bytes, limits: DbtBundleLimits, deadline: float) -> dict[str, Any]:
    _check_deadline(deadline)
    if len(raw_bytes) > limits.max_file_bytes:
        raise DbtAdapterError("FILE_SIZE_LIMIT_EXCEEDED")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise DbtAdapterError("INVALID_UTF8") from None

    _prescan_json_depth(text, limits.max_json_depth, deadline)

    def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for k, v in pairs:
            if k in result:
                raise DbtAdapterError("DUPLICATE_JSON_KEY")
            result[k] = v
        return result

    def _reject_constant(_value: str) -> Any:
        raise DbtAdapterError("INVALID_JSON")

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except DbtAdapterError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError):
        raise DbtAdapterError("INVALID_JSON") from None

    if not isinstance(parsed, dict):
        raise DbtAdapterError("INVALID_JSON")

    _count_json_nodes_bounded(parsed, limits.max_json_nodes, deadline)
    return parsed


# --------------------------------------------------------------------------------------
# Artifact Schema Validation & Bundle Consistency
# --------------------------------------------------------------------------------------


def _extract_target_from_artifact(artifact: dict[str, Any]) -> str | None:
    meta = artifact.get("metadata")
    if isinstance(meta, dict):
        for key in ("target_id", "target_name"):
            val = meta.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    args = artifact.get("args")
    if isinstance(args, dict):
        val = args.get("target")
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _extract_project_from_artifact(artifact: dict[str, Any]) -> str | None:
    meta = artifact.get("metadata")
    if isinstance(meta, dict):
        for key in ("project_id", "project_name"):
            val = meta.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


def _validate_artifact_schema(
    artifact_type: Literal["catalog", "manifest", "run_results", "sources"],
    payload: dict[str, Any],
    raw_bytes: bytes,
) -> DbtArtifactProvenance:
    meta = payload.get("metadata")
    if not isinstance(meta, dict):
        raise DbtAdapterError("MISSING_ARTIFACT_SCHEMA_VERSION")

    schema_uri = meta.get("dbt_schema_version")
    if not isinstance(schema_uri, str) or not schema_uri.strip():
        raise DbtAdapterError("MISSING_ARTIFACT_SCHEMA_VERSION")
    schema_uri = schema_uri.strip()

    match = _SCHEMA_URI_PATTERNS[artifact_type].match(schema_uri)
    if match is None:
        raise DbtAdapterError("UNSUPPORTED_ARTIFACT_VERSION")

    major = int(match.group(1))
    if major not in SUPPORTED_ARTIFACT_SCHEMAS[artifact_type]:
        raise DbtAdapterError("UNSUPPORTED_ARTIFACT_VERSION")

    ignored_top = sum(1 for k in payload if k not in _KNOWN_TOP_LEVEL_KEYS[artifact_type])
    ignored_meta = sum(1 for k in meta if k not in _KNOWN_METADATA_KEYS)

    dbt_version = meta.get("dbt_version") if isinstance(meta.get("dbt_version"), str) else None
    invocation_id = meta.get("invocation_id") if isinstance(meta.get("invocation_id"), str) else None
    generated_at = meta.get("generated_at") if isinstance(meta.get("generated_at"), str) else None

    return DbtArtifactProvenance(
        artifact_type=artifact_type,
        present=True,
        schema_uri=schema_uri,
        schema_major_version=major,
        sha256=_sha256_bytes(raw_bytes),
        size_bytes=len(raw_bytes),
        dbt_version=dbt_version,
        invocation_id=invocation_id,
        generated_at=generated_at,
        project_id=_extract_project_from_artifact(payload),
        target_id=_extract_target_from_artifact(payload),
        ignored_additive_fields=ignored_top + ignored_meta,
    )


# --------------------------------------------------------------------------------------
# SQL Compilation & Lineage Helper (Reuses Existing Parser & Grounding)
# --------------------------------------------------------------------------------------


def _has_unresolved_jinja(sql: str) -> bool:
    return bool(_JINJA_OR_TEMPLATE_RE.search(sql))


def _oracle_display_part(folded: str) -> str:
    return folded.lower() if folded == folded.upper() else folded


def _node_relation_lookup_keys(
    relation: DbtRelationIdentity,
    dialect: str,
    dialect_context: DialectContext | None = None,
) -> tuple[list[str], list[str]]:
    """Return ``([two_part_keys], [three_part_keys])`` matching ``parser.py`` edge output."""
    if not relation.identifier:
        return [], []
    eff_dialect = normalize_dialect(dialect) or "postgres"

    ident = _fold_single_identifier(
        relation.identifier,
        was_quoted=relation.quoting.identifier,
        dialect=eff_dialect,
        context=dialect_context,
        table_part=True,
    )
    schema_p = (
        _fold_single_identifier(
            relation.schema_name,
            was_quoted=relation.quoting.schema_quoted,
            dialect=eff_dialect,
            context=dialect_context,
            table_part=True,
        )
        if relation.schema_name
        else None
    )
    db_p = (
        _fold_single_identifier(
            relation.database,
            was_quoted=relation.quoting.database,
            dialect=eff_dialect,
            context=dialect_context,
            table_part=True,
        )
        if relation.database
        else None
    )

    two_part = f"{schema_p}.{ident}" if schema_p else ident
    three_part = f"{db_p}.{schema_p}.{ident}" if (db_p and schema_p) else two_part

    two_keys = [two_part]
    three_keys = [three_part]
    if eff_dialect == "oracle":
        disp_ident = _oracle_display_part(ident)
        disp_schema = _oracle_display_part(schema_p) if schema_p else None
        disp_db = _oracle_display_part(db_p) if db_p else None
        disp_two = f"{disp_schema}.{disp_ident}" if disp_schema else disp_ident
        disp_three = f"{disp_db}.{disp_schema}.{disp_ident}" if (disp_db and disp_schema) else disp_two
        if disp_two != two_part:
            two_keys.append(disp_two)
        if disp_three != three_part:
            three_keys.append(disp_three)
    return two_keys, three_keys


def _table_key_for_catalog(relation: DbtRelationIdentity, dialect: str) -> str | None:
    if not relation.identifier:
        return None
    eff_dialect = normalize_dialect(dialect) or "postgres"
    parts: list[str] = []
    if eff_dialect == "tsql" and relation.database and relation.schema_name:
        parts.append(_format_part(relation.database, relation.quoting.database, eff_dialect))
    if relation.schema_name:
        parts.append(_format_part(relation.schema_name, relation.quoting.schema_quoted, eff_dialect))
    parts.append(_format_part(relation.identifier, relation.quoting.identifier, eff_dialect))
    return ".".join(parts)


def _strip_single_db_catalog_for_parser(
    statement: exp.Expression,
    *,
    dialect: str,
    known_databases: set[str],
    colliding_two_parts: set[str],
    dialect_context: DialectContext | None = None,
) -> tuple[exp.Expression, dict[str, str], str | None]:
    """Project unambiguous 3-part ``db.schema.table`` refs to 2-part for non-tsql parser calls.

    Returns ``(projected_statement, two_part_to_three_part_map, error_code_or_none)``.
    If two distinct databases share ``schema.table``, fails closed with
    ``AMBIGUOUS_CROSS_DATABASE_RELATION`` rather than collapsing identities.
    """
    if dialect == "tsql":
        return statement, {}, None

    cloned = statement.copy()
    projected_map: dict[str, str] = {}
    seen_two_part_db: dict[str, str] = {}

    for tbl in cloned.find_all(exp.Table):
        cat = tbl.args.get("catalog")
        db = tbl.args.get("db")
        name_node = tbl.this
        if cat is None:
            continue
        if db is None or not isinstance(name_node, exp.Identifier):
            return statement, {}, "UNREPRESENTABLE_NAMESPACE"
        cat_name = str(cat.name)
        db_name = str(db.name)
        tbl_name = str(name_node.name)

        norm_cat = _fold_single_identifier(
            cat_name, was_quoted=bool(cat.quoted), dialect=dialect, context=dialect_context, table_part=True,
        )
        norm_db = _fold_single_identifier(
            db_name, was_quoted=bool(db.quoted), dialect=dialect, context=dialect_context, table_part=True,
        )
        norm_tbl = _fold_single_identifier(
            tbl_name, was_quoted=bool(name_node.quoted), dialect=dialect, context=dialect_context, table_part=True,
        )
        two_part = f"{norm_db}.{norm_tbl}"
        three_part = f"{norm_cat}.{two_part}"

        if two_part in colliding_two_parts:
            return statement, {}, "AMBIGUOUS_CROSS_DATABASE_RELATION"
        if two_part in seen_two_part_db and seen_two_part_db[two_part] != norm_cat:
            return statement, {}, "AMBIGUOUS_CROSS_DATABASE_RELATION"
        if known_databases and norm_cat not in known_databases:
            return statement, {}, "UNKNOWN_DATABASE_QUALIFIER"

        seen_two_part_db[two_part] = norm_cat
        projected_map[two_part] = three_part
        if dialect == "oracle":
            disp_two = f"{_oracle_display_part(norm_db)}.{_oracle_display_part(norm_tbl)}"
            if disp_two != two_part and disp_two not in projected_map:
                projected_map[disp_two] = three_part
        tbl.set("catalog", None)

    return cloned, projected_map, None


def _build_catalog_from_artifact(
    catalog_payload: dict[str, Any] | None,
    nodes_by_id: dict[str, DbtNode],
    *,
    dialect: str,
    mark_complete: bool,
) -> tuple[CatalogSchema | None, set[str]]:
    """Build a :data:`CatalogSchema` from ``catalog.json`` preserving column order."""
    if catalog_payload is None:
        return None, set()

    catalog_schema: CatalogSchema = {}
    covered_ids: set[str] = set()

    for section in ("nodes", "sources"):
        entries = catalog_payload.get(section)
        if not isinstance(entries, dict):
            continue
        for uid, entry in sorted(entries.items()):
            if not isinstance(entry, dict):
                continue
            raw_cols = entry.get("columns")
            if not isinstance(raw_cols, dict):
                continue
            indexed: list[tuple[int, str]] = []
            for fallback_idx, (col_key, col_meta) in enumerate(raw_cols.items()):
                if isinstance(col_meta, dict):
                    col_name = col_meta.get("name") if isinstance(col_meta.get("name"), str) else str(col_key)
                    col_idx = col_meta.get("index") if isinstance(col_meta.get("index"), int) else fallback_idx
                else:
                    col_name = str(col_key)
                    col_idx = fallback_idx
                indexed.append((col_idx, col_name))
            indexed.sort(key=lambda item: (item[0], item[1]))
            ordered_cols = [name for _, name in indexed]
            if not ordered_cols:
                continue

            node = nodes_by_id.get(uid)
            table_key: str | None = None
            if node is not None and node.relation is not None:
                table_key = _table_key_for_catalog(node.relation, dialect)
            else:
                meta = entry.get("metadata")
                if isinstance(meta, dict):
                    sc = meta.get("schema") if isinstance(meta.get("schema"), str) else None
                    nm = meta.get("name") if isinstance(meta.get("name"), str) else None
                    if sc and nm:
                        table_key = f"{sc}.{nm}"
            if table_key:
                catalog_schema[table_key] = CatalogTableSchema(
                    columns=ordered_cols,
                    complete=mark_complete,
                )
                covered_ids.add(uid)

    return (catalog_schema if catalog_schema else None), covered_ids


def _detect_declared_cycles(adj: dict[str, list[str]]) -> bool:
    """Detect whether the declared DAG contains any directed cycle (iterative 3-color DFS)."""
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    for start in sorted(adj):
        if state.get(start, 0) != 0:
            continue
        stack: list[tuple[str, int]] = [(start, 0)]
        state[start] = 1
        while stack:
            node, idx = stack[-1]
            neighbors = adj.get(node, [])
            if idx < len(neighbors):
                stack[-1] = (node, idx + 1)
                nxt = neighbors[idx]
                nxt_state = state.get(nxt, 0)
                if nxt_state == 1:
                    return True
                if nxt_state == 0:
                    state[nxt] = 1
                    stack.append((nxt, 0))
            else:
                state[node] = 2
                stack.pop()
    return False


def _cte_names_in_statement(stmt: exp.Expression) -> set[str]:
    names: set[str] = set()
    for cte in stmt.find_all(exp.CTE):
        alias = cte.alias
        if alias:
            names.add(alias.lower())
    return names


def _ephemeral_matches_cte(ephemeral_node: DbtNode, cte_names: set[str]) -> bool:
    candidates: set[str] = set()
    if ephemeral_node.name:
        candidates.add(f"__dbt__cte__{ephemeral_node.name.lower()}")
        candidates.add(ephemeral_node.name.lower())
    if ephemeral_node.alias:
        candidates.add(f"__dbt__cte__{ephemeral_node.alias.lower()}")
        candidates.add(ephemeral_node.alias.lower())
    return bool(candidates & cte_names)


# --------------------------------------------------------------------------------------
# Core Public API: analyze_dbt_project, diff_dbt_snapshots, impact_dbt_project
# --------------------------------------------------------------------------------------


def _compute_snapshot_id(payload: dict[str, Any]) -> str:
    core = {
        "contract_version": payload["contract_version"],
        "project_id": payload["project_id"],
        "revision": payload["revision"],
        "target_id": payload["target_id"],
        "dialect": payload["dialect"],
        "identifier_policy": payload["identifier_policy"],
        "artifacts": [
            {
                "artifact_type": a["artifact_type"],
                "present": a["present"],
                "schema_uri": a["schema_uri"],
                "sha256": a["sha256"],
                "invocation_id": a["invocation_id"],
                "generated_at": a["generated_at"],
            }
            for a in payload["artifacts"]
        ],
        "nodes": payload["nodes"],
        "edges": payload["edges"],
        "observed": payload["observed"],
        "completeness": payload["completeness"],
        "unsupported_resource_counts": payload["unsupported_resource_counts"],
    }
    return "sha256:" + _sha256_canonical(core)


def _compute_evidence_id(payload: dict[str, Any], snapshot_id: str) -> str:
    ev_core = {
        "contract_version": payload["contract_version"],
        "adapter_version": payload["adapter_version"],
        "ir_version": payload["ir_version"],
        "engine_version": payload["engine_version"],
        "dialect": payload["dialect"],
        "identifier_policy": payload["identifier_policy"],
        "snapshot_id": snapshot_id,
        "artifact_digests": {a["artifact_type"]: a["sha256"] for a in payload["artifacts"]},
        "completeness_overall": payload["completeness"]["overall"],
        "diagnostic_codes": sorted(d["code"] for d in payload["diagnostics"]),
    }
    return "sha256:" + _sha256_canonical(ev_core)


def analyze_dbt_project(
    request: DbtProjectAnalysisRequest,
    *,
    limits: DbtBundleLimits | None = None,
    execution_limits: ExecutionLimits | None = None,
    enabled: bool | None = None,
) -> DbtProjectSnapshot:
    """Analyze a pinned offline dbt artifact bundle and return a canonical ``v1`` snapshot."""
    _require_dbt_adapter_enabled(enabled)
    active_limits = limits or DbtBundleLimits.for_profile("private")
    deadline = time.monotonic() + active_limits.max_time_seconds

    sources_specified = sum(
        1 for src in (request.bundle_dir, request.bundle_archive, request.artifacts) if src is not None
    )
    if sources_specified != 1:
        raise DbtAdapterError("INVALID_REQUEST")

    if request.bundle_dir is not None:
        raw_blobs = _read_bundle_directory(request.bundle_dir, request.artifact_paths, active_limits, deadline)
    elif request.bundle_archive is not None:
        raw_blobs = _read_bundle_archive(request.bundle_archive, request.artifact_paths, active_limits, deadline)
    else:
        assert request.artifacts is not None
        raw_blobs = _read_inline_artifacts(request.artifacts, active_limits, deadline)

    if "manifest" not in raw_blobs:
        raise DbtAdapterError("MANIFEST_REQUIRED")

    parsed_artifacts: dict[str, dict[str, Any]] = {}
    provenance_by_type: dict[str, DbtArtifactProvenance] = {}

    for artifact_type in ("catalog", "manifest", "run_results", "sources"):
        _check_deadline(deadline)
        if artifact_type not in raw_blobs:
            provenance_by_type[artifact_type] = DbtArtifactProvenance(
                artifact_type=artifact_type,  # type: ignore[arg-type]
                present=False,
            )
            continue
        blob = raw_blobs[artifact_type]
        parsed = _parse_strict_json(blob, active_limits, deadline)
        prov = _validate_artifact_schema(artifact_type, parsed, blob)  # type: ignore[arg-type]
        parsed_artifacts[artifact_type] = parsed
        provenance_by_type[artifact_type] = prov

    # Bundle consistency checks across project_id, target_id, and dialect/adapter_type.
    manifest = parsed_artifacts["manifest"]
    manifest_prov = provenance_by_type["manifest"]
    manifest_meta = manifest.get("metadata") if isinstance(manifest.get("metadata"), dict) else {}

    if manifest_prov.project_id is not None and manifest_prov.project_id != request.project_id:
        raise DbtAdapterError("PROJECT_ID_MISMATCH")

    seen_projects: set[str] = {request.project_id}
    if manifest_prov.project_id is not None:
        seen_projects.add(manifest_prov.project_id)
    for art_type, prov in provenance_by_type.items():
        if not prov.present or art_type == "manifest":
            continue
        if prov.project_id is not None and prov.project_id not in seen_projects:
            raise DbtAdapterError("MIXED_PROJECT_BUNDLE")

    for art_type, prov in provenance_by_type.items():
        if not prov.present:
            continue
        if prov.target_id is not None and prov.target_id != request.target_id:
            raise DbtAdapterError("MIXED_TARGET_BUNDLE")

    normalized_dialect = normalize_dialect(request.dialect)
    effective_id_policy = (
        identifier_policy(normalized_dialect) if normalized_dialect is not None else "unsupported-dialect"
    )

    manifest_adapter_raw = manifest_meta.get("adapter_type")
    if isinstance(manifest_adapter_raw, str) and manifest_adapter_raw.strip():
        adapter_norm = normalize_dialect(manifest_adapter_raw)
        if (
            normalized_dialect is not None
            and adapter_norm is not None
            and adapter_norm != normalized_dialect
        ):
            raise DbtAdapterError("DIALECT_MISMATCH")

    diagnostics: list[DbtDiagnostic] = []
    capability_gaps: list[str] = []

    if normalized_dialect is None:
        diagnostics.append(
            DbtDiagnostic(
                code="UNSUPPORTED_DIALECT",
                severity="INCONCLUSIVE",
                message="requested SQL dialect is outside the supported v1 dialect set",
                scope_id=None,
            )
        )
        capability_gaps.append("DIALECT_UNSUPPORTED")

    # Optional artifact capability gaps.
    catalog_present = provenance_by_type["catalog"].present
    run_results_present = provenance_by_type["run_results"].present
    sources_present = provenance_by_type["sources"].present

    if not catalog_present:
        capability_gaps.append("CATALOG_ABSENT")
        diagnostics.append(
            DbtDiagnostic(
                code="CATALOG_ABSENT",
                severity="INCONCLUSIVE",
                message="catalog.json is absent; authoritative column completeness cannot be established",
                scope_id=None,
            )
        )
    if not run_results_present:
        capability_gaps.append("RUN_RESULTS_ABSENT")
        diagnostics.append(
            DbtDiagnostic(
                code="RUN_RESULTS_ABSENT",
                severity="INFO",
                message="run_results.json is absent; observation-only execution status is unavailable",
                scope_id=None,
            )
        )
    if not sources_present:
        capability_gaps.append("SOURCES_ABSENT")
        diagnostics.append(
            DbtDiagnostic(
                code="SOURCES_ABSENT",
                severity="INFO",
                message="sources.json is absent; observation-only source freshness is unavailable",
                scope_id=None,
            )
        )

    # Catalog invocation provenance & staleness check.
    catalog_freshness: Literal["ABSENT", "SAME_INVOCATION", "DIFFERENT_INVOCATION", "STALE", "UNKNOWN"] = "ABSENT"
    requires_caller_acceptance = False
    if catalog_present:
        cat_prov = provenance_by_type["catalog"]
        man_dt = _parse_iso_utc(manifest_prov.generated_at)
        cat_dt = _parse_iso_utc(cat_prov.generated_at)
        is_stale = False
        if man_dt is not None and cat_dt is not None:
            age_seconds = (man_dt - cat_dt).total_seconds()
            if age_seconds > request.max_catalog_age_seconds:
                is_stale = True
        if is_stale:
            catalog_freshness = "STALE"
            requires_caller_acceptance = True
            diagnostics.append(
                DbtDiagnostic(
                    code="CATALOG_STALE",
                    severity="INCONCLUSIVE",
                    message="catalog.json generated_at predates manifest.json beyond the freshness ceiling",
                    scope_id="catalog",
                )
            )
        elif (
            manifest_prov.invocation_id is not None
            and cat_prov.invocation_id is not None
            and manifest_prov.invocation_id == cat_prov.invocation_id
        ):
            catalog_freshness = "SAME_INVOCATION"
        elif manifest_prov.invocation_id is not None or cat_prov.invocation_id is not None:
            catalog_freshness = "DIFFERENT_INVOCATION"
            requires_caller_acceptance = True
            diagnostics.append(
                DbtDiagnostic(
                    code="CATALOG_DIFFERENT_INVOCATION",
                    severity="INFO",
                    message="catalog.json comes from a different invocation than manifest.json",
                    scope_id="catalog",
                )
            )
        else:
            catalog_freshness = "UNKNOWN"
            requires_caller_acceptance = True

    total_ignored_additive = sum(p.ignored_additive_fields for p in provenance_by_type.values())
    if total_ignored_additive > 0:
        diagnostics.append(
            DbtDiagnostic(
                code="ADDITIVE_FIELDS_IGNORED",
                severity="INFO",
                message=f"ignored {total_ignored_additive} additive unknown field(s) across artifact envelopes",
                scope_id=None,
            )
        )

    # ------------------------------------------------------------------
    # Typed Node Mapping & Declared DAG Extraction
    # ------------------------------------------------------------------
    manifest_quoting = manifest_meta.get("quoting") if isinstance(manifest_meta.get("quoting"), dict) else None
    raw_parent_map = manifest.get("parent_map") if isinstance(manifest.get("parent_map"), dict) else {}

    raw_resources: dict[str, dict[str, Any]] = {}
    resource_sections = (
        "nodes",
        "sources",
        "exposures",
        "metrics",
        "semantic_models",
        "saved_queries",
        "unit_tests",
    )
    for section in resource_sections:
        sec_obj = manifest.get(section)
        if not isinstance(sec_obj, dict):
            continue
        for uid, entry in sec_obj.items():
            if not isinstance(uid, str) or not isinstance(entry, dict):
                continue
            raw_resources[uid] = entry

    if len(raw_resources) > active_limits.max_nodes:
        raise DbtAdapterError("NODE_LIMIT_EXCEEDED")

    nodes: list[DbtNode] = []
    nodes_by_id: dict[str, DbtNode] = {}
    unsupported_counts: dict[str, int] = {}
    raw_sql_by_id: dict[str, str | None] = {}
    has_raw_code_by_id: dict[str, bool] = {}

    for uid in sorted(raw_resources):
        _check_deadline(deadline)
        entry = raw_resources[uid]
        raw_rtype = entry.get("resource_type")
        sanitized_rtype = _sanitize_token(raw_rtype, fallback="unknown")
        is_supported = sanitized_rtype in SUPPORTED_RESOURCE_TYPES

        # Declared dependencies from node.depends_on.nodes merged with parent_map.
        deps: set[str] = set()
        dep_block = entry.get("depends_on")
        if isinstance(dep_block, dict) and isinstance(dep_block.get("nodes"), list):
            for d in dep_block["nodes"]:
                if isinstance(d, str) and d.strip():
                    deps.add(d.strip())
        pm_entries = raw_parent_map.get(uid)
        if isinstance(pm_entries, list):
            for d in pm_entries:
                if isinstance(d, str) and d.strip():
                    deps.add(d.strip())
        sorted_deps = sorted(deps)

        if not is_supported:
            unsupported_counts[sanitized_rtype] = unsupported_counts.get(sanitized_rtype, 0) + 1
            node = DbtNode(
                unique_id=uid,
                resource_type="UNSUPPORTED_RESOURCE",
                original_resource_type=sanitized_rtype,
                supported=False,
                name=entry.get("name") if isinstance(entry.get("name"), str) else None,
                alias=None,
                version=None,
                latest_version=None,
                materialization=None,
                relation=None,
                depends_on=sorted_deps,
                source_location=_sanitize_source_location(entry.get("original_file_path")),
                compiled_sql_sha256=None,
                ephemeral_resolution="NOT_APPLICABLE",
            )
            nodes.append(node)
            nodes_by_id[uid] = node
            continue

        cfg = entry.get("config") if isinstance(entry.get("config"), dict) else {}
        mat = cfg.get("materialized") if isinstance(cfg.get("materialized"), str) else None
        name = entry.get("name") if isinstance(entry.get("name"), str) else None
        alias = entry.get("alias") if isinstance(entry.get("alias"), str) else (
            cfg.get("alias") if isinstance(cfg.get("alias"), str) else None
        )
        version = entry.get("version") if isinstance(entry.get("version"), (int, str)) else None
        latest_version = entry.get("latest_version") if isinstance(entry.get("latest_version"), (int, str)) else None

        relation: DbtRelationIdentity | None = None
        if sanitized_rtype in {"source", "model", "seed", "snapshot"}:
            db_val = entry.get("database") if isinstance(entry.get("database"), str) else (
                request.target_mapping.database if request.target_mapping else None
            )
            sc_val = entry.get("schema") if isinstance(entry.get("schema"), str) else (
                request.target_mapping.schema_name if request.target_mapping else None
            )
            if sanitized_rtype == "source":
                id_val = entry.get("identifier") if isinstance(entry.get("identifier"), str) else name
            else:
                # For models (including incremental and versioned), alias is the physical relation identifier.
                id_val = alias or name
            quoting = _extract_quoting(entry, request.target_mapping, manifest_quoting)
            relation = _build_relation_identity(
                database=db_val,
                schema_name=sc_val,
                identifier=id_val,
                quoting=quoting,
                dialect=request.dialect,
            )

        compiled_code = entry.get("compiled_code")
        if not isinstance(compiled_code, str) or not compiled_code.strip():
            compiled_code = None
        raw_code = entry.get("raw_code")
        has_raw_code_by_id[uid] = isinstance(raw_code, str) and bool(raw_code.strip())
        raw_sql_by_id[uid] = compiled_code

        ephem_status: Literal["NOT_APPLICABLE", "EPHEMERAL_NODE", "RESOLVED_VIA_CTE", "INCONCLUSIVE"] = (
            "EPHEMERAL_NODE" if (sanitized_rtype == "model" and mat == "ephemeral") else "NOT_APPLICABLE"
        )

        node = DbtNode(
            unique_id=uid,
            resource_type=sanitized_rtype,  # type: ignore[arg-type]
            original_resource_type=sanitized_rtype,
            supported=True,
            name=name,
            alias=alias,
            version=version,
            latest_version=latest_version,
            materialization=mat,
            relation=relation,
            depends_on=sorted_deps,
            source_location=_sanitize_source_location(entry.get("original_file_path")),
            compiled_sql_sha256=_sha256_bytes(compiled_code.encode("utf-8")) if compiled_code is not None else None,
            ephemeral_resolution=ephem_status,
        )
        nodes.append(node)
        nodes_by_id[uid] = node

    if unsupported_counts:
        for rtype, count in sorted(unsupported_counts.items()):
            diagnostics.append(
                DbtDiagnostic(
                    code="UNSUPPORTED_RESOURCE_TYPE",
                    severity="INFO",
                    message=f"preserved {count} unsupported resource(s) of type '{rtype}' without coercion",
                    scope_id=rtype,
                )
            )

    # Build declared edges strictly from manifest depends_on / parent_map.
    declared_edges: list[DbtDeclaredEdge] = []
    declared_adj: dict[str, list[str]] = {}
    for node in nodes:
        for dep_id in node.depends_on:
            declared_edges.append(
                DbtDeclaredEdge(
                    namespace="declared",
                    from_node=dep_id,
                    to_node=node.unique_id,
                    relation="DIRECT",
                    reason="MANIFEST_DEPENDS_ON",
                )
            )
            declared_adj.setdefault(dep_id, []).append(node.unique_id)
            if len(declared_edges) > active_limits.max_edges:
                raise DbtAdapterError("EDGE_LIMIT_EXCEEDED")

    declared_edges.sort(key=lambda e: (e.from_node, e.to_node, e.relation))
    for k in declared_adj:
        declared_adj[k].sort()

    has_declared_cycle = _detect_declared_cycles(declared_adj)
    if has_declared_cycle:
        diagnostics.append(
            DbtDiagnostic(
                code="DECLARED_DAG_CYCLE_DETECTED",
                severity="INCONCLUSIVE",
                message="cycle detected in manifest declared dependency graph",
                scope_id=None,
            )
        )

    # ------------------------------------------------------------------
    # Relation Identity Index & Catalog Schema for Inferred Column Lineage
    # ------------------------------------------------------------------
    exec_limits = execution_limits or ExecutionLimits.for_profile(active_limits.profile)
    dialect_ctx = request.target_mapping.dialect_context if request.target_mapping else None
    default_schema = request.target_mapping.schema_name if request.target_mapping else None

    folded_two_part_to_nodes: dict[str, list[DbtNode]] = {}
    two_part_to_nodes: dict[str, list[DbtNode]] = {}
    three_part_candidates: dict[str, list[DbtNode]] = {}
    known_databases: set[str] = set()
    eff_d = normalized_dialect or "postgres"
    if request.target_mapping and request.target_mapping.database:
        known_databases.add(
            _fold_single_identifier(
                request.target_mapping.database,
                was_quoted=request.target_mapping.quoting.database,
                dialect=eff_d,
                context=dialect_ctx,
                table_part=True,
            )
        )

    for node in nodes:
        if node.relation is None or node.materialization == "ephemeral":
            continue
        two_keys, three_keys = _node_relation_lookup_keys(
            node.relation, request.dialect, dialect_context=dialect_ctx,
        )
        if node.relation.database:
            known_databases.add(
                _fold_single_identifier(
                    node.relation.database,
                    was_quoted=node.relation.quoting.database,
                    dialect=eff_d,
                    context=dialect_ctx,
                    table_part=True,
                )
            )
        if two_keys:
            folded_two_part_to_nodes.setdefault(two_keys[0], []).append(node)
        for tk in two_keys:
            two_part_to_nodes.setdefault(tk, []).append(node)
        for thk in three_keys:
            three_part_candidates.setdefault(thk, []).append(node)

    three_part_to_node: dict[str, DbtNode] = {
        k: v[0] for k, v in three_part_candidates.items() if len(v) == 1
    }

    colliding_two_parts = {
        k
        for k, v in folded_two_part_to_nodes.items()
        if len({n.relation.database for n in v if n.relation is not None}) > 1
    }

    catalog_complete_for_parser = (
        catalog_present
        and request.completeness_declaration == "complete"
        and catalog_freshness != "STALE"
    )
    catalog_schema, catalog_covered_ids = _build_catalog_from_artifact(
        parsed_artifacts.get("catalog"),
        nodes_by_id,
        dialect=request.dialect,
        mark_complete=catalog_complete_for_parser,
    )

    # ------------------------------------------------------------------
    # Inferred Column Lineage (compiled_code ONLY, reusing existing parser/binding)
    # ------------------------------------------------------------------
    inferred_edges: list[DbtInferredEdge] = []
    scope_completeness: list[DbtScopeCompleteness] = []

    ephemeral_uids: list[str] = []

    for idx, node in enumerate(nodes):
        _check_deadline(deadline)
        if not node.supported:
            scope_completeness.append(
                DbtScopeCompleteness(
                    scope_id=node.unique_id,
                    level="unknown",
                    reason="UNSUPPORTED_RESOURCE_TYPE",
                )
            )
            continue

        if node.resource_type in {"source", "seed"}:
            if catalog_present and node.unique_id in catalog_covered_ids and catalog_complete_for_parser:
                level: Literal["complete", "partial", "inconclusive", "unknown"] = "complete"
                reason = None
            elif catalog_present and node.unique_id in catalog_covered_ids:
                level = "partial"
                reason = "CATALOG_NOT_COMPLETE"
            elif catalog_present:
                level = "partial"
                reason = "CATALOG_ENTRY_MISSING"
            else:
                level = "unknown"
                reason = "CATALOG_ABSENT"
            scope_completeness.append(
                DbtScopeCompleteness(scope_id=node.unique_id, level=level, reason=reason)
            )
            continue

        if node.resource_type in {"test", "exposure"}:
            scope_completeness.append(
                DbtScopeCompleteness(
                    scope_id=node.unique_id,
                    level="complete",
                    reason="DECLARED_ONLY_RESOURCE",
                )
            )
            continue

        # Model or snapshot
        if node.materialization == "ephemeral":
            ephemeral_uids.append(node.unique_id)
            continue

        compiled_sql = raw_sql_by_id.get(node.unique_id)
        target_rel_name = node.relation.qualified_name if node.relation else None

        def _record_unknown_node(reason_code: str, diag_msg: str) -> None:
            inferred_edges.append(
                DbtInferredEdge(
                    namespace="inferred",
                    from_node=None,
                    from_relation=None,
                    from_column=None,
                    to_node=node.unique_id,
                    to_relation=target_rel_name,
                    to_column="*",
                    relation="UNKNOWN",
                    detail=None,
                    reason=reason_code,
                    masking_applied=False,
                )
            )
            diagnostics.append(
                DbtDiagnostic(
                    code=reason_code,
                    severity="INCONCLUSIVE",
                    message=diag_msg,
                    scope_id=node.unique_id,
                )
            )
            scope_completeness.append(
                DbtScopeCompleteness(
                    scope_id=node.unique_id,
                    level="inconclusive",
                    reason=reason_code,
                )
            )

        if normalized_dialect is None:
            _record_unknown_node(
                "UNSUPPORTED_DIALECT",
                "column lineage skipped because requested SQL dialect is unsupported",
            )
            continue

        if compiled_sql is None:
            if has_raw_code_by_id.get(node.unique_id):
                _record_unknown_node(
                    "COMPILED_CODE_MISSING",
                    "compiled_code is absent; raw_code/Jinja is never executed or parsed as SQL",
                )
            else:
                _record_unknown_node(
                    "COMPILED_CODE_MISSING",
                    "compiled_code is absent for SQL-bearing node",
                )
            continue

        if _has_unresolved_jinja(compiled_sql):
            _record_unknown_node(
                "UNRESOLVED_JINJA_IN_COMPILED_CODE",
                "compiled_code contains unresolved template or Jinja markers",
            )
            continue

        bounds_violation = check_preparse_bounds(compiled_sql, None, exec_limits)
        if bounds_violation is not None:
            _record_unknown_node(bounds_violation[0], bounds_violation[1])
            continue

        # Parse compiled SQL structurally to check ephemeral CTEs, 3-part refs, and SELECT wrapping.
        sg_dialect = to_sqlglot_dialect(normalized_dialect)
        try:
            parsed_stmts = [s for s in sqlglot.parse(compiled_sql, dialect=sg_dialect) if s is not None]
        except (ParseError, TokenError, SqlglotError):
            _record_unknown_node(
                "COMPILED_SQL_PARSE_ERROR",
                "compiled_code could not be parsed statically under the selected dialect",
            )
            continue

        if len(parsed_stmts) != 1:
            _record_unknown_node(
                "COMPILED_SQL_UNSUPPORTED_SHAPE",
                "compiled_code must contain exactly one SQL statement for deterministic lineage",
            )
            continue

        stmt = parsed_stmts[0]

        # Ephemeral dependency check: verify every declared ephemeral parent appears as a CTE.
        ephemeral_parents = [
            nodes_by_id[dep]
            for dep in node.depends_on
            if dep in nodes_by_id and nodes_by_id[dep].materialization == "ephemeral"
        ]
        if ephemeral_parents:
            ctes = _cte_names_in_statement(stmt)
            unresolved_ephem = [ep for ep in ephemeral_parents if not _ephemeral_matches_cte(ep, ctes)]
            if unresolved_ephem:
                nodes[idx] = node.model_copy(update={"ephemeral_resolution": "INCONCLUSIVE"})
                nodes_by_id[node.unique_id] = nodes[idx]
                _record_unknown_node(
                    "EPHEMERAL_CTE_UNRESOLVED",
                    "declared ephemeral dependency does not have a provable compiled CTE shape",
                )
                continue

        projected_stmt, two_to_three, proj_err = _strip_single_db_catalog_for_parser(
            stmt,
            dialect=normalized_dialect,
            known_databases=known_databases,
            colliding_two_parts=colliding_two_parts,
            dialect_context=dialect_ctx,
        )
        if proj_err is not None:
            _record_unknown_node(
                proj_err,
                "relation identity could not be projected unambiguously across databases",
            )
            continue

        # Wrap SELECT / WITH / UNION query with target relation so existing parse_column_lineage runs.
        if isinstance(projected_stmt, (exp.Select, exp.Union, exp.Subquery)) or (
            hasattr(exp, "SetOperation") and isinstance(projected_stmt, exp.SetOperation)
        ):
            if node.relation is None or not node.relation.identifier:
                _record_unknown_node(
                    "TARGET_RELATION_MISSING",
                    "node lacks target relation identity required for column lineage",
                )
                continue
            target_for_sql = _table_key_for_catalog(node.relation, normalized_dialect)
            if not target_for_sql:
                _record_unknown_node(
                    "TARGET_RELATION_MISSING",
                    "node lacks target relation identity required for column lineage",
                )
                continue
            wrapped_sql = f"CREATE VIEW {target_for_sql} AS {projected_stmt.sql(dialect=sg_dialect)}"
        else:
            wrapped_sql = projected_stmt.sql(dialect=sg_dialect)

        if node.relation and node.relation.schema_name:
            sc_fmt = _format_part(node.relation.schema_name, node.relation.quoting.schema_quoted, normalized_dialect)
            if normalized_dialect == "tsql" and node.relation.database:
                db_fmt = _format_part(node.relation.database, node.relation.quoting.database, normalized_dialect)
                node_default_schema: str | None = f"{db_fmt}.{sc_fmt}"
            else:
                node_default_schema = sc_fmt
        else:
            node_default_schema = default_schema

        parse_resp = parse_column_lineage(
            ParseColumnRequest(
                dialect=normalized_dialect,
                sql=wrapped_sql,
                defaultSchema=node_default_schema,
                catalogSchema=catalog_schema,
                dialectContext=dialect_ctx,
            ),
            limits=exec_limits,
        )
        binding_resp = build_binding_report(
            BindingReportRequest(
                dialect=normalized_dialect,
                sql=wrapped_sql,
                defaultSchema=node_default_schema,
                catalogSchema=catalog_schema,
                dialectContext=dialect_ctx,
            ),
            limits=exec_limits,
        )

        # Resolve extracted edges back to dbt node identities & exact qualified relations.
        node_edges_added = 0
        for stmt_lineage in parse_resp.statements:
            for edge in stmt_lineage.edges:
                src_key = edge.sourceTable
                resolved_from_node: DbtNode | None = None
                resolved_from_rel: str = src_key

                if src_key in three_part_to_node:
                    resolved_from_node = three_part_to_node[src_key]
                elif src_key in two_to_three and two_to_three[src_key] in three_part_to_node:
                    resolved_from_node = three_part_to_node[two_to_three[src_key]]
                elif src_key in two_part_to_nodes and len(two_part_to_nodes[src_key]) == 1:
                    resolved_from_node = two_part_to_nodes[src_key][0]

                if resolved_from_node is not None and resolved_from_node.relation is not None:
                    resolved_from_rel = resolved_from_node.relation.qualified_name or src_key
                elif src_key in two_to_three:
                    resolved_from_rel = two_to_three[src_key]

                rel_type: Literal["DIRECT", "INDIRECT"] = edge.dependencyType
                reason_val = None if rel_type == "DIRECT" else f"INDIRECT_{edge.relation}"
                inferred_edges.append(
                    DbtInferredEdge(
                        namespace="inferred",
                        from_node=resolved_from_node.unique_id if resolved_from_node else None,
                        from_relation=resolved_from_rel,
                        from_column=edge.sourceColumn,
                        to_node=node.unique_id,
                        to_relation=target_rel_name or edge.targetTable,
                        to_column=edge.targetColumn,
                        relation=rel_type,
                        detail=edge.relation,
                        reason=reason_val,
                        masking_applied=edge.maskingApplied,
                    )
                )
                node_edges_added += 1
                if len(declared_edges) + len(inferred_edges) > active_limits.max_edges:
                    raise DbtAdapterError("EDGE_LIMIT_EXCEEDED")

        # Determine node-level completeness from parser & binding outcomes.
        unresolved_refs = [
            ref for ref in binding_resp.references if ref.state != "BOUND"
        ]
        if parse_resp.status != "OK":
            first_code = parse_resp.diagnostics[0].code if parse_resp.diagnostics else "LINEAGE_INCONCLUSIVE"
            if ephemeral_parents:
                nodes[idx] = node.model_copy(update={"ephemeral_resolution": "INCONCLUSIVE"})
                nodes_by_id[node.unique_id] = nodes[idx]
            _record_unknown_node(
                first_code,
                "compiled SQL column lineage is inconclusive under available catalog evidence",
            )
        else:
            if ephemeral_parents:
                nodes[idx] = node.model_copy(update={"ephemeral_resolution": "RESOLVED_VIA_CTE"})
                nodes_by_id[node.unique_id] = nodes[idx]
            if not catalog_present:
                scope_completeness.append(
                    DbtScopeCompleteness(
                        scope_id=node.unique_id,
                        level="partial",
                        reason="CATALOG_ABSENT",
                    )
                )
            elif unresolved_refs or binding_resp.status != "OK":
                reason_c = unresolved_refs[0].state if unresolved_refs else "BINDING_INCONCLUSIVE"
                diagnostics.append(
                    DbtDiagnostic(
                        code=reason_c,
                        severity="INCONCLUSIVE",
                        message="one or more compiled SQL column references are not authoritatively bound",
                        scope_id=node.unique_id,
                    )
                )
                scope_completeness.append(
                    DbtScopeCompleteness(
                        scope_id=node.unique_id,
                        level="partial",
                        reason=reason_c,
                    )
                )
            elif not catalog_complete_for_parser:
                scope_completeness.append(
                    DbtScopeCompleteness(
                        scope_id=node.unique_id,
                        level="partial",
                        reason="CATALOG_NOT_COMPLETE",
                    )
                )
            elif node_edges_added == 0:
                scope_completeness.append(
                    DbtScopeCompleteness(
                        scope_id=node.unique_id,
                        level="partial",
                        reason="NO_COLUMN_EDGES_EXTRACTED",
                    )
                )
            else:
                scope_completeness.append(
                    DbtScopeCompleteness(
                        scope_id=node.unique_id,
                        level="complete",
                        reason=None,
                    )
                )

    # ------------------------------------------------------------------
    # Observation-Only Execution & Freshness Block (NEVER Lineage!)
    # ------------------------------------------------------------------
    observed_runs: dict[str, DbtObservedRunResult] = {}
    if run_results_present:
        rr = parsed_artifacts["run_results"]
        results_list = rr.get("results")
        if isinstance(results_list, list):
            for item in results_list:
                if not isinstance(item, dict):
                    continue
                uid = item.get("unique_id")
                if not isinstance(uid, str) or not uid.strip():
                    continue
                exec_time = item.get("execution_time")
                safe_time = (
                    round(float(exec_time), 6)
                    if isinstance(exec_time, (int, float)) and not isinstance(exec_time, bool) and math.isfinite(exec_time)
                    else None
                )
                observed_runs[uid.strip()] = DbtObservedRunResult(
                    status=_sanitize_status(item.get("status")),
                    execution_time_seconds=safe_time,
                    observation_only=True,
                )

    observed_freshness: dict[str, DbtObservedSourceFreshness] = {}
    if sources_present:
        sr = parsed_artifacts["sources"]
        results_list = sr.get("results")
        if isinstance(results_list, list):
            for item in results_list:
                if not isinstance(item, dict):
                    continue
                uid = item.get("unique_id")
                if not isinstance(uid, str) or not uid.strip():
                    continue
                max_loaded = item.get("max_loaded_at") if isinstance(item.get("max_loaded_at"), str) else None
                snapshotted = item.get("snapshotted_at") if isinstance(item.get("snapshotted_at"), str) else None
                observed_freshness[uid.strip()] = DbtObservedSourceFreshness(
                    status=_sanitize_status(item.get("status")),
                    max_loaded_at=max_loaded,
                    snapshotted_at=snapshotted,
                    observation_only=True,
                )

    observed_block = DbtObservedBlock(
        observation_only=True,
        disclaimer=_OBSERVED_DISCLAIMER,
        run_results=dict(sorted(observed_runs.items())),
        source_freshness=dict(sorted(observed_freshness.items())),
    )

    # ------------------------------------------------------------------
    # Canonical Ordering, Overall Completeness, Protected Gate & Evidence ID
    # ------------------------------------------------------------------
    inferred_edges.sort(
        key=lambda e: (
            e.to_node,
            e.to_column,
            e.from_relation or "",
            e.from_column or "",
            e.relation,
            e.detail or "",
            e.reason or "",
            e.masking_applied,
        )
    )
    scope_by_id = {s.scope_id: s for s in scope_completeness}
    pending_ephemeral = list(ephemeral_uids)
    while pending_ephemeral:
        progressed = False
        next_pending: list[str] = []
        for ephem_uid in pending_ephemeral:
            consumers = [n for n in nodes if n.supported and ephem_uid in n.depends_on]
            if not consumers:
                sc_obj = DbtScopeCompleteness(
                    scope_id=ephem_uid,
                    level="partial",
                    reason="EPHEMERAL_NO_CONSUMERS",
                )
                scope_completeness.append(sc_obj)
                scope_by_id[ephem_uid] = sc_obj
                progressed = True
                continue
            if any(c.unique_id not in scope_by_id for c in consumers):
                next_pending.append(ephem_uid)
                continue
            consumer_scopes = [scope_by_id[c.unique_id] for c in consumers]
            if any(
                sc.level == "inconclusive" or c.ephemeral_resolution == "INCONCLUSIVE"
                for c, sc in zip(consumers, consumer_scopes)
            ):
                sc_obj = DbtScopeCompleteness(
                    scope_id=ephem_uid,
                    level="inconclusive",
                    reason="EPHEMERAL_CONSUMER_INCONCLUSIVE",
                )
            elif all(sc.level == "complete" for sc in consumer_scopes) and all(
                c.ephemeral_resolution == "RESOLVED_VIA_CTE"
                for c in consumers
                if c.resource_type in {"model", "snapshot"} and c.materialization != "ephemeral"
            ):
                sc_obj = DbtScopeCompleteness(
                    scope_id=ephem_uid,
                    level="complete",
                    reason="EPHEMERAL_RESOLVED_AT_CONSUMERS",
                )
            else:
                sc_obj = DbtScopeCompleteness(
                    scope_id=ephem_uid,
                    level="partial",
                    reason="EPHEMERAL_RESOLVED_AT_CONSUMERS",
                )
            scope_completeness.append(sc_obj)
            scope_by_id[ephem_uid] = sc_obj
            progressed = True
        if not progressed:
            for ephem_uid in next_pending:
                sc_obj = DbtScopeCompleteness(
                    scope_id=ephem_uid,
                    level="inconclusive",
                    reason="EPHEMERAL_CONSUMER_INCONCLUSIVE",
                )
                scope_completeness.append(sc_obj)
                scope_by_id[ephem_uid] = sc_obj
            break
        pending_ephemeral = next_pending

    scope_completeness.sort(key=lambda s: s.scope_id)
    capability_gaps = sorted(set(capability_gaps))

    levels = {s.level for s in scope_completeness}
    if normalized_dialect is None or "inconclusive" in levels or has_declared_cycle:
        overall_completeness: Literal["complete", "partial", "inconclusive", "unknown"] = "inconclusive"
    elif not catalog_present:
        overall_completeness = "unknown"
    elif "unknown" in levels or "partial" in levels or request.completeness_declaration != "complete" or catalog_freshness == "STALE":
        overall_completeness = "partial"
    else:
        overall_completeness = "complete"

    protected_allowed = (
        overall_completeness == "complete"
        and catalog_present
        and not has_declared_cycle
        and (not requires_caller_acceptance or request.accept_stale_catalog)
    )

    if request.protected and requires_caller_acceptance and not request.accept_stale_catalog:
        diagnostics.append(
            DbtDiagnostic(
                code="PROTECTED_DECISION_BLOCKED_STALE_ARTIFACT",
                severity="INCONCLUSIVE",
                message="protected decision blocked because catalog provenance requires explicit caller acceptance",
                scope_id="catalog",
            )
        )

    diagnostics.sort(key=lambda d: (d.code, d.severity, d.scope_id or "", d.message))

    has_inconclusive_diag = any(d.severity == "INCONCLUSIVE" for d in diagnostics)
    if request.protected and not protected_allowed:
        status: Literal["OK", "INCONCLUSIVE", "ERROR"] = "INCONCLUSIVE"
    elif overall_completeness == "inconclusive" or has_inconclusive_diag:
        status = "INCONCLUSIVE"
    else:
        status = "OK"

    ordered_artifacts = [provenance_by_type[k] for k in ("catalog", "manifest", "run_results", "sources")]
    completeness_obj = DbtCompleteness(
        overall=overall_completeness,
        declared_catalog_completeness=request.completeness_declaration,
        catalog_present=catalog_present,
        catalog_freshness=catalog_freshness,
        requires_caller_acceptance=requires_caller_acceptance,
        capability_gaps=capability_gaps,
        scopes=scope_completeness,
    )
    edges_obj = DbtEdges(declared=declared_edges, inferred=inferred_edges)

    temp_payload: dict[str, Any] = {
        "contract_version": DBT_ANALYSIS_CONTRACT_VERSION,
        "operation": "analyze",
        "status": status,
        "artifacts": [a.model_dump(mode="json") for a in ordered_artifacts],
        "project_id": request.project_id,
        "revision": request.revision,
        "target_id": request.target_id,
        "dialect": normalized_dialect or request.dialect.strip().lower(),
        "identifier_policy": effective_id_policy,
        "nodes": [n.model_dump(mode="json", by_alias=True) for n in nodes],
        "edges": edges_obj.model_dump(mode="json"),
        "observed": observed_block.model_dump(mode="json"),
        "completeness": completeness_obj.model_dump(mode="json"),
        "diagnostics": [d.model_dump(mode="json") for d in diagnostics],
        "adapter_version": DBT_ADAPTER_VERSION,
        "ir_version": DBT_IR_VERSION,
        "engine_version": DBT_ENGINE_VERSION,
        "unsupported_resource_counts": dict(sorted(unsupported_counts.items())),
    }

    snapshot_id = _compute_snapshot_id(temp_payload)
    evidence_id = _compute_evidence_id(temp_payload, snapshot_id)

    return DbtProjectSnapshot(
        contract_version=DBT_ANALYSIS_CONTRACT_VERSION,
        operation="analyze",
        status=status,
        snapshot_id=snapshot_id,
        artifacts=ordered_artifacts,
        project_id=request.project_id,
        revision=request.revision,
        target_id=request.target_id,
        dialect=normalized_dialect or request.dialect.strip().lower(),
        identifier_policy=effective_id_policy,
        nodes=nodes,
        edges=edges_obj,
        observed=observed_block,
        completeness=completeness_obj,
        diagnostics=diagnostics,
        evidence_id=evidence_id,
        adapter_version=DBT_ADAPTER_VERSION,
        ir_version=DBT_IR_VERSION,
        engine_version=DBT_ENGINE_VERSION,
        protected_decision_allowed=protected_allowed,
        unsupported_resource_counts=dict(sorted(unsupported_counts.items())),
        ignored_additive_field_count=total_ignored_additive,
    )


def verify_dbt_evidence(
    snapshot: DbtProjectSnapshot | dict[str, Any],
    *,
    enabled: bool | None = None,
) -> DbtEvidenceVerification:
    """Re-verify snapshot and evidence digests; report version bumps as UNVERIFIABLE (never PASS)."""
    _require_dbt_adapter_enabled(enabled)
    try:
        snap = snapshot if isinstance(snapshot, DbtProjectSnapshot) else DbtProjectSnapshot.model_validate(snapshot)
    except Exception:
        raise DbtAdapterError("INVALID_SNAPSHOT") from None

    dumped = snap.model_dump(mode="json", by_alias=True)
    expected_snap_id = _compute_snapshot_id(dumped)
    expected_ev_id = _compute_evidence_id(dumped, expected_snap_id)

    reasons: list[str] = []
    if snap.adapter_version != DBT_ADAPTER_VERSION:
        reasons.append("ADAPTER_VERSION_MISMATCH")
    if snap.ir_version != DBT_IR_VERSION:
        reasons.append("IR_VERSION_MISMATCH")
    if snap.engine_version != DBT_ENGINE_VERSION:
        reasons.append("ENGINE_VERSION_MISMATCH")

    if reasons:
        return DbtEvidenceVerification(
            status="UNVERIFIABLE",
            snapshot_id=snap.snapshot_id,
            evidence_id=snap.evidence_id,
            expected_snapshot_id=expected_snap_id,
            expected_evidence_id=expected_ev_id,
            reason_codes=reasons,
        )

    if snap.snapshot_id != expected_snap_id:
        reasons.append("SNAPSHOT_ID_MISMATCH")
    if snap.evidence_id != expected_ev_id:
        reasons.append("EVIDENCE_ID_MISMATCH")

    if reasons:
        return DbtEvidenceVerification(
            status="REJECTED",
            snapshot_id=snap.snapshot_id,
            evidence_id=snap.evidence_id,
            expected_snapshot_id=expected_snap_id,
            expected_evidence_id=expected_ev_id,
            reason_codes=reasons,
        )

    return DbtEvidenceVerification(
        status="VERIFIED",
        snapshot_id=snap.snapshot_id,
        evidence_id=snap.evidence_id,
        expected_snapshot_id=expected_snap_id,
        expected_evidence_id=expected_ev_id,
        reason_codes=[],
    )


def _coerce_verified_snapshot(snapshot: DbtProjectSnapshot | dict[str, Any]) -> DbtProjectSnapshot:
    try:
        snap = snapshot if isinstance(snapshot, DbtProjectSnapshot) else DbtProjectSnapshot.model_validate(snapshot)
    except Exception:
        raise DbtAdapterError("INVALID_SNAPSHOT") from None
    verification = verify_dbt_evidence(snap)
    if verification.status != "VERIFIED":
        raise DbtAdapterError("INVALID_SNAPSHOT")
    return snap


def diff_dbt_snapshots(
    base_snapshot: DbtProjectSnapshot | dict[str, Any],
    head_snapshot: DbtProjectSnapshot | dict[str, Any],
    *,
    protected: bool = False,
    limits: DbtBundleLimits | None = None,
    enabled: bool | None = None,
) -> DbtSnapshotDiff:
    """Compare two immutable canonical ``dbt-project-analysis/v1`` snapshots."""
    _require_dbt_adapter_enabled(enabled)
    active_limits = limits or DbtBundleLimits.for_profile("private")
    deadline = time.monotonic() + active_limits.max_time_seconds

    base = _coerce_verified_snapshot(base_snapshot)
    head = _coerce_verified_snapshot(head_snapshot)

    base_nodes = {n.unique_id: n for n in base.nodes}
    head_nodes = {n.unique_id: n for n in head.nodes}

    nodes_added = sorted(head_nodes.keys() - base_nodes.keys())
    nodes_removed = sorted(base_nodes.keys() - head_nodes.keys())

    nodes_changed: list[DbtChangedNode] = []
    tracked_fields = (
        "resource_type",
        "alias",
        "version",
        "latest_version",
        "materialization",
        "relation",
        "depends_on",
        "compiled_sql_sha256",
        "ephemeral_resolution",
    )
    for uid in sorted(base_nodes.keys() & head_nodes.keys()):
        b_dump = base_nodes[uid].model_dump(mode="json", by_alias=True)
        h_dump = head_nodes[uid].model_dump(mode="json", by_alias=True)
        changed = [f for f in tracked_fields if b_dump[f] != h_dump[f]]
        if changed:
            nodes_changed.append(DbtChangedNode(unique_id=uid, changed_fields=changed))

    base_decl = {(e.from_node, e.to_node, e.relation): e for e in base.edges.declared}
    head_decl = {(e.from_node, e.to_node, e.relation): e for e in head.edges.declared}
    declared_added = [head_decl[k] for k in sorted(head_decl.keys() - base_decl.keys())]
    declared_removed = [base_decl[k] for k in sorted(base_decl.keys() - head_decl.keys())]

    def _inf_identity(e: DbtInferredEdge) -> tuple[str, str, str, str]:
        return (e.from_relation or "", e.from_column or "", e.to_node, e.to_column)

    base_inf = {_inf_identity(e): e for e in base.edges.inferred}
    head_inf = {_inf_identity(e): e for e in head.edges.inferred}

    inferred_added = [head_inf[k] for k in sorted(head_inf.keys() - base_inf.keys())]
    inferred_removed = [base_inf[k] for k in sorted(base_inf.keys() - head_inf.keys())]
    inferred_changed: list[DbtChangedInferredEdge] = []
    for k in sorted(base_inf.keys() & head_inf.keys()):
        be, he = base_inf[k], head_inf[k]
        if (be.from_node, be.relation, be.detail, be.reason, be.masking_applied) != (
            he.from_node,
            he.relation,
            he.detail,
            he.reason,
            he.masking_applied,
        ):
            inferred_changed.append(
                DbtChangedInferredEdge(
                    from_relation=he.from_relation,
                    from_column=he.from_column,
                    to_node=he.to_node,
                    to_column=he.to_column,
                    base_relation=be.relation,
                    head_relation=he.relation,
                    base_detail=be.detail,
                    head_detail=he.detail,
                )
            )

    # Bounded BFS downstream impact in head snapshot from changed/added/removed nodes.
    head_adj: dict[str, list[str]] = {}
    for edge in head.edges.declared:
        head_adj.setdefault(edge.from_node, []).append(edge.to_node)
    for k in head_adj:
        head_adj[k].sort()

    changed_seeds = sorted(set(nodes_added) | set(nodes_removed) | {c.unique_id for c in nodes_changed})
    downstream_models: set[str] = set()
    downstream_tests: set[str] = set()
    downstream_exposures: set[str] = set()
    downstream_paths: list[DbtDownstreamPath] = []
    diagnostics: list[DbtDiagnostic] = []
    truncated = False
    approx_bytes = 0

    for seed in changed_seeds:
        if truncated:
            break
        queue: deque[tuple[str, list[str]]] = deque([(seed, [seed])])
        visited: set[str] = {seed}
        while queue:
            if time.monotonic() > deadline:
                truncated = True
                diagnostics.append(
                    DbtDiagnostic(
                        code="DIFF_TIME_LIMIT_EXCEEDED",
                        severity="INCONCLUSIVE",
                        message="downstream diff traversal truncated at time ceiling",
                        scope_id=seed,
                    )
                )
                break
            curr, path = queue.popleft()
            hops = len(path) - 1
            if hops >= active_limits.max_traversal_hops:
                if head_adj.get(curr):
                    truncated = True
                    diagnostics.append(
                        DbtDiagnostic(
                            code="DIFF_HOP_LIMIT_EXCEEDED",
                            severity="INCONCLUSIVE",
                            message="downstream diff traversal truncated at hop ceiling",
                            scope_id=seed,
                        )
                    )
                continue
            for nxt in head_adj.get(curr, []):
                if nxt in visited:
                    continue
                if len(downstream_paths) >= active_limits.max_traversal_nodes:
                    truncated = True
                    diagnostics.append(
                        DbtDiagnostic(
                            code="DIFF_NODE_LIMIT_EXCEEDED",
                            severity="INCONCLUSIVE",
                            message="downstream diff traversal truncated at node ceiling",
                            scope_id=seed,
                        )
                    )
                    break
                visited.add(nxt)
                new_path = [*path, nxt]
                nxt_node = head_nodes.get(nxt)
                rtype = nxt_node.resource_type if nxt_node else "unknown"
                if rtype == "model":
                    downstream_models.add(nxt)
                elif rtype == "test":
                    downstream_tests.add(nxt)
                elif rtype == "exposure":
                    downstream_exposures.add(nxt)
                entry = DbtDownstreamPath(
                    start_node=seed,
                    target_node=nxt,
                    target_resource_type=rtype,
                    path=new_path,
                    hops=len(new_path) - 1,
                )
                approx_bytes += len(_canonical_json(entry.model_dump(mode="json")).encode("utf-8"))
                if approx_bytes > active_limits.max_traversal_bytes:
                    truncated = True
                    diagnostics.append(
                        DbtDiagnostic(
                            code="DIFF_BYTE_LIMIT_EXCEEDED",
                            severity="INCONCLUSIVE",
                            message="downstream diff traversal truncated at byte ceiling",
                            scope_id=seed,
                        )
                    )
                    break
                downstream_paths.append(entry)
                queue.append((nxt, new_path))
            if truncated:
                break

    downstream_paths.sort(key=lambda p: (p.start_node, p.hops, p.target_node, p.path))

    # Collect explicit unknown coverage from both snapshots.
    unknown_coverage: set[str] = set()
    for label, snap in (("base", base), ("head", head)):
        for scope in snap.completeness.scopes:
            if scope.level in {"inconclusive", "unknown"}:
                unknown_coverage.add(f"{label}:{scope.scope_id}:{scope.reason or scope.level}")
        for edge in snap.edges.inferred:
            if edge.relation == "UNKNOWN":
                unknown_coverage.add(f"{label}:{edge.to_node}:{edge.reason or 'UNKNOWN'}")
        for gap in snap.completeness.capability_gaps:
            if gap in {"CATALOG_ABSENT", "DIALECT_UNSUPPORTED"}:
                unknown_coverage.add(f"{label}:gap:{gap}")

    sorted_unknowns = sorted(unknown_coverage)
    incomplete = (
        bool(sorted_unknowns)
        or truncated
        or not base.protected_decision_allowed
        or not head.protected_decision_allowed
    )

    if protected and incomplete:
        decision: Literal["PASS", "BLOCK", "INCONCLUSIVE"] = "BLOCK"
        status: Literal["OK", "INCONCLUSIVE", "ERROR"] = "INCONCLUSIVE"
        diagnostics.append(
            DbtDiagnostic(
                code="PROTECTED_DIFF_BLOCKED",
                severity="INCONCLUSIVE",
                message="protected snapshot diff failed closed due to incomplete evidence, unknowns, or truncation",
                scope_id=None,
            )
        )
    elif incomplete:
        decision = "INCONCLUSIVE"
        status = "INCONCLUSIVE"
    else:
        decision = "PASS"
        status = "OK"

    diagnostics.sort(key=lambda d: (d.code, d.severity, d.scope_id or "", d.message))
    base_digests = {a.artifact_type: a.sha256 for a in base.artifacts}
    head_digests = {a.artifact_type: a.sha256 for a in head.artifacts}

    diff_core = {
        "contract_version": DBT_ANALYSIS_CONTRACT_VERSION,
        "base_snapshot_id": base.snapshot_id,
        "head_snapshot_id": head.snapshot_id,
        "nodes_added": nodes_added,
        "nodes_removed": nodes_removed,
        "nodes_changed": [c.model_dump(mode="json") for c in nodes_changed],
        "declared_edges_added": [e.model_dump(mode="json") for e in declared_added],
        "declared_edges_removed": [e.model_dump(mode="json") for e in declared_removed],
        "inferred_edges_added": [e.model_dump(mode="json") for e in inferred_added],
        "inferred_edges_removed": [e.model_dump(mode="json") for e in inferred_removed],
        "inferred_edges_changed": [e.model_dump(mode="json") for e in inferred_changed],
        "downstream_paths": [p.model_dump(mode="json") for p in downstream_paths],
        "unknown_coverage": sorted_unknowns,
        "truncated": truncated,
        "protected_decision": decision,
    }
    diff_digest = "sha256:" + _sha256_canonical(diff_core)

    return DbtSnapshotDiff(
        status=status,
        protected_decision=decision,
        base_snapshot_id=base.snapshot_id,
        head_snapshot_id=head.snapshot_id,
        base_evidence_id=base.evidence_id,
        head_evidence_id=head.evidence_id,
        base_artifact_digests=base_digests,
        head_artifact_digests=head_digests,
        nodes_added=nodes_added,
        nodes_removed=nodes_removed,
        nodes_changed=nodes_changed,
        declared_edges_added=declared_added,
        declared_edges_removed=declared_removed,
        inferred_edges_added=inferred_added,
        inferred_edges_removed=inferred_removed,
        inferred_edges_changed=inferred_changed,
        downstream_models=sorted(downstream_models),
        downstream_tests=sorted(downstream_tests),
        downstream_exposures=sorted(downstream_exposures),
        downstream_paths=downstream_paths,
        unknown_coverage=sorted_unknowns,
        truncated=truncated,
        diagnostics=diagnostics,
        diff_digest=diff_digest,
    )


def impact_dbt_project(
    snapshot: DbtProjectSnapshot | dict[str, Any],
    *,
    node_id: str,
    column: str | None = None,
    direction: Literal["forward", "backward", "both"] = "forward",
    limits: DbtBundleLimits | None = None,
    enabled: bool | None = None,
) -> DbtImpactResult:
    """Bounded, cycle-safe forward/backward impact over declared DAG + separately labeled inferred view."""
    _require_dbt_adapter_enabled(enabled)
    if direction not in {"forward", "backward", "both"}:
        raise DbtAdapterError("INVALID_REQUEST")
    if not isinstance(node_id, str) or not node_id.strip():
        raise DbtAdapterError("INVALID_REQUEST")

    active_limits = limits or DbtBundleLimits.for_profile("private")
    deadline = time.monotonic() + active_limits.max_time_seconds
    snap = _coerce_verified_snapshot(snapshot)

    nodes_by_id = {n.unique_id: n for n in snap.nodes}
    scopes_by_id = {s.scope_id: s for s in snap.completeness.scopes}
    diagnostics: list[DbtDiagnostic] = []
    unknown_impact: set[str] = set()
    truncated = False
    approx_bytes = 0

    if node_id not in nodes_by_id:
        diagnostics.append(
            DbtDiagnostic(
                code="TARGET_NODE_UNKNOWN",
                severity="INCONCLUSIVE",
                message="requested node_id is not present in the snapshot",
                scope_id=None,
            )
        )
        unknown_impact.add("TARGET_NODE_UNKNOWN")
        core = {
            "snapshot_id": snap.snapshot_id,
            "target_node_id": node_id,
            "target_column": column,
            "direction": direction,
            "coverage": "UNKNOWN",
        }
        return DbtImpactResult(
            status="INCONCLUSIVE",
            snapshot_id=snap.snapshot_id,
            evidence_id=snap.evidence_id,
            target_node_id=node_id,
            target_column=column,
            direction=direction,
            coverage="UNKNOWN",
            truncated=False,
            declared_impact=[],
            inferred_impact=[],
            unknown_impact=sorted(unknown_impact),
            diagnostics=diagnostics,
            impact_digest="sha256:" + _sha256_canonical(core),
        )

    fwd_decl: dict[str, list[str]] = {}
    bwd_decl: dict[str, list[str]] = {}
    for edge in snap.edges.declared:
        fwd_decl.setdefault(edge.from_node, []).append(edge.to_node)
        bwd_decl.setdefault(edge.to_node, []).append(edge.from_node)
    for adj in (fwd_decl, bwd_decl):
        for k in adj:
            adj[k].sort()

    directions: list[Literal["forward", "backward"]] = (
        ["forward", "backward"] if direction == "both" else [direction]
    )

    declared_impact: list[DbtImpactEntry] = []
    reached_nodes: set[str] = {node_id}

    def _traverse_declared(dir_name: Literal["forward", "backward"]) -> None:
        nonlocal truncated, approx_bytes
        adj = fwd_decl if dir_name == "forward" else bwd_decl
        queue: deque[tuple[str, list[str]]] = deque([(node_id, [node_id])])
        visited: set[str] = {node_id}
        cycle_noted = False

        while queue:
            if time.monotonic() > deadline:
                truncated = True
                diagnostics.append(
                    DbtDiagnostic(
                        code="IMPACT_TIME_LIMIT_EXCEEDED",
                        severity="INCONCLUSIVE",
                        message="impact traversal truncated at wall-clock time ceiling",
                        scope_id=node_id,
                    )
                )
                return
            curr, path = queue.popleft()
            hops = len(path) - 1
            if hops >= active_limits.max_traversal_hops:
                if adj.get(curr):
                    truncated = True
                    diagnostics.append(
                        DbtDiagnostic(
                            code="IMPACT_HOP_LIMIT_EXCEEDED",
                            severity="INCONCLUSIVE",
                            message="impact traversal truncated at hop ceiling",
                            scope_id=node_id,
                        )
                    )
                continue
            for nxt in adj.get(curr, []):
                if nxt in path and not cycle_noted:
                    cycle_noted = True
                    diagnostics.append(
                        DbtDiagnostic(
                            code="CYCLE_ENCOUNTERED",
                            severity="INFO",
                            message="cycle encountered during bounded impact traversal; revisited node skipped",
                            scope_id=nxt,
                        )
                    )
                if nxt in visited:
                    continue
                if len(declared_impact) >= active_limits.max_traversal_nodes:
                    truncated = True
                    diagnostics.append(
                        DbtDiagnostic(
                            code="IMPACT_NODE_LIMIT_EXCEEDED",
                            severity="INCONCLUSIVE",
                            message="impact traversal truncated at node ceiling",
                            scope_id=node_id,
                        )
                    )
                    return
                visited.add(nxt)
                reached_nodes.add(nxt)
                new_path = [*path, nxt]
                nxt_node = nodes_by_id.get(nxt)
                entry = DbtImpactEntry(
                    node_id=nxt,
                    resource_type=nxt_node.resource_type if nxt_node else "unknown",
                    direction=dir_name,
                    hops=len(new_path) - 1,
                    path=new_path,
                )
                approx_bytes += len(_canonical_json(entry.model_dump(mode="json")).encode("utf-8"))
                if approx_bytes > active_limits.max_traversal_bytes:
                    truncated = True
                    diagnostics.append(
                        DbtDiagnostic(
                            code="IMPACT_BYTE_LIMIT_EXCEEDED",
                            severity="INCONCLUSIVE",
                            message="impact traversal truncated at serialized byte ceiling",
                            scope_id=node_id,
                        )
                    )
                    return
                declared_impact.append(entry)
                queue.append((nxt, new_path))

    for d in directions:
        if not truncated:
            _traverse_declared(d)

    # Separately labeled inferred column impact traversal (cycle-safe, bounded).
    inferred_impact: list[DbtInferredImpactEntry] = []
    fwd_inf: dict[tuple[str, str | None], list[DbtInferredEdge]] = {}
    bwd_inf: dict[tuple[str, str | None], list[DbtInferredEdge]] = {}
    for edge in snap.edges.inferred:
        if edge.from_node is not None:
            fwd_inf.setdefault((edge.from_node, edge.from_column), []).append(edge)
            fwd_inf.setdefault((edge.from_node, None), []).append(edge)
        bwd_inf.setdefault((edge.to_node, edge.to_column), []).append(edge)
        bwd_inf.setdefault((edge.to_node, None), []).append(edge)

    def _traverse_inferred(dir_name: Literal["forward", "backward"]) -> None:
        nonlocal truncated, approx_bytes
        start_key: tuple[str, str | None] = (node_id, column)
        queue: deque[tuple[str, str | None, int]] = deque([(start_key[0], start_key[1], 0)])
        visited_keys: set[tuple[str, str | None]] = {start_key}
        seen_edges: set[tuple[str, str, str, str, str, str]] = set()

        while queue:
            if time.monotonic() > deadline:
                truncated = True
                diagnostics.append(
                    DbtDiagnostic(
                        code="IMPACT_TIME_LIMIT_EXCEEDED",
                        severity="INCONCLUSIVE",
                        message="inferred impact traversal truncated at wall-clock time ceiling",
                        scope_id=node_id,
                    )
                )
                return
            curr_node, curr_col, hops = queue.popleft()
            edges_here = (
                fwd_inf.get((curr_node, curr_col), [])
                if dir_name == "forward"
                else bwd_inf.get((curr_node, curr_col), [])
            )
            if hops >= active_limits.max_traversal_hops:
                if edges_here:
                    truncated = True
                    diagnostics.append(
                        DbtDiagnostic(
                            code="IMPACT_HOP_LIMIT_EXCEEDED",
                            severity="INCONCLUSIVE",
                            message="inferred impact traversal truncated at hop ceiling",
                            scope_id=node_id,
                        )
                    )
                continue
            for edge in edges_here:
                sig = (
                    dir_name,
                    edge.from_node or "",
                    edge.from_column or "",
                    edge.to_node,
                    edge.to_column,
                    edge.relation,
                )
                if sig in seen_edges:
                    continue
                seen_edges.add(sig)
                if len(inferred_impact) >= active_limits.max_traversal_nodes:
                    truncated = True
                    diagnostics.append(
                        DbtDiagnostic(
                            code="IMPACT_NODE_LIMIT_EXCEEDED",
                            severity="INCONCLUSIVE",
                            message="inferred impact traversal truncated at node ceiling",
                            scope_id=node_id,
                        )
                    )
                    return
                entry = DbtInferredImpactEntry(
                    direction=dir_name,
                    hops=hops + 1,
                    from_node=edge.from_node,
                    from_relation=edge.from_relation,
                    from_column=edge.from_column,
                    to_node=edge.to_node,
                    to_relation=edge.to_relation,
                    to_column=edge.to_column,
                    relation=edge.relation,
                    detail=edge.detail,
                    reason=edge.reason,
                )
                approx_bytes += len(_canonical_json(entry.model_dump(mode="json")).encode("utf-8"))
                if approx_bytes > active_limits.max_traversal_bytes:
                    truncated = True
                    diagnostics.append(
                        DbtDiagnostic(
                            code="IMPACT_BYTE_LIMIT_EXCEEDED",
                            severity="INCONCLUSIVE",
                            message="inferred impact traversal truncated at serialized byte ceiling",
                            scope_id=node_id,
                        )
                    )
                    return
                inferred_impact.append(entry)
                if edge.relation == "UNKNOWN":
                    unknown_impact.add(f"{edge.to_node}:{edge.reason or 'UNKNOWN'}")
                nxt_key = (
                    (edge.to_node, edge.to_column)
                    if dir_name == "forward"
                    else (edge.from_node, edge.from_column)
                )
                if nxt_key[0] is not None and nxt_key not in visited_keys:
                    visited_keys.add(nxt_key)
                    queue.append((nxt_key[0], nxt_key[1], hops + 1))

    for d in directions:
        if not truncated:
            _traverse_inferred(d)

    # Record explicit unknown coverage for any reached node whose scope is incomplete/unknown
    # or which carries an UNKNOWN inferred edge (never assume no impact!).
    for uid in sorted(reached_nodes):
        sc = scopes_by_id.get(uid)
        if sc is not None and sc.level in {"inconclusive", "unknown"}:
            unknown_impact.add(f"{uid}:{sc.reason or sc.level}")
    for edge in snap.edges.inferred:
        if edge.relation == "UNKNOWN" and edge.to_node in reached_nodes:
            unknown_impact.add(f"{edge.to_node}:{edge.reason or 'UNKNOWN'}")

    declared_impact.sort(key=lambda e: (e.direction, e.hops, e.node_id, e.path))
    inferred_impact.sort(
        key=lambda e: (
            e.direction,
            e.hops,
            e.to_node,
            e.to_column,
            e.from_relation or "",
            e.from_column or "",
            e.relation,
        )
    )
    diagnostics.sort(key=lambda d: (d.code, d.severity, d.scope_id or "", d.message))
    sorted_unknowns = sorted(unknown_impact)

    if truncated:
        coverage: Literal["COMPLETE", "PARTIAL", "TRUNCATED", "UNKNOWN"] = "TRUNCATED"
        status: Literal["OK", "INCONCLUSIVE", "ERROR"] = "INCONCLUSIVE"
    elif sorted_unknowns:
        coverage = "PARTIAL"
        status = "INCONCLUSIVE"
    elif snap.completeness.overall != "complete":
        coverage = "PARTIAL"
        status = "INCONCLUSIVE"
    else:
        coverage = "COMPLETE"
        status = "OK"

    impact_core = {
        "contract_version": DBT_ANALYSIS_CONTRACT_VERSION,
        "snapshot_id": snap.snapshot_id,
        "target_node_id": node_id,
        "target_column": column,
        "direction": direction,
        "coverage": coverage,
        "truncated": truncated,
        "declared_impact": [e.model_dump(mode="json") for e in declared_impact],
        "inferred_impact": [e.model_dump(mode="json") for e in inferred_impact],
        "unknown_impact": sorted_unknowns,
    }
    impact_digest = "sha256:" + _sha256_canonical(impact_core)

    return DbtImpactResult(
        status=status,
        snapshot_id=snap.snapshot_id,
        evidence_id=snap.evidence_id,
        target_node_id=node_id,
        target_column=column,
        direction=direction,
        coverage=coverage,
        truncated=truncated,
        declared_impact=declared_impact,
        inferred_impact=inferred_impact,
        unknown_impact=sorted_unknowns,
        diagnostics=diagnostics,
        impact_digest=impact_digest,
    )


def describe_dbt_adapter_contract() -> dict[str, Any]:
    """Return versioned discovery metadata for the offline dbt project adapter."""
    return {
        "contractVersion": DBT_ANALYSIS_CONTRACT_VERSION,
        "adapterVersion": DBT_ADAPTER_VERSION,
        "irVersion": DBT_IR_VERSION,
        "engineVersion": DBT_ENGINE_VERSION,
        "supportedArtifactSchemas": {
            kind: {str(ver): uri for ver, uri in sorted(versions.items())}
            for kind, versions in sorted(SUPPORTED_ARTIFACT_SCHEMAS.items())
        },
        "supportedResourceTypes": sorted(SUPPORTED_RESOURCE_TYPES),
        "supportedDialects": list(SUPPORTED_DIALECTS),
        "hardCeilings": dict(sorted(DBT_HARD_CEILINGS.items())),
        "enabled": is_dbt_adapter_enabled(),
        "disabledCode": "DBT_ADAPTER_DISABLED",
        "execution": "disabled",
        "jinjaRendering": "disabled",
        "network": "disabled",
    }
