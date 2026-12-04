"""Opt-in, read-only RobotDataOps artifact lineage projection and impact adapter.

Contract version: ``robot-artifact-lineage/v1``.

Architectural boundaries (constitution C1-C10):

* Completely decoupled from core SQL AST parsing (``parser.py``, ``grounding.py``,
  ``policy.py``, ``backends/*`` are never imported or modified).
* Read-only projection over integrity-verified immutable graph snapshots. Never
  mutates DataOps provenance, never executes SQL, never connects to a live
  database or SQLite file, and never makes network calls.
* Opt-in via :attr:`RobotArtifactLineageConfig.enable_robot_adapter` (default
  ``False``). When disabled or when an external DataOps registry is requested
  but unavailable, returns ``BLOCKED`` while SQL-only LineageKit stays unaffected.
* Never fabricates missing graph edges or causal claims. Every result carries
  ``causalProofClaimed = False`` and
  ``provenanceNote = "declared provenance only; not proof of training effect"``.
* Enforces project/rights-scope isolation with zero leakage of unauthorized
  node IDs, project IDs, evidence refs, or hashes in results or diagnostics.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal, Mapping, Sequence, get_args

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

ROBOT_LINEAGE_CONTRACT_VERSION = "robot-artifact-lineage/v1"
ROBOT_LINEAGE_MAJOR_VERSION = 1
DEFAULT_SOURCE_ENGINE = "robot-dataops"
PROVENANCE_NON_CAUSAL_NOTE = "declared provenance only; not proof of training effect"

# Hard upper ceilings (operator configuration above these fails closed).
HARD_MAX_INPUT_BYTES = 16 * 1024 * 1024
HARD_MAX_HOPS = 100
HARD_MAX_NODES = 10_000
HARD_MAX_BYTES = 16 * 1024 * 1024
HARD_MAX_TIME_MS = 30_000
HARD_MAX_CACHE_ENTRIES = 128
HARD_CACHE_TTL_SECONDS = 86_400.0
DEFAULT_MAX_AGE_SECONDS = 900.0
FUTURE_SKEW_SECONDS = 60.0
HARD_MAX_JSON_DEPTH = 64

CANONICAL_DATAOPS_RELATIONS: tuple[str, ...] = (
    "GENERATED_BY",
    "OBSERVED_IN",
    "DERIVED_FROM",
    "QC_ASSESSED_BY",
    "INCLUDED_IN",
    "TRAINED_ON",
    "EVALUATED_BY",
    "MOTIVATED",
)

TYPED_EXTENSION_RELATIONS: tuple[str, ...] = (
    "USES_CALIBRATION",
    "USES_MODEL",
    "USES_SCENE",
    "USES_POLICY",
)

SUPPORTED_ROBOT_RELATIONS: tuple[str, ...] = (
    *CANONICAL_DATAOPS_RELATIONS,
    *TYPED_EXTENSION_RELATIONS,
)

# Explicit semantic dependency flow for each canonical and typed extension relation.
# Canonical DataOps edge orientation (from_ref -> to_ref) is ALWAYS preserved verbatim;
# this table defines which endpoint is upstream (ancestor) and which is downstream (descendant).
RELATION_FLOW_DIRECTION: dict[str, Literal["from_is_upstream", "to_is_upstream"]] = {
    "GENERATED_BY": "to_is_upstream",
    "OBSERVED_IN": "from_is_upstream",
    "DERIVED_FROM": "to_is_upstream",
    "QC_ASSESSED_BY": "from_is_upstream",
    "INCLUDED_IN": "from_is_upstream",
    "TRAINED_ON": "to_is_upstream",
    "EVALUATED_BY": "from_is_upstream",
    "MOTIVATED": "from_is_upstream",
    "USES_CALIBRATION": "to_is_upstream",
    "USES_MODEL": "to_is_upstream",
    "USES_SCENE": "to_is_upstream",
    "USES_POLICY": "to_is_upstream",
}

ArtifactKind = Literal[
    "Episode",
    "Stream",
    "DerivedArtifact",
    "TransformedArtifact",
    "QCAssessment",
    "DatasetRelease",
    "ModelArtifact",
    "Checkpoint",
    "EvaluationRun",
    "Change",
    "CalibrationVersion",
    "SceneAsset",
    "PolicyAsset",
    "SqlLineageRef",
]

ArtifactStatus = Literal["active", "deprecated", "revoked", "retracted", "unknown"]

EdgeRelation = Literal[
    "GENERATED_BY",
    "OBSERVED_IN",
    "DERIVED_FROM",
    "QC_ASSESSED_BY",
    "INCLUDED_IN",
    "TRAINED_ON",
    "EVALUATED_BY",
    "MOTIVATED",
    "USES_CALIBRATION",
    "USES_MODEL",
    "USES_SCENE",
    "USES_POLICY",
]

VerificationStatus = Literal["declared", "verified", "unknown"]
SnapshotStatus = Literal["active", "stale", "retracted", "superseded"]
FreshnessState = Literal["fresh", "stale", "retracted", "out_of_order", "unknown"]
ImpactDirection = Literal["ancestors", "descendants"]
ValidationStatus = Literal["OK", "PARTIAL", "INCONCLUSIVE", "BLOCKED"]
ImpactStatus = Literal["OK", "PARTIAL", "INCONCLUSIVE", "UNKNOWN", "BLOCKED"]
DiagnosticSeverity = Literal["INFO", "WARNING", "INCONCLUSIVE", "ERROR"]

ARTIFACT_KINDS: tuple[str, ...] = get_args(ArtifactKind)

_SCHEMA_VERSION_RE = re.compile(r"^robot-artifact-lineage/v([0-9]+)(?:\.([0-9]+))?$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}$")
_SAFE_EVIDENCE_REF_RE = re.compile(r"^(ev://|urn:|sha256:|dataops:)[A-Za-z0-9._:/@-]{1,248}$")
_FORBIDDEN_SCHEME_RE = re.compile(
    r"^(javascript|data|file|http|https|ftp|sqlite|postgres|postgresql|mysql|mssql|oracle|ldap|ssh):",
    re.IGNORECASE,
)

# Fixed sanitized diagnostic messages (never echo raw snapshot content or foreign identifiers).
_DIAGNOSTIC_TEXT: dict[str, str] = {
    "ADAPTER_DISABLED": "robot artifact lineage adapter is disabled",
    "EXTERNAL_SOURCE_UNAVAILABLE": "external RobotDataOps artifact lineage registry is unavailable",
    "INPUT_TOO_LARGE": "snapshot payload exceeds configured byte limit",
    "INVALID_UTF8": "snapshot payload is not valid UTF-8",
    "INVALID_JSON": "snapshot payload is not valid JSON",
    "INVALID_SNAPSHOT_SCHEMA": "snapshot payload failed schema validation",
    "UNSUPPORTED_SCHEMA_VERSION": "snapshot schema major version is not supported by robot-artifact-lineage/v1",
    "WRONG_SOURCE_ENGINE": "snapshot source engine is not an authorized RobotDataOps engine",
    "INPUT_DIGEST_MISMATCH": "snapshot input_digest does not match canonical SHA-256 of snapshot content",
    "INCONSISTENT_DUPLICATE_NODE": "snapshot contains duplicate node_id entries with conflicting payloads",
    "INCONSISTENT_DUPLICATE_EDGE": "snapshot contains duplicate edges with conflicting payloads",
    "SNAPSHOT_RETRACTED": "snapshot is marked retracted and cannot produce complete lineage",
    "SNAPSHOT_STALE": "snapshot is stale or superseded relative to freshness bounds",
    "SNAPSHOT_OUT_OF_ORDER": "snapshot watermark revision is out of order relative to expected minimum revision",
    "SNAPSHOT_FUTURE_TIMESTAMP": "snapshot captured_at timestamp exceeds future clock skew tolerance",
    "EVENT_OUT_OF_ORDER": "one or more edge events are out of order relative to snapshot watermark or capture time",
    "SNAPSHOT_ID_MISMATCH": "loaded snapshot_id does not match the snapshot_id requested by query",
    "SNAPSHOT_OMITTED_ITEMS": "snapshot reports omitted provenance items; coverage is partial",
    "UNVERIFIED_PROVENANCE_EDGE": "one or more provenance edges have unknown verification status",
    "DECLARED_PROVENANCE_PRESENT": "one or more provenance edges are declared-only and not independently verified",
    "MISSING_NODE_REFERENCE": "one or more edges reference a node absent from the snapshot",
    "RETRACTED_EVENT_PRESENT": "one or more retracted nodes or edges were encountered and excluded from active lineage",
    "SCOPE_ACCESS_REDACTED": "one or more nodes or edges were redacted due to project or rights scope restrictions",
    "ROOT_NOT_FOUND": "one or more requested root references were not found in the snapshot",
    "CYCLE_DETECTED": "directed cycle detected during traversal; cyclic branch terminated deterministically",
    "MAX_HOPS_EXCEEDED": "traversal truncated at configured max_hops ceiling",
    "MAX_NODES_EXCEEDED": "traversal truncated at configured max_nodes ceiling",
    "MAX_BYTES_EXCEEDED": "traversal truncated at configured max_bytes output ceiling",
    "MAX_TIME_EXCEEDED": "traversal truncated at configured max_time_ms ceiling",
    "QUERY_LIMIT_EXCEEDED": "impact query limits exceed adapter hard ceilings",
    "MISSING_CALIBRATION_EDGE": "no explicit USES_CALIBRATION edges found for calibration root; impact coverage is unknown",
    "PARTIAL_CALIBRATION_COVERAGE": "some in-scope episodes lack explicit USES_CALIBRATION edges; impact coverage is partial",
    "MISSING_REQUIRED_RELATION": "one or more required edge relations were absent in visible traversal",
}

_FROZEN = ConfigDict(extra="forbid", frozen=True)


def _validate_safe_identifier(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field_name} must be a non-empty string")
    if len(value) > 256:
        raise ValueError(f"{field_name} exceeds maximum length")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"{field_name} must not contain control characters")
    if value != value.strip():
        raise ValueError(f"{field_name} must not contain leading or trailing whitespace")
    if _FORBIDDEN_SCHEME_RE.match(value):
        raise ValueError(f"{field_name} uses a forbidden URI scheme")
    if not _SAFE_ID_RE.fullmatch(value):
        raise ValueError(f"{field_name} contains unsupported characters")
    return value


def _validate_safe_evidence_ref(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field_name} must be a non-empty string")
    if len(value) > 256:
        raise ValueError(f"{field_name} exceeds maximum length")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"{field_name} must not contain control characters")
    if _FORBIDDEN_SCHEME_RE.match(value):
        raise ValueError(f"{field_name} uses a forbidden URI scheme")
    if not _SAFE_EVIDENCE_REF_RE.fullmatch(value):
        raise ValueError(f"{field_name} must use an allowed opaque evidence scheme (ev://, urn:, sha256:, dataops:)")
    return value


def _validate_sha256(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise ValueError(f"{field_name} must be a lowercase 64-character SHA-256 hex digest")
    return value


def _parse_iso_timestamp(value: str, field_name: str) -> datetime:
    if not isinstance(value, str) or len(value) < 20 or len(value) > 64:
        raise ValueError(f"{field_name} must be an ISO-8601 timestamp with timezone")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as err:
        raise ValueError(f"{field_name} must be a valid ISO-8601 timestamp") from err
    if parsed.tzinfo is None:
        raise ValueError(f"{field_name} must include timezone offset")
    return parsed.astimezone(timezone.utc)


def parse_schema_major_version(schema_version: str) -> int | None:
    """Parse major version integer from ``robot-artifact-lineage/v<major>[.<minor>]``."""
    if not isinstance(schema_version, str):
        return None
    match = _SCHEMA_VERSION_RE.fullmatch(schema_version.strip())
    if match is None:
        return None
    return int(match.group(1))


class ArtifactNode(BaseModel):
    """Immutable RobotDataOps artifact node projected read-only by LineageKit."""

    model_config = _FROZEN

    project_id: str
    owner_system: str
    node_id: str
    kind: ArtifactKind
    version: str
    artifact_sha256: str
    evidence_ref: str
    rights_scope: str
    status: ArtifactStatus = "active"
    sql_lineage_evidence_ref: str | None = None

    @field_validator("project_id", "owner_system", "node_id", "version", "rights_scope")
    @classmethod
    def _check_safe_id(cls, value: str, info: Any) -> str:
        return _validate_safe_identifier(value, str(info.field_name))

    @field_validator("artifact_sha256")
    @classmethod
    def _check_sha(cls, value: str) -> str:
        return _validate_sha256(value, "artifact_sha256")

    @field_validator("evidence_ref")
    @classmethod
    def _check_evidence_ref(cls, value: str) -> str:
        return _validate_safe_evidence_ref(value, "evidence_ref")

    @field_validator("sql_lineage_evidence_ref")
    @classmethod
    def _check_optional_sql_ref(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_safe_evidence_ref(value, "sql_lineage_evidence_ref")


class ArtifactEdge(BaseModel):
    """Directed provenance edge preserving canonical DataOps orientation and evidence."""

    model_config = _FROZEN

    from_ref: str
    relation: EdgeRelation
    to_ref: str
    origin: str
    actor: str
    observed_at: str
    valid_from: str
    evidence_sha: str
    verification_status: VerificationStatus
    retracted: bool = False
    event_sequence: int | None = Field(default=None, ge=0)

    @field_validator("from_ref", "to_ref", "origin", "actor")
    @classmethod
    def _check_safe_id(cls, value: str, info: Any) -> str:
        return _validate_safe_identifier(value, str(info.field_name))

    @field_validator("observed_at", "valid_from")
    @classmethod
    def _check_timestamp(cls, value: str, info: Any) -> str:
        _parse_iso_timestamp(value, str(info.field_name))
        return value

    @field_validator("evidence_sha")
    @classmethod
    def _check_evidence_sha(cls, value: str) -> str:
        return _validate_sha256(value, "evidence_sha")


class AdapterDiagnostic(BaseModel):
    """Sanitized diagnostic item; never echoes sensitive foreign identifiers."""

    model_config = _FROZEN

    code: str
    severity: DiagnosticSeverity
    message: str

    @field_validator("code")
    @classmethod
    def _check_code(cls, value: str) -> str:
        if not re.fullmatch(r"^[A-Z0-9_]{1,128}$", value):
            raise ValueError("diagnostic code must match ^[A-Z0-9_]{1,128}$")
        return value

    @field_validator("message")
    @classmethod
    def _check_message(cls, value: str) -> str:
        if not value or len(value) > 512 or "\n" in value or "\r" in value:
            raise ValueError("diagnostic message must be a bounded single line")
        return value


class GraphSnapshot(BaseModel):
    """Authorized immutable RobotDataOps artifact lineage snapshot."""

    model_config = _FROZEN

    schema_version: str = ROBOT_LINEAGE_CONTRACT_VERSION
    source_engine: str = DEFAULT_SOURCE_ENGINE
    source_project: str
    snapshot_id: str
    watermark_revision: int = Field(ge=0)
    previous_watermark_revision: int | None = Field(default=None, ge=0)
    captured_at: str
    max_age_seconds: float = Field(default=DEFAULT_MAX_AGE_SECONDS, gt=0, le=HARD_CACHE_TTL_SECONDS)
    snapshot_status: SnapshotStatus = "active"
    input_digest: str
    nodes: tuple[ArtifactNode, ...] = Field(default_factory=tuple)
    edges: tuple[ArtifactEdge, ...] = Field(default_factory=tuple)
    omitted_count: int = Field(default=0, ge=0)
    unverified_count: int = Field(default=0, ge=0)
    missing_reference_diagnostics: tuple[AdapterDiagnostic, ...] = Field(default_factory=tuple)

    @field_validator("source_project", "snapshot_id", "source_engine")
    @classmethod
    def _check_safe_id(cls, value: str, info: Any) -> str:
        return _validate_safe_identifier(value, str(info.field_name))

    @field_validator("captured_at")
    @classmethod
    def _check_captured_at(cls, value: str) -> str:
        _parse_iso_timestamp(value, "captured_at")
        return value

    @field_validator("input_digest")
    @classmethod
    def _check_input_digest(cls, value: str) -> str:
        return _validate_sha256(value, "input_digest")


class ImpactQuery(BaseModel):
    """Bounded, scope-enforced upstream/downstream lineage impact query."""

    model_config = _FROZEN

    root_refs: tuple[str, ...] = Field(min_length=1, max_length=64)
    direction: ImpactDirection
    edge_allowlist: tuple[EdgeRelation, ...] | None = None
    required_relations: tuple[EdgeRelation, ...] = Field(default_factory=tuple)
    max_hops: int = Field(default=16, ge=1, le=HARD_MAX_HOPS)
    max_nodes: int = Field(default=1000, ge=1, le=HARD_MAX_NODES)
    max_bytes: int = Field(default=2 * 1024 * 1024, ge=1024, le=HARD_MAX_BYTES)
    max_time_ms: int = Field(default=2000, ge=1, le=HARD_MAX_TIME_MS)
    snapshot_id: str | None = None
    expected_min_revision: int | None = Field(default=None, ge=0)
    authorized_project_id: str
    allowed_rights_scopes: tuple[str, ...] = Field(default_factory=tuple)
    as_of: str | None = None

    @field_validator("root_refs")
    @classmethod
    def _check_roots(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(_validate_safe_identifier(v, "root_refs") for v in values)

    @field_validator("edge_allowlist")
    @classmethod
    def _check_allowlist(cls, values: tuple[EdgeRelation, ...] | None) -> tuple[EdgeRelation, ...] | None:
        if values is not None and len(values) == 0:
            raise ValueError("edge_allowlist must not be empty when specified")
        return values

    @field_validator("snapshot_id")
    @classmethod
    def _check_snapshot_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_safe_identifier(value, "snapshot_id")

    @field_validator("authorized_project_id")
    @classmethod
    def _check_project(cls, value: str) -> str:
        return _validate_safe_identifier(value, "authorized_project_id")

    @field_validator("allowed_rights_scopes")
    @classmethod
    def _check_rights(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(_validate_safe_identifier(v, "allowed_rights_scopes") for v in values)

    @field_validator("as_of")
    @classmethod
    def _check_as_of(cls, value: str | None) -> str | None:
        if value is None:
            return None
        _parse_iso_timestamp(value, "as_of")
        return value


class SnapshotFreshnessInfo(BaseModel):
    model_config = _FROZEN

    state: FreshnessState = "unknown"
    age_seconds: float | None = None
    max_age_seconds: float | None = None
    cached: bool = False
    cache_ttl_seconds: float | None = None
    cache_revision: int | None = None


class ImpactPathEdge(BaseModel):
    model_config = _FROZEN

    from_ref: str
    relation: EdgeRelation
    to_ref: str
    verification_status: VerificationStatus
    evidence_sha: str
    origin: str
    observed_at: str


class ImpactPath(BaseModel):
    model_config = _FROZEN

    root_ref: str
    terminal_ref: str
    hop_count: int = Field(ge=0)
    nodes: tuple[str, ...]
    edges: tuple[ImpactPathEdge, ...]
    truncated: bool = False


class UnknownEdgeRecord(BaseModel):
    model_config = _FROZEN

    reason: str
    relation: EdgeRelation | None = None
    scope: str
    note: str


class AffectedSummary(BaseModel):
    model_config = _FROZEN

    episodes: tuple[str, ...] = Field(default_factory=tuple)
    datasets: tuple[str, ...] = Field(default_factory=tuple)
    models: tuple[str, ...] = Field(default_factory=tuple)
    checkpoints: tuple[str, ...] = Field(default_factory=tuple)
    evaluations: tuple[str, ...] = Field(default_factory=tuple)
    changes: tuple[str, ...] = Field(default_factory=tuple)
    other: tuple[str, ...] = Field(default_factory=tuple)
    total_visible_nodes: int = Field(default=0, ge=0)


class SnapshotValidationResult(BaseModel):
    model_config = _FROZEN

    contractVersion: Literal["robot-artifact-lineage/v1"] = ROBOT_LINEAGE_CONTRACT_VERSION
    valid: bool
    status: ValidationStatus
    snapshot_id: str | None = None
    source_engine: str | None = None
    source_project: str | None = None
    watermark_revision: int | None = None
    captured_at: str | None = None
    source_snapshot_hash: str | None = None
    freshness: SnapshotFreshnessInfo = Field(default_factory=SnapshotFreshnessInfo)
    node_count: int = Field(default=0, ge=0)
    edge_count: int = Field(default=0, ge=0)
    verification_counts: dict[str, int] = Field(
        default_factory=lambda: {"verified": 0, "declared": 0, "unknown": 0}
    )
    diagnostics: tuple[AdapterDiagnostic, ...] = Field(default_factory=tuple)
    causalProofClaimed: Literal[False] = False
    provenanceNote: Literal["declared provenance only; not proof of training effect"] = (
        PROVENANCE_NON_CAUSAL_NOTE
    )


class ImpactResult(BaseModel):
    model_config = _FROZEN

    contractVersion: Literal["robot-artifact-lineage/v1"] = ROBOT_LINEAGE_CONTRACT_VERSION
    status: ImpactStatus
    snapshot_id: str | None = None
    source_snapshot_hash: str | None = None
    source_engine: str | None = None
    watermark_revision: int | None = None
    captured_at: str | None = None
    freshness: SnapshotFreshnessInfo = Field(default_factory=SnapshotFreshnessInfo)
    direction: ImpactDirection | None = None
    root_refs: tuple[str, ...] = Field(default_factory=tuple)
    paths: tuple[ImpactPath, ...] = Field(default_factory=tuple)
    affected_nodes: tuple[ArtifactNode, ...] = Field(default_factory=tuple)
    affected_by_kind: dict[str, list[str]] = Field(default_factory=dict)
    affected_summary: AffectedSummary = Field(default_factory=AffectedSummary)
    verification_counts: dict[str, int] = Field(
        default_factory=lambda: {"verified": 0, "declared": 0, "unknown": 0}
    )
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    unknown_edges: tuple[UnknownEdgeRecord, ...] = Field(default_factory=tuple)
    redacted_node_count: int = Field(default=0, ge=0)
    redacted_edge_count: int = Field(default=0, ge=0)
    truncated: bool = False
    truncation_reason: str | None = None
    cycle_detected: bool = False
    diagnostics: tuple[AdapterDiagnostic, ...] = Field(default_factory=tuple)
    causalProofClaimed: Literal[False] = False
    provenanceNote: Literal["declared provenance only; not proof of training effect"] = (
        PROVENANCE_NON_CAUSAL_NOTE
    )


@dataclass(frozen=True)
class RobotArtifactLineageConfig:
    """Opt-in plugin configuration with explicit absence behavior and hard ceilings."""

    enable_robot_adapter: bool = False
    external_source_available: bool = False
    enable_local_cache: bool = False
    cache_ttl_seconds: float = 300.0
    max_cache_entries: int = 16
    allowed_source_engines: tuple[str, ...] = (DEFAULT_SOURCE_ENGINE,)
    max_input_bytes: int = 4 * 1024 * 1024
    max_hops_ceiling: int = 64
    max_nodes_ceiling: int = 5_000
    max_bytes_ceiling: int = 8 * 1024 * 1024
    max_time_ms_ceiling: int = 10_000

    def __post_init__(self) -> None:
        if not isinstance(self.enable_robot_adapter, bool):
            raise ValueError("enable_robot_adapter must be a boolean")
        if not isinstance(self.external_source_available, bool):
            raise ValueError("external_source_available must be a boolean")
        if not isinstance(self.enable_local_cache, bool):
            raise ValueError("enable_local_cache must be a boolean")
        if not math.isfinite(self.cache_ttl_seconds) or not (0 < self.cache_ttl_seconds <= HARD_CACHE_TTL_SECONDS):
            raise ValueError("cache_ttl_seconds must be within (0, 86400]")
        if not (1 <= self.max_cache_entries <= HARD_MAX_CACHE_ENTRIES):
            raise ValueError("max_cache_entries is out of bounds")
        if not self.allowed_source_engines:
            raise ValueError("allowed_source_engines must not be empty")
        if not (1024 <= self.max_input_bytes <= HARD_MAX_INPUT_BYTES):
            raise ValueError("max_input_bytes is out of bounds")
        if not (1 <= self.max_hops_ceiling <= HARD_MAX_HOPS):
            raise ValueError("max_hops_ceiling is out of bounds")
        if not (1 <= self.max_nodes_ceiling <= HARD_MAX_NODES):
            raise ValueError("max_nodes_ceiling is out of bounds")
        if not (1024 <= self.max_bytes_ceiling <= HARD_MAX_BYTES):
            raise ValueError("max_bytes_ceiling is out of bounds")
        if not (1 <= self.max_time_ms_ceiling <= HARD_MAX_TIME_MS):
            raise ValueError("max_time_ms_ceiling is out of bounds")


def _diag(code: str, severity: DiagnosticSeverity) -> AdapterDiagnostic:
    return AdapterDiagnostic(code=code, severity=severity, message=_DIAGNOSTIC_TEXT[code])


def _canonical_snapshot_core(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Extract canonical fields covered by ``GraphSnapshot.input_digest``."""
    return {
        "schema_version": payload.get("schema_version", ROBOT_LINEAGE_CONTRACT_VERSION),
        "source_engine": payload.get("source_engine", DEFAULT_SOURCE_ENGINE),
        "source_project": payload.get("source_project"),
        "snapshot_id": payload.get("snapshot_id"),
        "watermark_revision": payload.get("watermark_revision"),
        "previous_watermark_revision": payload.get("previous_watermark_revision"),
        "captured_at": payload.get("captured_at"),
        "max_age_seconds": payload.get("max_age_seconds", DEFAULT_MAX_AGE_SECONDS),
        "snapshot_status": payload.get("snapshot_status", "active"),
        "nodes": list(payload.get("nodes", ())),
        "edges": list(payload.get("edges", ())),
        "omitted_count": payload.get("omitted_count", 0),
        "unverified_count": payload.get("unverified_count", 0),
        "missing_reference_diagnostics": list(payload.get("missing_reference_diagnostics", ())),
    }


def compute_snapshot_digest(snapshot_or_payload: GraphSnapshot | Mapping[str, Any]) -> str:
    """Compute exact canonical SHA-256 digest over immutable snapshot content."""
    if isinstance(snapshot_or_payload, GraphSnapshot):
        raw = snapshot_or_payload.model_dump(mode="json")
    elif isinstance(snapshot_or_payload, Mapping):
        raw = dict(snapshot_or_payload)
        raw["nodes"] = [
            n.model_dump(mode="json") if isinstance(n, BaseModel) else dict(n)
            for n in raw.get("nodes", ())
        ]
        raw["edges"] = [
            e.model_dump(mode="json") if isinstance(e, BaseModel) else dict(e)
            for e in raw.get("edges", ())
        ]
        raw["missing_reference_diagnostics"] = [
            d.model_dump(mode="json") if isinstance(d, BaseModel) else dict(d)
            for d in raw.get("missing_reference_diagnostics", ())
        ]
    else:
        raise TypeError("snapshot_or_payload must be a GraphSnapshot or mapping")

    core = _canonical_snapshot_core(raw)
    encoded = json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def seal_graph_snapshot(payload: Mapping[str, Any]) -> GraphSnapshot:
    """Validate and seal a snapshot payload with its exact canonical SHA-256 ``input_digest``."""
    data = dict(payload)
    # Validate structure first with a placeholder digest so default values normalize identically.
    placeholder = "0" * 64
    candidate = GraphSnapshot.model_validate({**data, "input_digest": placeholder})
    digest = compute_snapshot_digest(candidate)
    return GraphSnapshot.model_validate({**candidate.model_dump(mode="json"), "input_digest": digest})


def describe_robot_lineage_contract() -> dict[str, Any]:
    """Return static contract metadata for ``robot-artifact-lineage/v1``."""
    return {
        "contractVersion": ROBOT_LINEAGE_CONTRACT_VERSION,
        "majorVersion": ROBOT_LINEAGE_MAJOR_VERSION,
        "authoritativeOwner": DEFAULT_SOURCE_ENGINE,
        "adapterMode": "read-only-projection",
        "canonicalRelations": list(CANONICAL_DATAOPS_RELATIONS),
        "typedExtensionRelations": list(TYPED_EXTENSION_RELATIONS),
        "relationFlowDirection": dict(RELATION_FLOW_DIRECTION),
        "artifactKinds": list(ARTIFACT_KINDS),
        "causalProofClaimed": False,
        "provenanceNote": PROVENANCE_NON_CAUSAL_NOTE,
    }


@dataclass(frozen=True)
class _ParsedSnapshotContext:
    snapshot: GraphSnapshot | None
    status: ValidationStatus
    valid: bool
    freshness: SnapshotFreshnessInfo
    nodes_by_id: dict[str, ArtifactNode]
    unique_edges: tuple[ArtifactEdge, ...]
    missing_ref_edges: tuple[ArtifactEdge, ...]
    verification_counts: dict[str, int]
    diagnostics: tuple[AdapterDiagnostic, ...]


@dataclass(frozen=True)
class _CacheEntry:
    parsed: _ParsedSnapshotContext
    cached_at_mono: float
    revision: int


def _append_diag_unique(
    diagnostics: list[AdapterDiagnostic],
    code: str,
    severity: DiagnosticSeverity,
) -> None:
    if not any(d.code == code for d in diagnostics):
        diagnostics.append(_diag(code, severity))


def _edge_payload_signature(edge: ArtifactEdge) -> tuple[Any, ...]:
    return (
        edge.origin,
        edge.actor,
        edge.observed_at,
        edge.valid_from,
        edge.evidence_sha,
        edge.verification_status,
        edge.retracted,
        edge.event_sequence,
    )


def _node_payload_signature(node: ArtifactNode) -> tuple[Any, ...]:
    return (
        node.project_id,
        node.owner_system,
        node.kind,
        node.version,
        node.artifact_sha256,
        node.evidence_ref,
        node.rights_scope,
        node.status,
        node.sql_lineage_evidence_ref,
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate JSON key")
        obj[k] = v
    return obj


def _reject_non_finite_constant(token: str) -> Any:
    raise ValueError(f"unsupported JSON constant: {token}")


def _check_json_depth(value: Any, max_depth: int = HARD_MAX_JSON_DEPTH) -> None:
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ValueError("JSON nesting depth exceeds maximum")
        if isinstance(current, dict):
            for v in current.values():
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
        elif isinstance(current, list):
            for v in current:
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))


def _loads_strict_json(text: str) -> Any:
    parsed = json.loads(
        text,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_non_finite_constant,
    )
    _check_json_depth(parsed)
    return parsed


class RobotArtifactLineageAdapter:
    """Opt-in, read-only adapter projecting RobotDataOps snapshots for bounded impact queries."""

    def __init__(self, config: RobotArtifactLineageConfig | None = None) -> None:
        self._config = config or RobotArtifactLineageConfig()
        self._cache: OrderedDict[str, _CacheEntry] = OrderedDict()

    @property
    def config(self) -> RobotArtifactLineageConfig:
        return self._config

    def clear_cache(self) -> None:
        self._cache.clear()

    def _decode_raw_payload(
        self,
        raw_input: bytes | bytearray | str | Mapping[str, Any] | GraphSnapshot,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Decode and bound untrusted snapshot payloads without echoing raw data."""
        if isinstance(raw_input, GraphSnapshot):
            dumped = raw_input.model_dump(mode="json")
            encoded = json.dumps(dumped, sort_keys=True, separators=(",", ":")).encode("utf-8")
            if len(encoded) > self._config.max_input_bytes:
                return None, "INPUT_TOO_LARGE"
            return dumped, None

        if isinstance(raw_input, (bytes, bytearray)):
            if len(raw_input) > self._config.max_input_bytes:
                return None, "INPUT_TOO_LARGE"
            try:
                text = bytes(raw_input).decode("utf-8")
            except UnicodeDecodeError:
                return None, "INVALID_UTF8"
            try:
                parsed = _loads_strict_json(text)
            except (json.JSONDecodeError, ValueError, RecursionError):
                return None, "INVALID_JSON"
            if not isinstance(parsed, dict):
                return None, "INVALID_SNAPSHOT_SCHEMA"
            return parsed, None

        if isinstance(raw_input, str):
            raw_bytes = raw_input.encode("utf-8")
            if len(raw_bytes) > self._config.max_input_bytes:
                return None, "INPUT_TOO_LARGE"
            try:
                parsed = _loads_strict_json(raw_input)
            except (json.JSONDecodeError, ValueError, RecursionError):
                return None, "INVALID_JSON"
            if not isinstance(parsed, dict):
                return None, "INVALID_SNAPSHOT_SCHEMA"
            return parsed, None

        if isinstance(raw_input, Mapping):
            try:
                _check_json_depth(dict(raw_input))
                encoded = json.dumps(
                    dict(raw_input),
                    sort_keys=True,
                    separators=(",", ":"),
                    allow_nan=False,
                ).encode("utf-8")
            except (TypeError, ValueError, RecursionError):
                return None, "INVALID_SNAPSHOT_SCHEMA"
            if len(encoded) > self._config.max_input_bytes:
                return None, "INPUT_TOO_LARGE"
            return dict(raw_input), None

        return None, "INVALID_SNAPSHOT_SCHEMA"

    def _evaluate_freshness(
        self,
        snapshot: GraphSnapshot,
        *,
        as_of: str | None,
        expected_min_revision: int | None,
        diagnostics: list[AdapterDiagnostic],
        cached: bool = False,
    ) -> tuple[SnapshotFreshnessInfo, ValidationStatus]:
        captured_dt = _parse_iso_timestamp(snapshot.captured_at, "captured_at")
        now_dt = (
            _parse_iso_timestamp(as_of, "as_of")
            if as_of is not None
            else datetime.now(timezone.utc)
        )
        age_seconds = (now_dt - captured_dt).total_seconds()

        freshness_state: FreshnessState = "fresh"
        status: ValidationStatus = "OK"

        # 1. Explicit retraction
        if snapshot.snapshot_status == "retracted":
            freshness_state = "retracted"
            status = "INCONCLUSIVE"
            _append_diag_unique(diagnostics, "SNAPSHOT_RETRACTED", "INCONCLUSIVE")

        # 2. Out-of-order watermark revision
        if (
            snapshot.previous_watermark_revision is not None
            and snapshot.watermark_revision < snapshot.previous_watermark_revision
        ):
            freshness_state = "out_of_order"
            status = "INCONCLUSIVE"
            _append_diag_unique(diagnostics, "SNAPSHOT_OUT_OF_ORDER", "INCONCLUSIVE")

        if expected_min_revision is not None and snapshot.watermark_revision < expected_min_revision:
            freshness_state = "out_of_order"
            status = "INCONCLUSIVE"
            _append_diag_unique(diagnostics, "SNAPSHOT_OUT_OF_ORDER", "INCONCLUSIVE")

        # 3. Future timestamp beyond clock skew
        if age_seconds < -FUTURE_SKEW_SECONDS:
            freshness_state = "out_of_order"
            status = "INCONCLUSIVE"
            _append_diag_unique(diagnostics, "SNAPSHOT_FUTURE_TIMESTAMP", "INCONCLUSIVE")

        # 4. Out-of-order edge events
        for edge in snapshot.edges:
            if edge.event_sequence is not None and edge.event_sequence > snapshot.watermark_revision:
                freshness_state = "out_of_order"
                status = "INCONCLUSIVE"
                _append_diag_unique(diagnostics, "EVENT_OUT_OF_ORDER", "INCONCLUSIVE")
                break
            obs_dt = _parse_iso_timestamp(edge.observed_at, "observed_at")
            if (obs_dt - captured_dt).total_seconds() > FUTURE_SKEW_SECONDS:
                freshness_state = "out_of_order"
                status = "INCONCLUSIVE"
                _append_diag_unique(diagnostics, "EVENT_OUT_OF_ORDER", "INCONCLUSIVE")
                break

        # 5. Stale / superseded snapshot or TTL exceeded
        if snapshot.snapshot_status in {"stale", "superseded"} or age_seconds > snapshot.max_age_seconds:
            if freshness_state == "fresh":
                freshness_state = "stale"
            if status == "OK":
                status = "PARTIAL"
            _append_diag_unique(diagnostics, "SNAPSHOT_STALE", "WARNING")

        info = SnapshotFreshnessInfo(
            state=freshness_state,
            age_seconds=round(age_seconds, 3),
            max_age_seconds=snapshot.max_age_seconds,
            cached=cached,
            cache_ttl_seconds=self._config.cache_ttl_seconds if cached else None,
            cache_revision=snapshot.watermark_revision if cached else None,
        )
        return info, status

    def _ingest_snapshot(
        self,
        raw_input: bytes | bytearray | str | Mapping[str, Any] | GraphSnapshot,
        *,
        as_of: str | None = None,
        expected_min_revision: int | None = None,
    ) -> _ParsedSnapshotContext:
        diagnostics: list[AdapterDiagnostic] = []
        payload, decode_err = self._decode_raw_payload(raw_input)
        if decode_err is not None or payload is None:
            code = decode_err or "INVALID_SNAPSHOT_SCHEMA"
            return _ParsedSnapshotContext(
                snapshot=None,
                status="BLOCKED" if code == "INPUT_TOO_LARGE" else "INCONCLUSIVE",
                valid=False,
                freshness=SnapshotFreshnessInfo(state="unknown", cached=False),
                nodes_by_id={},
                unique_edges=(),
                missing_ref_edges=(),
                verification_counts={"verified": 0, "declared": 0, "unknown": 0},
                diagnostics=(_diag(code, "ERROR"),),
            )

        # Explicitly reject unknown schema major versions BEFORE generic schema errors.
        raw_schema_version = payload.get("schema_version")
        major = parse_schema_major_version(raw_schema_version) if isinstance(raw_schema_version, str) else None
        if major != ROBOT_LINEAGE_MAJOR_VERSION:
            return _ParsedSnapshotContext(
                snapshot=None,
                status="BLOCKED",
                valid=False,
                freshness=SnapshotFreshnessInfo(state="unknown", cached=False),
                nodes_by_id={},
                unique_edges=(),
                missing_ref_edges=(),
                verification_counts={"verified": 0, "declared": 0, "unknown": 0},
                diagnostics=(_diag("UNSUPPORTED_SCHEMA_VERSION", "ERROR"),),
            )

        # Explicitly reject unauthorized source engine.
        raw_source_engine = payload.get("source_engine")
        if (
            not isinstance(raw_source_engine, str)
            or raw_source_engine not in self._config.allowed_source_engines
        ):
            return _ParsedSnapshotContext(
                snapshot=None,
                status="BLOCKED",
                valid=False,
                freshness=SnapshotFreshnessInfo(state="unknown", cached=False),
                nodes_by_id={},
                unique_edges=(),
                missing_ref_edges=(),
                verification_counts={"verified": 0, "declared": 0, "unknown": 0},
                diagnostics=(_diag("WRONG_SOURCE_ENGINE", "ERROR"),),
            )

        try:
            snapshot = GraphSnapshot.model_validate(payload)
        except ValidationError:
            return _ParsedSnapshotContext(
                snapshot=None,
                status="INCONCLUSIVE",
                valid=False,
                freshness=SnapshotFreshnessInfo(state="unknown", cached=False),
                nodes_by_id={},
                unique_edges=(),
                missing_ref_edges=(),
                verification_counts={"verified": 0, "declared": 0, "unknown": 0},
                diagnostics=(_diag("INVALID_SNAPSHOT_SCHEMA", "ERROR"),),
            )

        # Check local cache (only when explicitly enabled; re-evaluates freshness on every hit).
        cache_key = f"{snapshot.snapshot_id}:{snapshot.input_digest}"
        if self._config.enable_local_cache and cache_key in self._cache:
            entry = self._cache[cache_key]
            now_mono = time.monotonic()
            if (now_mono - entry.cached_at_mono) <= self._config.cache_ttl_seconds:
                self._cache.move_to_end(cache_key)
                if entry.parsed.snapshot is not None:
                    cached_diags = list(entry.parsed.diagnostics)
                    freshness, f_status = self._evaluate_freshness(
                        entry.parsed.snapshot,
                        as_of=as_of,
                        expected_min_revision=expected_min_revision,
                        diagnostics=cached_diags,
                        cached=True,
                    )
                    combined = _combine_validation_status(entry.parsed.status, f_status)
                    return _ParsedSnapshotContext(
                        snapshot=entry.parsed.snapshot,
                        status=combined,
                        valid=entry.parsed.valid,
                        freshness=freshness,
                        nodes_by_id=entry.parsed.nodes_by_id,
                        unique_edges=entry.parsed.unique_edges,
                        missing_ref_edges=entry.parsed.missing_ref_edges,
                        verification_counts=dict(entry.parsed.verification_counts),
                        diagnostics=tuple(cached_diags),
                    )
            else:
                self._cache.pop(cache_key, None)

        # Verify exact SHA-256 input digest.
        expected_digest = compute_snapshot_digest(snapshot)
        if not hmac.compare_digest(snapshot.input_digest, expected_digest):
            return _ParsedSnapshotContext(
                snapshot=snapshot,
                status="INCONCLUSIVE",
                valid=False,
                freshness=SnapshotFreshnessInfo(state="unknown", cached=False),
                nodes_by_id={},
                unique_edges=(),
                missing_ref_edges=(),
                verification_counts={"verified": 0, "declared": 0, "unknown": 0},
                diagnostics=(_diag("INPUT_DIGEST_MISMATCH", "INCONCLUSIVE"),),
            )

        # Deduplicate and verify node consistency.
        nodes_by_id: dict[str, ArtifactNode] = {}
        inconsistent = False
        for node in snapshot.nodes:
            existing = nodes_by_id.get(node.node_id)
            if existing is None:
                nodes_by_id[node.node_id] = node
            elif _node_payload_signature(existing) != _node_payload_signature(node):
                inconsistent = True
                _append_diag_unique(diagnostics, "INCONSISTENT_DUPLICATE_NODE", "INCONCLUSIVE")

        # Deduplicate and verify edge consistency.
        edges_by_key: dict[tuple[str, str, str], ArtifactEdge] = {}
        unique_edges: list[ArtifactEdge] = []
        for edge in snapshot.edges:
            key = (edge.from_ref, edge.relation, edge.to_ref)
            existing_edge = edges_by_key.get(key)
            if existing_edge is None:
                edges_by_key[key] = edge
                unique_edges.append(edge)
            elif _edge_payload_signature(existing_edge) != _edge_payload_signature(edge):
                inconsistent = True
                _append_diag_unique(diagnostics, "INCONSISTENT_DUPLICATE_EDGE", "INCONCLUSIVE")

        verification_counts = {"verified": 0, "declared": 0, "unknown": 0}
        missing_ref_edges: list[ArtifactEdge] = []
        has_retracted = any(node.status == "retracted" for node in nodes_by_id.values())
        for edge in unique_edges:
            verification_counts[edge.verification_status] += 1
            if edge.from_ref not in nodes_by_id or edge.to_ref not in nodes_by_id:
                missing_ref_edges.append(edge)
            if edge.retracted:
                has_retracted = True

        freshness, status = self._evaluate_freshness(
            snapshot,
            as_of=as_of,
            expected_min_revision=expected_min_revision,
            diagnostics=diagnostics,
            cached=False,
        )

        if inconsistent:
            status = "INCONCLUSIVE"
            return _ParsedSnapshotContext(
                snapshot=snapshot,
                status=status,
                valid=False,
                freshness=freshness,
                nodes_by_id=nodes_by_id,
                unique_edges=tuple(unique_edges),
                missing_ref_edges=tuple(missing_ref_edges),
                verification_counts=verification_counts,
                diagnostics=tuple(diagnostics),
            )

        if missing_ref_edges or snapshot.missing_reference_diagnostics:
            _append_diag_unique(diagnostics, "MISSING_NODE_REFERENCE", "WARNING")
            status = _combine_validation_status(status, "PARTIAL")

        if has_retracted:
            _append_diag_unique(diagnostics, "RETRACTED_EVENT_PRESENT", "WARNING")
            status = _combine_validation_status(status, "PARTIAL")

        if snapshot.omitted_count > 0:
            _append_diag_unique(diagnostics, "SNAPSHOT_OMITTED_ITEMS", "WARNING")
            status = _combine_validation_status(status, "PARTIAL")

        if snapshot.unverified_count > 0 or verification_counts["unknown"] > 0:
            _append_diag_unique(diagnostics, "UNVERIFIED_PROVENANCE_EDGE", "WARNING")
            status = _combine_validation_status(status, "PARTIAL")

        if verification_counts["declared"] > 0:
            _append_diag_unique(diagnostics, "DECLARED_PROVENANCE_PRESENT", "INFO")

        parsed_ctx = _ParsedSnapshotContext(
            snapshot=snapshot,
            status=status,
            valid=True,
            freshness=freshness,
            nodes_by_id=nodes_by_id,
            unique_edges=tuple(unique_edges),
            missing_ref_edges=tuple(missing_ref_edges),
            verification_counts=verification_counts,
            diagnostics=tuple(diagnostics),
        )

        if self._config.enable_local_cache:
            while len(self._cache) >= self._config.max_cache_entries:
                self._cache.popitem(last=False)
            self._cache[cache_key] = _CacheEntry(
                parsed=parsed_ctx,
                cached_at_mono=time.monotonic(),
                revision=snapshot.watermark_revision,
            )

        return parsed_ctx

    def validate_snapshot(
        self,
        raw_input: bytes | bytearray | str | Mapping[str, Any] | GraphSnapshot,
        *,
        as_of: str | None = None,
        expected_min_revision: int | None = None,
    ) -> SnapshotValidationResult:
        """Validate integrity, schema version, authority, and freshness of a snapshot."""
        if not self._config.enable_robot_adapter:
            return SnapshotValidationResult(
                valid=False,
                status="BLOCKED",
                diagnostics=(_diag("ADAPTER_DISABLED", "ERROR"),),
            )

        parsed = self._ingest_snapshot(
            raw_input,
            as_of=as_of,
            expected_min_revision=expected_min_revision,
        )
        snap = parsed.snapshot
        return SnapshotValidationResult(
            valid=parsed.valid,
            status=parsed.status,
            snapshot_id=snap.snapshot_id if snap is not None else None,
            source_engine=snap.source_engine if snap is not None else None,
            source_project=snap.source_project if snap is not None else None,
            watermark_revision=snap.watermark_revision if snap is not None else None,
            captured_at=snap.captured_at if snap is not None else None,
            source_snapshot_hash=snap.input_digest if (snap is not None and parsed.valid) else None,
            freshness=parsed.freshness,
            node_count=len(parsed.nodes_by_id),
            edge_count=len(parsed.unique_edges),
            verification_counts=dict(parsed.verification_counts),
            diagnostics=parsed.diagnostics,
        )

    def query_external_impact(self, query: ImpactQuery | Mapping[str, Any]) -> ImpactResult:
        """Query an external RobotDataOps registry server (fail-closed when absent)."""
        if not self._config.enable_robot_adapter:
            return ImpactResult(
                status="BLOCKED",
                diagnostics=(_diag("ADAPTER_DISABLED", "ERROR"),),
            )
        try:
            validated_query = (
                query if isinstance(query, ImpactQuery) else ImpactQuery.model_validate(query)
            )
        except ValidationError:
            return ImpactResult(
                status="INCONCLUSIVE",
                diagnostics=(_diag("INVALID_SNAPSHOT_SCHEMA", "ERROR"),),
            )

        if not self._config.external_source_available:
            return ImpactResult(
                status="BLOCKED",
                direction=validated_query.direction,
                root_refs=validated_query.root_refs,
                diagnostics=(_diag("EXTERNAL_SOURCE_UNAVAILABLE", "ERROR"),),
            )

        # Live network/DB access is intentionally not implemented in offline LineageKit core.
        return ImpactResult(
            status="BLOCKED",
            direction=validated_query.direction,
            root_refs=validated_query.root_refs,
            diagnostics=(_diag("EXTERNAL_SOURCE_UNAVAILABLE", "ERROR"),),
        )

    def query_impact(
        self,
        raw_snapshot: bytes | bytearray | str | Mapping[str, Any] | GraphSnapshot,
        query: ImpactQuery | Mapping[str, Any],
    ) -> ImpactResult:
        """Execute a bounded, scope-isolated, snapshot-consistent impact query."""
        if not self._config.enable_robot_adapter:
            return ImpactResult(
                status="BLOCKED",
                diagnostics=(_diag("ADAPTER_DISABLED", "ERROR"),),
            )

        validated_query = (
            query if isinstance(query, ImpactQuery) else ImpactQuery.model_validate(query)
        )

        # Enforce adapter hard ceilings against query parameters.
        if (
            validated_query.max_hops > self._config.max_hops_ceiling
            or validated_query.max_nodes > self._config.max_nodes_ceiling
            or validated_query.max_bytes > self._config.max_bytes_ceiling
            or validated_query.max_time_ms > self._config.max_time_ms_ceiling
        ):
            return ImpactResult(
                status="BLOCKED",
                direction=validated_query.direction,
                root_refs=validated_query.root_refs,
                diagnostics=(_diag("QUERY_LIMIT_EXCEEDED", "ERROR"),),
            )

        parsed = self._ingest_snapshot(
            raw_snapshot,
            as_of=validated_query.as_of,
            expected_min_revision=validated_query.expected_min_revision,
        )
        snap = parsed.snapshot
        if not parsed.valid or snap is None:
            return ImpactResult(
                status=parsed.status,
                snapshot_id=snap.snapshot_id if snap is not None else None,
                source_snapshot_hash=None,
                source_engine=snap.source_engine if snap is not None else None,
                watermark_revision=snap.watermark_revision if snap is not None else None,
                captured_at=snap.captured_at if snap is not None else None,
                freshness=parsed.freshness,
                direction=validated_query.direction,
                root_refs=validated_query.root_refs,
                diagnostics=parsed.diagnostics,
            )

        diagnostics: list[AdapterDiagnostic] = list(parsed.diagnostics)
        unknown_edges: list[UnknownEdgeRecord] = []
        status: ImpactStatus = parsed.status

        # Enforce snapshot consistency when snapshot_id is explicitly requested.
        if validated_query.snapshot_id is not None and validated_query.snapshot_id != snap.snapshot_id:
            _append_diag_unique(diagnostics, "SNAPSHOT_ID_MISMATCH", "INCONCLUSIVE")
            return ImpactResult(
                status="INCONCLUSIVE",
                snapshot_id=snap.snapshot_id,
                source_snapshot_hash=snap.input_digest,
                source_engine=snap.source_engine,
                watermark_revision=snap.watermark_revision,
                captured_at=snap.captured_at,
                freshness=parsed.freshness,
                direction=validated_query.direction,
                root_refs=validated_query.root_refs,
                diagnostics=tuple(diagnostics),
            )

        # Build authorized visible node set (strict project + rights-scope RBAC).
        allowed_scopes = set(validated_query.allowed_rights_scopes)
        visible_nodes: dict[str, ArtifactNode] = {
            node_id: node
            for node_id, node in parsed.nodes_by_id.items()
            if node.project_id == validated_query.authorized_project_id
            and node.rights_scope in allowed_scopes
        }

        redacted_node_ids: set[str] = set()
        redacted_edge_count = 0
        authorized_roots: list[str] = []
        missing_root_count = 0

        for root_ref in validated_query.root_refs:
            if root_ref in visible_nodes:
                if root_ref not in authorized_roots:
                    authorized_roots.append(root_ref)
                if visible_nodes[root_ref].status == "retracted":
                    _append_diag_unique(diagnostics, "RETRACTED_EVENT_PRESENT", "INCONCLUSIVE")
                    status = _combine_impact_status(status, "INCONCLUSIVE")
            elif root_ref in parsed.nodes_by_id:
                redacted_node_ids.add(root_ref)
                _append_diag_unique(diagnostics, "SCOPE_ACCESS_REDACTED", "WARNING")
            else:
                missing_root_count += 1
                _append_diag_unique(diagnostics, "ROOT_NOT_FOUND", "INCONCLUSIVE")

        # If every requested root was unauthorized/redacted, fail closed with BLOCKED and zero metadata.
        if not authorized_roots and redacted_node_ids:
            return ImpactResult(
                status="BLOCKED",
                snapshot_id=snap.snapshot_id,
                source_snapshot_hash=snap.input_digest,
                source_engine=snap.source_engine,
                watermark_revision=snap.watermark_revision,
                captured_at=snap.captured_at,
                freshness=parsed.freshness,
                direction=validated_query.direction,
                root_refs=(),
                redacted_node_count=len(redacted_node_ids),
                redacted_edge_count=0,
                diagnostics=tuple(diagnostics),
            )

        if not authorized_roots and missing_root_count > 0:
            return ImpactResult(
                status="INCONCLUSIVE",
                snapshot_id=snap.snapshot_id,
                source_snapshot_hash=snap.input_digest,
                source_engine=snap.source_engine,
                watermark_revision=snap.watermark_revision,
                captured_at=snap.captured_at,
                freshness=parsed.freshness,
                direction=validated_query.direction,
                root_refs=validated_query.root_refs,
                diagnostics=tuple(diagnostics),
            )

        # Build directional adjacency lists according to explicit relation semantics.
        allowlist = set(validated_query.edge_allowlist) if validated_query.edge_allowlist is not None else None
        adjacency: dict[str, list[tuple[str, ArtifactEdge]]] = {}
        for edge in parsed.unique_edges:
            if allowlist is not None and edge.relation not in allowlist:
                continue
            flow = RELATION_FLOW_DIRECTION[edge.relation]
            if flow == "from_is_upstream":
                upstream_id, downstream_id = edge.from_ref, edge.to_ref
            else:
                upstream_id, downstream_id = edge.to_ref, edge.from_ref

            if validated_query.direction == "descendants":
                src, dst = upstream_id, downstream_id
            else:
                src, dst = downstream_id, upstream_id

            adjacency.setdefault(src, []).append((dst, edge))

        for src in adjacency:
            adjacency[src].sort(
                key=lambda item: (
                    item[0],
                    item[1].relation,
                    item[1].from_ref,
                    item[1].to_ref,
                    item[1].evidence_sha,
                )
            )

        # Bounded deterministic BFS traversal with cycle detection and byte/time/node/hop ceilings.
        start_mono = time.monotonic()
        visited_nodes: dict[str, ArtifactNode] = {r: visible_nodes[r] for r in authorized_roots}
        affected_node_ids: set[str] = set()
        traversed_edges: dict[tuple[str, str, str, str], ArtifactEdge] = {}
        traversed_relations: set[str] = set()
        paths: list[ImpactPath] = []
        truncated = False
        truncation_reason: str | None = None
        cycle_detected = False
        approx_bytes = 512

        def _set_truncation(reason: str, severity: DiagnosticSeverity = "WARNING") -> None:
            nonlocal truncated, truncation_reason, status
            truncated = True
            if truncation_reason is None:
                truncation_reason = reason
            _append_diag_unique(diagnostics, reason, severity)
            status = _combine_impact_status(status, "PARTIAL")

        queue: deque[tuple[str, str, int, tuple[str, ...], tuple[ImpactPathEdge, ...]]] = deque()
        for root_ref in authorized_roots:
            queue.append((root_ref, root_ref, 0, (root_ref,), ()))

        # Guard against exponential path explosion on diamond DAGs while preserving deterministic coverage.
        expanded_transitions: set[tuple[str, str, str, str, str]] = set()

        while queue:
            elapsed_ms = (time.monotonic() - start_mono) * 1000.0
            if elapsed_ms > validated_query.max_time_ms:
                _set_truncation("MAX_TIME_EXCEEDED")
                break

            root_ref, current_id, hop_count, path_nodes, path_edges = queue.popleft()
            neighbors = adjacency.get(current_id, [])
            extended = False

            for neighbor_id, edge in neighbors:
                if ((time.monotonic() - start_mono) * 1000.0) > validated_query.max_time_ms:
                    _set_truncation("MAX_TIME_EXCEEDED")
                    break

                if edge.retracted:
                    _append_diag_unique(diagnostics, "RETRACTED_EVENT_PRESENT", "WARNING")
                    status = _combine_impact_status(status, "PARTIAL")
                    continue

                # Cross-project / unauthorized boundary check (NEVER traverse or leak neighbor).
                if neighbor_id in parsed.nodes_by_id and neighbor_id not in visible_nodes:
                    redacted_node_ids.add(neighbor_id)
                    redacted_edge_count += 1
                    _append_diag_unique(diagnostics, "SCOPE_ACCESS_REDACTED", "WARNING")
                    status = _combine_impact_status(status, "PARTIAL")
                    continue

                # Missing target node check (never fabricate nodes).
                if neighbor_id not in parsed.nodes_by_id:
                    unknown_edges.append(
                        UnknownEdgeRecord(
                            reason="MISSING_TARGET_NODE",
                            relation=edge.relation,
                            scope="dangling_reference",
                            note="edge references a node absent from snapshot; no node was fabricated",
                        )
                    )
                    _append_diag_unique(diagnostics, "MISSING_NODE_REFERENCE", "WARNING")
                    status = _combine_impact_status(status, "PARTIAL")
                    continue

                # Directed cycle detection on current path.
                if neighbor_id in path_nodes:
                    cycle_detected = True
                    _set_truncation("CYCLE_DETECTED")
                    if path_edges:
                        paths.append(
                            ImpactPath(
                                root_ref=root_ref,
                                terminal_ref=current_id,
                                hop_count=hop_count,
                                nodes=path_nodes,
                                edges=path_edges,
                                truncated=True,
                            )
                        )
                    continue

                # Hop limit enforcement.
                if hop_count + 1 > validated_query.max_hops:
                    _set_truncation("MAX_HOPS_EXCEEDED")
                    if path_edges:
                        paths.append(
                            ImpactPath(
                                root_ref=root_ref,
                                terminal_ref=current_id,
                                hop_count=hop_count,
                                nodes=path_nodes,
                                edges=path_edges,
                                truncated=True,
                            )
                        )
                    continue

                # Node limit enforcement.
                if neighbor_id not in visited_nodes:
                    if len(visited_nodes) + 1 > validated_query.max_nodes:
                        _set_truncation("MAX_NODES_EXCEEDED")
                        if path_edges:
                            paths.append(
                                ImpactPath(
                                    root_ref=root_ref,
                                    terminal_ref=current_id,
                                    hop_count=hop_count,
                                    nodes=path_nodes,
                                    edges=path_edges,
                                    truncated=True,
                                )
                            )
                        continue
                    visited_nodes[neighbor_id] = visible_nodes[neighbor_id]

                transition_key = (
                    root_ref,
                    current_id,
                    edge.relation,
                    neighbor_id,
                    edge.evidence_sha,
                )
                if transition_key in expanded_transitions:
                    continue
                expanded_transitions.add(transition_key)

                path_edge = ImpactPathEdge(
                    from_ref=edge.from_ref,
                    relation=edge.relation,
                    to_ref=edge.to_ref,
                    verification_status=edge.verification_status,
                    evidence_sha=edge.evidence_sha,
                    origin=edge.origin,
                    observed_at=edge.observed_at,
                )
                est_step_bytes = (
                    len(neighbor_id)
                    + len(edge.from_ref)
                    + len(edge.to_ref)
                    + len(edge.evidence_sha)
                    + len(edge.origin)
                    + 192
                )
                if approx_bytes + est_step_bytes > validated_query.max_bytes:
                    _set_truncation("MAX_BYTES_EXCEEDED")
                    if path_edges:
                        paths.append(
                            ImpactPath(
                                root_ref=root_ref,
                                terminal_ref=current_id,
                                hop_count=hop_count,
                                nodes=path_nodes,
                                edges=path_edges,
                                truncated=True,
                            )
                        )
                    break

                approx_bytes += est_step_bytes
                affected_node_ids.add(neighbor_id)
                traversed_edges[(edge.from_ref, edge.relation, edge.to_ref, edge.evidence_sha)] = edge
                traversed_relations.add(edge.relation)
                if edge.verification_status == "unknown":
                    unknown_edges.append(
                        UnknownEdgeRecord(
                            reason="UNVERIFIED_EDGE",
                            relation=edge.relation,
                            scope="traversed_edge",
                            note="traversed provenance edge has unknown verification status",
                        )
                    )
                    _append_diag_unique(diagnostics, "UNVERIFIED_PROVENANCE_EDGE", "WARNING")
                    status = _combine_impact_status(status, "PARTIAL")

                extended = True
                queue.append(
                    (
                        root_ref,
                        neighbor_id,
                        hop_count + 1,
                        (*path_nodes, neighbor_id),
                        (*path_edges, path_edge),
                    )
                )

            if not extended and path_edges:
                paths.append(
                    ImpactPath(
                        root_ref=root_ref,
                        terminal_ref=current_id,
                        hop_count=hop_count,
                        nodes=path_nodes,
                        edges=path_edges,
                        truncated=False,
                    )
                )

            if truncation_reason in {"MAX_BYTES_EXCEEDED", "MAX_TIME_EXCEEDED"}:
                break

        # Deduplicate paths deterministically.
        unique_paths: list[ImpactPath] = []
        seen_path_keys: set[tuple[str, tuple[str, ...], bool]] = set()
        for p in paths:
            pkey = (p.root_ref, p.nodes, p.truncated)
            if pkey not in seen_path_keys:
                seen_path_keys.add(pkey)
                unique_paths.append(p)
        unique_paths.sort(key=lambda p: (p.root_ref, p.hop_count, p.nodes))

        # Calibration revocation missing-edge / partial-coverage semantics.
        if validated_query.direction == "descendants":
            cal_roots = [
                r for r in authorized_roots if visible_nodes[r].kind == "CalibrationVersion"
            ]
            if cal_roots:
                visible_cal_edges = [
                    e
                    for e in parsed.unique_edges
                    if not e.retracted
                    and e.relation == "USES_CALIBRATION"
                    and e.from_ref in visible_nodes
                    and e.to_ref in visible_nodes
                ]
                roots_with_cal_edge = {e.to_ref for e in visible_cal_edges if e.to_ref in cal_roots}
                if not roots_with_cal_edge:
                    unknown_edges.append(
                        UnknownEdgeRecord(
                            reason="MISSING_CALIBRATION_EDGE",
                            relation="USES_CALIBRATION",
                            scope="calibration_revocation_impact",
                            note="no explicit USES_CALIBRATION edges found for calibration root; impact coverage is unknown",
                        )
                    )
                    _append_diag_unique(diagnostics, "MISSING_CALIBRATION_EDGE", "INCONCLUSIVE")
                    if not affected_node_ids:
                        status = _combine_impact_status(status, "UNKNOWN")
                    else:
                        status = _combine_impact_status(status, "PARTIAL")
                else:
                    # Check if any in-scope visible Episodes lack ANY USES_CALIBRATION edge.
                    episodes_with_cal = {e.from_ref for e in visible_cal_edges}
                    in_scope_episodes = [
                        nid
                        for nid, node in visible_nodes.items()
                        if node.kind == "Episode" and node.status != "retracted"
                    ]
                    unlinked_episodes = [
                        eid for eid in in_scope_episodes if eid not in episodes_with_cal
                    ]
                    if unlinked_episodes:
                        unknown_edges.append(
                            UnknownEdgeRecord(
                                reason="UNLINKED_EPISODES_PRESENT",
                                relation="USES_CALIBRATION",
                                scope="project_episodes",
                                note=(
                                    f"{len(unlinked_episodes)} in-scope episode(s) lack explicit "
                                    "USES_CALIBRATION edges; coverage is partial"
                                ),
                            )
                        )
                        _append_diag_unique(diagnostics, "PARTIAL_CALIBRATION_COVERAGE", "INCONCLUSIVE")
                        status = _combine_impact_status(status, "PARTIAL")

        # Generic required_relations missing-edge checks.
        for req_rel in validated_query.required_relations:
            if req_rel not in traversed_relations:
                unknown_edges.append(
                    UnknownEdgeRecord(
                        reason="MISSING_REQUIRED_RELATION",
                        relation=req_rel,
                        scope="required_relation_check",
                        note="required provenance relation was absent from visible traversal",
                    )
                )
                _append_diag_unique(diagnostics, "MISSING_REQUIRED_RELATION", "INCONCLUSIVE")
                status = _combine_impact_status(
                    status, "UNKNOWN" if not affected_node_ids else "PARTIAL"
                )

        if missing_root_count > 0:
            status = _combine_impact_status(status, "PARTIAL")

        # Build sorted affected summaries & evidence references strictly from visible nodes/edges.
        sorted_affected_nodes = tuple(
            visible_nodes[nid] for nid in sorted(affected_node_ids)
        )
        affected_by_kind: dict[str, list[str]] = {}
        for node in sorted_affected_nodes:
            affected_by_kind.setdefault(node.kind, []).append(node.node_id)

        summary = AffectedSummary(
            episodes=tuple(affected_by_kind.get("Episode", ())),
            datasets=tuple(affected_by_kind.get("DatasetRelease", ())),
            models=tuple(affected_by_kind.get("ModelArtifact", ())),
            checkpoints=tuple(affected_by_kind.get("Checkpoint", ())),
            evaluations=tuple(affected_by_kind.get("EvaluationRun", ())),
            changes=tuple(affected_by_kind.get("Change", ())),
            other=tuple(
                nid
                for kind, nids in sorted(affected_by_kind.items())
                if kind
                not in {
                    "Episode",
                    "DatasetRelease",
                    "ModelArtifact",
                    "Checkpoint",
                    "EvaluationRun",
                    "Change",
                }
                for nid in nids
            ),
            total_visible_nodes=len(sorted_affected_nodes),
        )

        traversed_verification = {"verified": 0, "declared": 0, "unknown": 0}
        evidence_refs_set: set[str] = set()
        for root_ref in authorized_roots:
            root_node = visible_nodes[root_ref]
            evidence_refs_set.add(root_node.evidence_ref)
            if root_node.sql_lineage_evidence_ref is not None:
                evidence_refs_set.add(root_node.sql_lineage_evidence_ref)
        for node in sorted_affected_nodes:
            evidence_refs_set.add(node.evidence_ref)
            if node.sql_lineage_evidence_ref is not None:
                evidence_refs_set.add(node.sql_lineage_evidence_ref)
        for edge in traversed_edges.values():
            traversed_verification[edge.verification_status] += 1
            evidence_refs_set.add(f"sha256:{edge.evidence_sha}")

        return ImpactResult(
            status=status,
            snapshot_id=snap.snapshot_id,
            source_snapshot_hash=snap.input_digest,
            source_engine=snap.source_engine,
            watermark_revision=snap.watermark_revision,
            captured_at=snap.captured_at,
            freshness=parsed.freshness,
            direction=validated_query.direction,
            root_refs=tuple(authorized_roots),
            paths=tuple(unique_paths),
            affected_nodes=sorted_affected_nodes,
            affected_by_kind=affected_by_kind,
            affected_summary=summary,
            verification_counts=traversed_verification,
            evidence_refs=tuple(sorted(evidence_refs_set)),
            unknown_edges=tuple(unknown_edges),
            redacted_node_count=len(redacted_node_ids),
            redacted_edge_count=redacted_edge_count,
            truncated=truncated,
            truncation_reason=truncation_reason,
            cycle_detected=cycle_detected,
            diagnostics=tuple(diagnostics),
        )


_VALIDATION_PRIORITY: dict[ValidationStatus, int] = {
    "OK": 0,
    "PARTIAL": 1,
    "INCONCLUSIVE": 2,
    "BLOCKED": 3,
}

_IMPACT_PRIORITY: dict[ImpactStatus, int] = {
    "OK": 0,
    "PARTIAL": 1,
    "UNKNOWN": 2,
    "INCONCLUSIVE": 3,
    "BLOCKED": 4,
}


def _combine_validation_status(current: ValidationStatus, candidate: ValidationStatus) -> ValidationStatus:
    return candidate if _VALIDATION_PRIORITY[candidate] > _VALIDATION_PRIORITY[current] else current


def _combine_impact_status(current: ImpactStatus, candidate: ImpactStatus) -> ImpactStatus:
    return candidate if _IMPACT_PRIORITY[candidate] > _IMPACT_PRIORITY[current] else current


def validate_robot_snapshot(
    raw_input: bytes | bytearray | str | Mapping[str, Any] | GraphSnapshot,
    *,
    config: RobotArtifactLineageConfig | None = None,
    as_of: str | None = None,
    expected_min_revision: int | None = None,
) -> SnapshotValidationResult:
    """Convenience entrypoint for validating a RobotDataOps artifact lineage snapshot."""
    adapter = RobotArtifactLineageAdapter(config=config)
    return adapter.validate_snapshot(
        raw_input,
        as_of=as_of,
        expected_min_revision=expected_min_revision,
    )


def query_robot_impact(
    raw_snapshot: bytes | bytearray | str | Mapping[str, Any] | GraphSnapshot,
    query: ImpactQuery | Mapping[str, Any],
    *,
    config: RobotArtifactLineageConfig | None = None,
) -> ImpactResult:
    """Convenience entrypoint for querying bounded impact over a RobotDataOps snapshot."""
    adapter = RobotArtifactLineageAdapter(config=config)
    return adapter.query_impact(raw_snapshot, query)


__all__ = [
    "ARTIFACT_KINDS",
    "CANONICAL_DATAOPS_RELATIONS",
    "DEFAULT_MAX_AGE_SECONDS",
    "DEFAULT_SOURCE_ENGINE",
    "FUTURE_SKEW_SECONDS",
    "HARD_MAX_BYTES",
    "HARD_MAX_HOPS",
    "HARD_MAX_INPUT_BYTES",
    "HARD_MAX_NODES",
    "HARD_MAX_TIME_MS",
    "PROVENANCE_NON_CAUSAL_NOTE",
    "RELATION_FLOW_DIRECTION",
    "ROBOT_LINEAGE_CONTRACT_VERSION",
    "ROBOT_LINEAGE_MAJOR_VERSION",
    "SUPPORTED_ROBOT_RELATIONS",
    "TYPED_EXTENSION_RELATIONS",
    "AdapterDiagnostic",
    "AffectedSummary",
    "ArtifactEdge",
    "ArtifactKind",
    "ArtifactNode",
    "ArtifactStatus",
    "EdgeRelation",
    "FreshnessState",
    "GraphSnapshot",
    "ImpactDirection",
    "ImpactPath",
    "ImpactPathEdge",
    "ImpactQuery",
    "ImpactResult",
    "ImpactStatus",
    "RobotArtifactLineageAdapter",
    "RobotArtifactLineageConfig",
    "SnapshotFreshnessInfo",
    "SnapshotStatus",
    "SnapshotValidationResult",
    "UnknownEdgeRecord",
    "ValidationStatus",
    "VerificationStatus",
    "compute_snapshot_digest",
    "describe_robot_lineage_contract",
    "parse_schema_major_version",
    "query_robot_impact",
    "seal_graph_snapshot",
    "validate_robot_snapshot",
]
