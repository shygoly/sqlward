"""Versioned MetadataProvider v1: immutable, tenant/target-scoped metadata context.

The provider answers exactly one question for the guardrail layer: *may this
metadata snapshot ground a protected decision for this tenant, target and
version?* Its verdict is ``RESOLVED`` (protected-safe) or ``NEED_CONTEXT``
(displayable/diagnosable, but protected checks must not consume it).

Design constraints (constitution C1-C10):

* No SQL execution, no network calls, no query execution, no arbitrary URLs.
  Adapters are injected, authorized by the host and return plain data.
* Snapshots are immutable (frozen models, tuples) and scoped by
  ``tenant + target + version``; a snapshot whose identity does not match the
  request is rejected instead of returned.
* Provenance (source system, revision, generatedAt), completeness, freshness,
  a quote/case/order-preserving schema digest and the identifier settings are
  always carried; optional sensitivity/function/view metadata is carried when
  the source supplies it.
* Caller assertions never authorize anything. ``callerAssertions`` on a request
  is recorded as ignored, and an adapter that is not host-authorized
  (:attr:`AuthorizedCatalogAdapter.authorized`) can only ever produce
  ``NEED_CONTEXT``.
* The bounded cache is keyed by tenant/target/version, capped by a hard entry
  limit, re-evaluates freshness on every hit and is invalidated by revision;
  stale or absent context can never be served as fresh.
* Reasons are fixed sanitized strings; codes are the telemetry contract. No
  tenant, target, table, column or SQL text is echoed into a reason.

The legacy offline path is unchanged: callers still pass ``CatalogSchema`` /
``DialectContext`` to ``parse_column_lineage`` and ``build_binding_report``.
:class:`StaticCatalogAdapter` additionally exposes that caller-supplied context
through this provider without granting it protected authority.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import threading
from abc import ABC, abstractmethod
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Annotated, Any, Callable, ClassVar, Literal, Mapping, get_args

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from .limits import ExecutionLimits, check_preparse_bounds
from .models import CatalogSchema, CatalogTableSchema, DialectContext
from .parser import schema_context

METADATA_PROVIDER_VERSION = "metadata-provider/v1"
STATIC_SNAPSHOT_VERSION = "offline-static"

# Hard bounds: configuration above these is rejected, never silently clamped.
PROVIDER_TIMEOUT_CEILING = 30.0
MAX_CACHE_ENTRIES_CEILING = 4_096
DEFAULT_MAX_CACHE_ENTRIES = 128
DEFAULT_PROVIDER_TIMEOUT_SECONDS = 2.0
DEFAULT_MAX_STALENESS_SECONDS = 900.0
# A snapshot generated slightly in the future is tolerated (clock skew); more is rejected.
FUTURE_SKEW_SECONDS = 60.0
DIGEST_PATTERN = re.compile(r"^[0-9a-f]{64}$")

Completeness = Literal["complete", "partial", "absent"]
FreshnessState = Literal["fresh", "stale", "unknown"]
ResolutionStatus = Literal["RESOLVED", "NEED_CONTEXT"]
RequiredMetadata = Literal["sensitivity", "functions", "views"]

MetadataReasonCode = Literal[
    "METADATA_ABSENT",
    "METADATA_PARTIAL",
    "METADATA_STALE",
    "METADATA_UNAVAILABLE",
    "METADATA_TIMEOUT",
    "METADATA_FORGED",
    "METADATA_UNAUTHORIZED",
    "METADATA_NOT_AUTHORITATIVE",
    "METADATA_INVALID_SNAPSHOT",
    "METADATA_INVALID_REQUEST",
    "METADATA_LIMIT_EXCEEDED",
    "METADATA_SENSITIVITY_MISSING",
    "METADATA_FUNCTION_MISSING",
    "METADATA_VIEW_MISSING",
]
METADATA_REASON_CODES: tuple[str, ...] = get_args(MetadataReasonCode)

# Completeness may be downgraded by the provider but never upgraded by a source.
_COMPLETENESS_ORDER: dict[str, int] = {"absent": 0, "partial": 1, "complete": 2}

# Canonical, identifier-free reason text. Adapter-supplied messages are never emitted.
_REASON_TEXT: dict[str, str] = {
    "METADATA_ABSENT": "no metadata context is available for the requested scope",
    "METADATA_PARTIAL": "metadata context is partial and cannot ground protected decisions",
    "METADATA_STALE": "metadata context is stale and cannot ground protected decisions",
    "METADATA_UNAVAILABLE": "metadata context is unavailable",
    "METADATA_TIMEOUT": "metadata provider did not respond within the configured timeout",
    "METADATA_FORGED": "metadata context digest or identity does not match its content",
    "METADATA_UNAUTHORIZED": "metadata context is not authorized for the requested tenant",
    "METADATA_NOT_AUTHORITATIVE": (
        "metadata context was supplied by the caller and is not authorized for protected decisions"
    ),
    "METADATA_INVALID_SNAPSHOT": "metadata context could not be validated",
    "METADATA_INVALID_REQUEST": "metadata request is invalid",
    "METADATA_LIMIT_EXCEEDED": "metadata context exceeds the configured size limits",
    "METADATA_SENSITIVITY_MISSING": "required sensitivity metadata is absent from the resolved context",
    "METADATA_FUNCTION_MISSING": "required function metadata is absent from the resolved context",
    "METADATA_VIEW_MISSING": "required view metadata is absent from the resolved context",
}

_FROZEN = ConfigDict(extra="forbid", frozen=True)


class MetadataProviderError(Exception):
    """Typed provider failure with a stable reason code and a sanitized message."""

    def __init__(self, code: MetadataReasonCode, message: str) -> None:
        if code not in METADATA_REASON_CODES:
            raise ValueError("unsupported metadata reason code")
        if not message or "\n" in message:
            raise ValueError("metadata error message must be a single non-empty line")
        super().__init__(message)
        self.code = code
        self.message = message


def _sanitized_line(value: str, field: str) -> str:
    if not value or not value.strip():
        raise ValueError(f"{field} must be a non-empty value")
    if len(value) > 256:
        raise ValueError(f"{field} exceeds the supported length")
    if any(ord(char) < 32 for char in value):
        raise ValueError(f"{field} must not contain control characters")
    if value != value.strip():
        raise ValueError(f"{field} must not have surrounding whitespace")
    return value


def _sanitized_column(value: str) -> str:
    if not value:
        raise ValueError("column name must be a non-empty value")
    if len(value) > 512:
        raise ValueError("column name exceeds the supported length")
    if any(ord(char) < 32 for char in value):
        raise ValueError("column name must not contain control characters")
    return value


def _canonical_sha256(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _iso_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


# --------------------------------------------------------------------------------------
# Scope, request and immutable snapshot models
# --------------------------------------------------------------------------------------


class MetadataScope(BaseModel):
    """Immutable tenant + target + version scope of a snapshot request."""

    model_config = _FROZEN

    tenant: str = Field(description="Trusted tenant identity supplied by the host.")
    target: str = Field(description="Catalog/target identity inside the tenant.")
    version: str = Field(description="Immutable snapshot version or ordinal.")

    @field_validator("tenant", "target", "version")
    @classmethod
    def _validate_identity(cls, value: str, info: Any) -> str:
        return _sanitized_line(value, info.field_name)


class MetadataRequest(BaseModel):
    """Caller request. Contains no trustworthy completeness/freshness assertion."""

    model_config = _FROZEN

    tenant: str
    target: str
    version: str
    knownRevision: str | None = Field(
        default=None,
        description="Optional revision the caller already holds; a mismatch invalidates the cache.",
    )
    requiredMetadata: tuple[RequiredMetadata, ...] = Field(
        default=(),
        description="Optional metadata a protected check needs; absence yields NEED_CONTEXT.",
    )
    callerAssertions: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "Caller-supplied hints (for example a claimed completeness). Recorded as ignored; "
            "never used for authorization, completeness or freshness."
        ),
    )

    @field_validator("tenant", "target", "version")
    @classmethod
    def _validate_identity(cls, value: str, info: Any) -> str:
        return _sanitized_line(value, info.field_name)

    @field_validator("knownRevision")
    @classmethod
    def _validate_revision(cls, value: str | None) -> str | None:
        return None if value is None else _sanitized_line(value, "knownRevision")

    @field_validator("requiredMetadata")
    @classmethod
    def _unique_requirements(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if len(set(value)) != len(value):
            raise ValueError("requiredMetadata must not repeat entries")
        return value

    @field_validator("callerAssertions")
    @classmethod
    def _bounded_assertions(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 16:
            raise ValueError("callerAssertions accepts at most 16 entries")
        for key, item in value.items():
            _sanitized_line(key, "callerAssertions key")
            _sanitized_line(item, "callerAssertions value")
        return value

    def scope(self) -> MetadataScope:
        return MetadataScope(tenant=self.tenant, target=self.target, version=self.version)


class IdentifierSettings(BaseModel):
    """Immutable copy of the explicit database identifier settings (DialectContext)."""

    model_config = _FROZEN

    lowerCaseTableNames: Annotated[int, Field(strict=True, ge=0, le=2)] | None = None
    collation: Literal["Latin1_General_100_BIN2", "Latin1_General_100_CI_AS"] | None = None

    @classmethod
    def from_dialect_context(cls, context: DialectContext | None) -> "IdentifierSettings | None":
        if context is None:
            return None
        return cls(**context.model_dump())

    def to_dialect_context(self) -> DialectContext:
        return DialectContext(**self.model_dump())


class SnapshotProvenance(BaseModel):
    """Who produced the snapshot, at which revision, and when."""

    model_config = _FROZEN

    sourceSystem: str = Field(description="Authoritative catalog source system identity.")
    revision: str = Field(description="Opaque source revision of this snapshot.")
    generatedAt: datetime = Field(description="Source generation time; must include a timezone.")

    @field_validator("sourceSystem", "revision")
    @classmethod
    def _validate_text(cls, value: str, info: Any) -> str:
        return _sanitized_line(value, info.field_name)

    @field_validator("generatedAt")
    @classmethod
    def _require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("generatedAt must include a timezone offset")
        return value


class SnapshotFreshness(BaseModel):
    """Provider-side freshness evaluation. Never asserted by the caller."""

    model_config = _FROZEN

    state: FreshnessState
    ageSeconds: float = Field(ge=0)
    maxAgeSeconds: float = Field(ge=0)
    evaluatedAt: datetime


class TableMetadata(BaseModel):
    """One table entry with its exact identifier, column order and completeness."""

    model_config = _FROZEN

    name: str
    columns: tuple[str, ...] = ()
    complete: bool = True

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        return _sanitized_column(value)

    @field_validator("columns")
    @classmethod
    def _validate_columns(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        columns = tuple(_sanitized_column(item) for item in value)
        if len(set(columns)) != len(columns):
            raise ValueError("table metadata contains duplicate column names")
        return columns


class SensitivityLabel(BaseModel):
    """Optional sensitivity metadata; presence is never inferred or fabricated."""

    model_config = _FROZEN

    table: str
    column: str | None = None
    classification: str

    @field_validator("table", "classification")
    @classmethod
    def _validate_text(cls, value: str, info: Any) -> str:
        return _sanitized_column(value)

    @field_validator("column")
    @classmethod
    def _validate_column(cls, value: str | None) -> str | None:
        return None if value is None else _sanitized_column(value)


class FunctionMetadata(BaseModel):
    """Optional function metadata used by policies that depend on it."""

    model_config = _FROZEN

    namespace: str | None = None
    name: str
    volatility: Literal["immutable", "stable", "volatile"] | None = None
    sideEffects: bool = False

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        return _sanitized_column(value)

    @field_validator("namespace")
    @classmethod
    def _validate_namespace(cls, value: str | None) -> str | None:
        return None if value is None else _sanitized_line(value, "namespace")


class ViewMetadata(BaseModel):
    """Optional view metadata. Deliberately carries no view SQL text."""

    model_config = _FROZEN

    name: str
    columns: tuple[str, ...] = ()
    underlyingTables: tuple[str, ...] = ()
    complete: bool = True

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        return _sanitized_column(value)

    @field_validator("columns", "underlyingTables")
    @classmethod
    def _validate_names(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(_sanitized_column(item) for item in value)


class CatalogPayload(BaseModel):
    """Untrusted adapter output. The provider validates identity, digest and bounds."""

    model_config = _FROZEN

    tenant: str
    target: str
    version: str
    sourceSystem: str
    revision: str
    generatedAt: datetime
    tables: tuple[TableMetadata, ...] = ()
    dialectContext: IdentifierSettings | None = None
    completeness: Completeness = "complete"
    digest: str | None = Field(default=None, description="Optional adapter-declared snapshot digest.")
    sensitivity: tuple[SensitivityLabel, ...] = ()
    functions: tuple[FunctionMetadata, ...] = ()
    views: tuple[ViewMetadata, ...] = ()

    @field_validator("tenant", "target", "version")
    @classmethod
    def _validate_identity(cls, value: str, info: Any) -> str:
        return _sanitized_line(value, info.field_name)

    @field_validator("generatedAt")
    @classmethod
    def _require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("generatedAt must include a timezone offset")
        return value


class MetadataSnapshot(BaseModel):
    """Immutable, validated snapshot. Safe to share across threads."""

    model_config = _FROZEN

    contractVersion: str = METADATA_PROVIDER_VERSION
    tenant: str
    target: str
    version: str
    provenance: SnapshotProvenance
    completeness: Completeness
    freshness: SnapshotFreshness
    authoritative: bool = Field(
        description="True only when a host-authorized adapter produced this snapshot.",
    )
    catalogDigest: str | None = Field(
        default=None,
        description="Quote/case/order-preserving catalog fingerprint (legacy schemaSha256 parity).",
    )
    snapshotDigest: str = Field(
        description="Canonical digest over scope, provenance, catalog and optional metadata.",
    )
    tables: tuple[TableMetadata, ...] = ()
    dialectContext: IdentifierSettings | None = None
    sensitivity: tuple[SensitivityLabel, ...] = ()
    functions: tuple[FunctionMetadata, ...] = ()
    views: tuple[ViewMetadata, ...] = ()

    def scope(self) -> MetadataScope:
        return MetadataScope(tenant=self.tenant, target=self.target, version=self.version)

    def to_catalog_schema(self) -> CatalogSchema:
        """Return the catalog exactly as supplied (order and case preserved)."""
        return {
            table.name: CatalogTableSchema(columns=list(table.columns), complete=table.complete)
            for table in self.tables
        }

    def to_dialect_context(self) -> DialectContext | None:
        return None if self.dialectContext is None else self.dialectContext.to_dialect_context()


class MetadataResolution(BaseModel):
    """Protected-context verdict plus the validated snapshot, when one exists."""

    model_config = _FROZEN

    contractVersion: str = METADATA_PROVIDER_VERSION
    scope: MetadataScope
    status: ResolutionStatus = Field(
        description=(
            "RESOLVED: the snapshot may ground protected checks. "
            "NEED_CONTEXT: the snapshot may be displayed/diagnosed but protected checks must not use it."
        ),
    )
    reasonCode: MetadataReasonCode | None = None
    reason: str | None = None
    authoritative: bool = False
    cache: Literal["hit", "miss"] = "miss"
    callerAssertionsIgnored: bool = False
    snapshot: MetadataSnapshot | None = None

    @property
    def usableForProtectedChecks(self) -> bool:
        return self.status == "RESOLVED"


# --------------------------------------------------------------------------------------
# Digest helpers
# --------------------------------------------------------------------------------------


def _table_digest_entries(tables: tuple[TableMetadata, ...]) -> list[list[Any]]:
    # Sorted by exact identifier so table iteration order cannot change the digest;
    # column order and exact case inside each table are preserved verbatim.
    return [[table.name, list(table.columns), table.complete] for table in sorted(tables, key=lambda t: t.name)]


def _payload_core(payload: CatalogPayload) -> dict[str, Any]:
    return {
        "tenant": payload.tenant,
        "target": payload.target,
        "version": payload.version,
        "sourceSystem": payload.sourceSystem,
        "revision": payload.revision,
        "generatedAt": _iso_utc(payload.generatedAt),
        "completeness": payload.completeness,
        "tables": _table_digest_entries(payload.tables),
        "dialectContext": None if payload.dialectContext is None else payload.dialectContext.model_dump(),
        "sensitivity": [
            [label.table, label.column, label.classification]
            for label in sorted(payload.sensitivity, key=lambda s: (s.table, s.column or "", s.classification))
        ],
        "functions": [
            [function.namespace, function.name, function.volatility, function.sideEffects]
            for function in sorted(
                payload.functions, key=lambda f: (f.namespace or "", f.name, f.volatility or "")
            )
        ],
        "views": [
            [view.name, list(view.columns), list(view.underlyingTables), view.complete]
            for view in sorted(payload.views, key=lambda v: v.name)
        ],
        "contractVersion": METADATA_PROVIDER_VERSION,
    }


def compute_payload_digest(payload: CatalogPayload) -> str:
    """Return the canonical snapshot digest of an adapter payload.

    The digest covers scope, provenance, completeness, column order/exact case,
    identifier settings and optional metadata. It deliberately excludes the
    declared ``digest`` field so an adapter can seal its own payload.
    """
    return _canonical_sha256(_payload_core(payload))


def seal_catalog_payload(payload: CatalogPayload) -> CatalogPayload:
    """Return a copy of ``payload`` carrying the digest of its own content."""
    return payload.model_copy(update={"digest": compute_payload_digest(payload)})


# --------------------------------------------------------------------------------------
# Adapters
# --------------------------------------------------------------------------------------


class AuthorizedCatalogAdapter(ABC):
    """Authorized catalog adapter interface.

    Implementations are constructed and configured by the host; they accept a
    scope only, never a URL, credential or SQL statement, and must not perform
    query execution. ``authorized`` states whether the host trusts the source
    for protected decisions; an unset/false value can only produce NEED_CONTEXT.
    """

    authorized: ClassVar[bool] = False

    @abstractmethod
    def fetch(self, scope: MetadataScope) -> CatalogPayload:
        """Return the payload for ``scope`` or raise :class:`MetadataProviderError`."""


def _catalog_tables(catalog: CatalogSchema | None) -> tuple[TableMetadata, ...]:
    if not catalog:
        return ()
    tables: list[TableMetadata] = []
    for name, entry in catalog.items():
        if isinstance(entry, list):
            tables.append(TableMetadata(name=name, columns=tuple(entry), complete=True))
        else:
            tables.append(TableMetadata(name=name, columns=tuple(entry.columns), complete=entry.complete))
    return tuple(tables)


def _catalog_completeness(tables: tuple[TableMetadata, ...]) -> Completeness:
    if not tables:
        return "absent"
    return "complete" if all(table.complete for table in tables) else "partial"


class StaticCatalogAdapter(AuthorizedCatalogAdapter):
    """Offline caller-supplied catalog context with exact legacy parity.

    The adapter is intentionally **not** authorized for protected decisions:
    caller-supplied schema is trusted for legacy parse/bind only, never as
    authorization or freshness evidence.
    """

    authorized = False

    def __init__(
        self,
        *,
        tenant: str,
        target: str,
        version: str = STATIC_SNAPSHOT_VERSION,
        catalogSchema: CatalogSchema | None = None,
        dialectContext: DialectContext | None = None,
        generatedAt: datetime | None = None,
        sensitivity: tuple[SensitivityLabel, ...] = (),
        functions: tuple[FunctionMetadata, ...] = (),
        views: tuple[ViewMetadata, ...] = (),
    ) -> None:
        self._scope = MetadataScope(tenant=tenant, target=target, version=version)
        tables = _catalog_tables(catalogSchema)
        digest = schema_context(catalogSchema)[1]
        self._revision = "static-empty" if digest is None else f"static-{digest[:16]}"
        self._generated_at = generatedAt or datetime.now(timezone.utc)
        self._payload = CatalogPayload(
            tenant=tenant,
            target=target,
            version=version,
            sourceSystem="offline-static",
            revision=self._revision,
            generatedAt=self._generated_at,
            tables=tables,
            dialectContext=IdentifierSettings.from_dialect_context(dialectContext),
            completeness=_catalog_completeness(tables),
            sensitivity=sensitivity,
            functions=functions,
            views=views,
        )

    def fetch(self, scope: MetadataScope) -> CatalogPayload:
        if scope != self._scope:
            raise MetadataProviderError(
                "METADATA_UNAUTHORIZED",
                "offline static context is bound to a different tenant/target/version scope",
            )
        return seal_catalog_payload(self._payload)


class StaticMetadataRequest(BaseModel):
    """CLI/API request for the offline caller-supplied static provider."""

    model_config = ConfigDict(extra="forbid")

    tenant: str
    target: str
    version: str = STATIC_SNAPSHOT_VERSION
    catalogSchema: CatalogSchema | None = None
    dialectContext: DialectContext | None = None

    @field_validator("tenant", "target", "version")
    @classmethod
    def _validate_identity(cls, value: str, info: Any) -> str:
        return _sanitized_line(value, info.field_name)


def resolve_static_metadata(
    request: StaticMetadataRequest,
    *,
    limits: ExecutionLimits | None = None,
    now: datetime | None = None,
) -> MetadataResolution:
    """Resolve caller-supplied offline context through the MetadataProvider contract."""
    instant = now or datetime.now(timezone.utc)
    adapter = StaticCatalogAdapter(
        tenant=request.tenant,
        target=request.target,
        version=request.version,
        catalogSchema=request.catalogSchema,
        dialectContext=request.dialectContext,
        generatedAt=instant,
    )
    provider = MetadataProvider(adapter, limits=limits, clock=lambda: instant)
    try:
        return provider.resolve(MetadataRequest(tenant=request.tenant, target=request.target, version=request.version))
    finally:
        provider.close()


# --------------------------------------------------------------------------------------
# Provider
# --------------------------------------------------------------------------------------


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


class MetadataProvider:
    """Bounded resolver over one authorized adapter.

    The cache is keyed by ``(tenant, target, version)`` and stores only snapshots
    that passed identity, digest and bounds validation. Freshness is recomputed
    on every hit, so an entry that ages out becomes ``NEED_CONTEXT`` instead of
    being served as fresh. A caller-supplied ``knownRevision`` invalidates a
    stale cache entry; ``invalidate`` drops a whole tenant/target scope.
    """

    def __init__(
        self,
        adapter: AuthorizedCatalogAdapter,
        *,
        limits: ExecutionLimits | None = None,
        max_cache_entries: int = DEFAULT_MAX_CACHE_ENTRIES,
        timeout_seconds: float = DEFAULT_PROVIDER_TIMEOUT_SECONDS,
        max_staleness_seconds: float = DEFAULT_MAX_STALENESS_SECONDS,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not isinstance(adapter, AuthorizedCatalogAdapter):
            raise TypeError("adapter must implement AuthorizedCatalogAdapter")
        if not isinstance(max_cache_entries, int) or not 1 <= max_cache_entries <= MAX_CACHE_ENTRIES_CEILING:
            raise ValueError(f"max_cache_entries must be an integer between 1 and {MAX_CACHE_ENTRIES_CEILING}")
        if not math.isfinite(timeout_seconds) or not 0 < timeout_seconds <= PROVIDER_TIMEOUT_CEILING:
            raise ValueError(f"timeout_seconds must be a finite number between 0 and {PROVIDER_TIMEOUT_CEILING}")
        if not math.isfinite(max_staleness_seconds) or max_staleness_seconds <= 0:
            raise ValueError("max_staleness_seconds must be a finite number > 0")

        self._adapter = adapter
        self._limits = limits or ExecutionLimits.for_profile("private")
        self._max_cache_entries = max_cache_entries
        self._timeout_seconds = timeout_seconds
        self._max_staleness_seconds = max_staleness_seconds
        self._clock = clock or _now_utc
        self._lock = threading.Lock()
        self._cache: OrderedDict[tuple[str, str, str], MetadataSnapshot] = OrderedDict()
        self._executor: ThreadPoolExecutor | None = None
        self._counters: dict[str, int] = {
            "fetches": 0,
            "cacheHits": 0,
            "cacheMisses": 0,
            "evictions": 0,
            "invalidations": 0,
            "timeouts": 0,
        }

    # -- observability -----------------------------------------------------------------

    def stats(self) -> dict[str, int]:
        with self._lock:
            snapshot = dict(self._counters)
            snapshot["cacheEntries"] = len(self._cache)
        return snapshot

    def cache_size(self) -> int:
        with self._lock:
            return len(self._cache)

    def invalidate(self, tenant: str, target: str) -> int:
        """Drop every cached version for one tenant/target scope."""
        with self._lock:
            keys = [key for key in self._cache if key[0] == tenant and key[1] == target]
            for key in keys:
                del self._cache[key]
            self._counters["invalidations"] += len(keys)
            return len(keys)

    def invalidate_all(self) -> int:
        with self._lock:
            count = len(self._cache)
            self._cache.clear()
            self._counters["invalidations"] += count
            return count

    def close(self) -> None:
        with self._lock:
            executor, self._executor = self._executor, None
        if executor is not None:
            executor.shutdown(wait=False, cancel_futures=True)

    # -- resolution --------------------------------------------------------------------

    def resolve(self, request: MetadataRequest) -> MetadataResolution:
        scope = request.scope()
        key = (scope.tenant, scope.target, scope.version)
        snapshot, cache_state = self._lookup(key, request.knownRevision)
        if snapshot is None:
            try:
                payload = self._fetch(scope)
            except MetadataProviderError as err:
                return self._need_context(scope, request, err.code, cache="miss")
            try:
                snapshot = self._validate(scope, payload)
            except MetadataProviderError as err:
                return self._need_context(scope, request, err.code, cache="miss")
            self._store(key, snapshot)

        fresh = snapshot.model_copy(update={"freshness": self._freshness(snapshot.provenance.generatedAt)})
        code = self._verdict(fresh, request)
        return MetadataResolution(
            scope=scope,
            status="NEED_CONTEXT" if code is not None else "RESOLVED",
            reasonCode=code,
            reason=None if code is None else _REASON_TEXT[code],
            authoritative=fresh.authoritative,
            cache=cache_state,
            callerAssertionsIgnored=bool(request.callerAssertions),
            snapshot=fresh,
        )

    def _need_context(
        self,
        scope: MetadataScope,
        request: MetadataRequest,
        code: MetadataReasonCode,
        *,
        cache: Literal["hit", "miss"],
    ) -> MetadataResolution:
        return MetadataResolution(
            scope=scope,
            status="NEED_CONTEXT",
            reasonCode=code,
            reason=_REASON_TEXT[code],
            authoritative=False,
            cache=cache,
            callerAssertionsIgnored=bool(request.callerAssertions),
            snapshot=None,
        )

    def _verdict(self, snapshot: MetadataSnapshot, request: MetadataRequest) -> MetadataReasonCode | None:
        # Deterministic precedence: absent > partial > stale > unauthorized > missing optional.
        if snapshot.completeness == "absent":
            return "METADATA_ABSENT"
        if snapshot.completeness == "partial":
            return "METADATA_PARTIAL"
        if snapshot.freshness.state != "fresh":
            return "METADATA_STALE"
        if not snapshot.authoritative:
            return "METADATA_NOT_AUTHORITATIVE"
        if "sensitivity" in request.requiredMetadata and not snapshot.sensitivity:
            return "METADATA_SENSITIVITY_MISSING"
        if "functions" in request.requiredMetadata and not snapshot.functions:
            return "METADATA_FUNCTION_MISSING"
        if "views" in request.requiredMetadata and not snapshot.views:
            return "METADATA_VIEW_MISSING"
        return None

    # -- cache -------------------------------------------------------------------------

    def _lookup(
        self, key: tuple[str, str, str], known_revision: str | None,
    ) -> tuple[MetadataSnapshot | None, Literal["hit", "miss"]]:
        with self._lock:
            cached = self._cache.get(key)
            if cached is None:
                self._counters["cacheMisses"] += 1
                return None, "miss"
            if known_revision is not None and cached.provenance.revision != known_revision:
                del self._cache[key]
                self._counters["invalidations"] += 1
                self._counters["cacheMisses"] += 1
                return None, "miss"
            self._cache.move_to_end(key)
            self._counters["cacheHits"] += 1
            return cached, "hit"

    def _store(self, key: tuple[str, str, str], snapshot: MetadataSnapshot) -> None:
        with self._lock:
            self._cache[key] = snapshot
            self._cache.move_to_end(key)
            while len(self._cache) > self._max_cache_entries:
                self._cache.popitem(last=False)
                self._counters["evictions"] += 1

    # -- adapter fetch / validation ----------------------------------------------------

    def _executor_pool(self) -> ThreadPoolExecutor:
        with self._lock:
            if self._executor is None:
                self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="metadata-provider")
            return self._executor

    def _fetch(self, scope: MetadataScope) -> CatalogPayload:
        future = self._executor_pool().submit(self._adapter.fetch, scope)
        try:
            payload = future.result(timeout=self._timeout_seconds)
        except TimeoutError:
            future.cancel()
            with self._lock:
                self._counters["timeouts"] += 1
            raise MetadataProviderError(
                "METADATA_TIMEOUT", "metadata provider did not respond within the configured timeout"
            ) from None
        except MetadataProviderError:
            raise
        except ValidationError:
            # Never echo validation input: it can contain tenant/table identifiers.
            raise MetadataProviderError(
                "METADATA_INVALID_SNAPSHOT", "metadata context could not be validated"
            ) from None
        except Exception:
            raise MetadataProviderError("METADATA_UNAVAILABLE", "metadata context is unavailable") from None

        with self._lock:
            self._counters["fetches"] += 1
        if isinstance(payload, CatalogPayload):
            return payload
        if isinstance(payload, Mapping):
            try:
                return CatalogPayload.model_validate(payload)
            except ValidationError:
                raise MetadataProviderError(
                    "METADATA_INVALID_SNAPSHOT", "metadata context could not be validated"
                ) from None
        raise MetadataProviderError("METADATA_INVALID_SNAPSHOT", "metadata context could not be validated")

    def _validate(self, scope: MetadataScope, payload: CatalogPayload) -> MetadataSnapshot:
        if payload.tenant != scope.tenant:
            raise MetadataProviderError(
                "METADATA_UNAUTHORIZED", "metadata context is not authorized for the requested tenant"
            )
        if payload.target != scope.target or payload.version != scope.version:
            raise MetadataProviderError(
                "METADATA_FORGED", "metadata context identity does not match the requested scope"
            )

        names = [table.name for table in payload.tables]
        if len(set(names)) != len(names):
            raise MetadataProviderError("METADATA_INVALID_SNAPSHOT", "metadata context could not be validated")

        catalog: CatalogSchema = {
            table.name: CatalogTableSchema(columns=list(table.columns), complete=table.complete)
            for table in payload.tables
        }
        violation = check_preparse_bounds("", catalog, self._limits)
        if violation is not None:
            raise MetadataProviderError("METADATA_LIMIT_EXCEEDED", violation[1])

        computed = compute_payload_digest(payload)
        if payload.digest is not None:
            if not DIGEST_PATTERN.fullmatch(payload.digest):
                raise MetadataProviderError("METADATA_INVALID_SNAPSHOT", "metadata context could not be validated")
            if payload.digest != computed:
                raise MetadataProviderError(
                    "METADATA_FORGED", "metadata context digest does not match its content"
                )

        generated_at = payload.generatedAt
        if (self._now() - generated_at).total_seconds() < -FUTURE_SKEW_SECONDS:
            raise MetadataProviderError("METADATA_INVALID_SNAPSHOT", "metadata context could not be validated")

        # A source may declare partial/absent, but it can never declare complete over
        # incomplete table entries: completeness is monotonically downgraded, never trusted up.
        declared = payload.completeness
        from_tables = _catalog_completeness(payload.tables)
        completeness: Completeness = (
            declared
            if _COMPLETENESS_ORDER[declared] <= _COMPLETENESS_ORDER[from_tables]
            else from_tables
        )

        return MetadataSnapshot(
            tenant=payload.tenant,
            target=payload.target,
            version=payload.version,
            provenance=SnapshotProvenance(
                sourceSystem=payload.sourceSystem,
                revision=payload.revision,
                generatedAt=generated_at,
            ),
            completeness=completeness,
            freshness=self._freshness(generated_at),
            authoritative=bool(self._adapter.authorized),
            catalogDigest=schema_context(catalog)[1],
            snapshotDigest=computed,
            tables=payload.tables,
            dialectContext=payload.dialectContext,
            sensitivity=payload.sensitivity,
            functions=payload.functions,
            views=payload.views,
        )

    def _now(self) -> datetime:
        instant = self._clock()
        return instant.replace(tzinfo=timezone.utc) if instant.tzinfo is None else instant

    def _freshness(self, generated_at: datetime) -> SnapshotFreshness:
        now = self._now()
        age = max(0.0, (now - generated_at).total_seconds())
        state: FreshnessState = "fresh" if age <= self._max_staleness_seconds else "stale"
        return SnapshotFreshness(
            state=state,
            ageSeconds=age,
            maxAgeSeconds=self._max_staleness_seconds,
            evaluatedAt=now,
        )
