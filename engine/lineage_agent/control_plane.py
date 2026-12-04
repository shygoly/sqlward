"""Generic, optional, offline control-plane interoperability contract (``control-plane-interop/v1``).

Commercial ownership boundary (see ``docs/architecture/guardrail-change-graph.md``):

* Enterprise tenant administration, billing/metering, centralized policy management,
  and commercial product features belong to DataGovernance.
* LineageKit owns **only** this generic, optional, offline, zero-runtime-dependency
  interoperability contract and local offline verification hooks.
* Core SQL lineage parsing (:func:`lineage_agent.parser.parse_column_lineage`, CLI,
  HTTP, MCP) runs 100% offline with zero registration, zero network calls, and zero
  commercial dependency.
* Any optional adapter failure (exception, timeout, or invalid return value) is
  caught and isolated as :attr:`AdapterHealthStatus.DEGRADED_ISOLATED` and **never**
  propagates to, alters, or disables community SQL parsing.

Security and privacy invariants (Constitution C1-C10):

* Zero network or HTTP client imports; strictly offline deterministic execution.
* Local offline entitlement verification uses Python stdlib ``hmac`` + ``hashlib.sha256``
  over canonical JSON. This provides local-integrity verification only (not online
  licensing or production PKI signing/custody).
* Telemetry is strictly opt-in (``telemetry_opt_in=False`` by default), emits only
  allowlisted aggregate counters, and actively fails closed on raw SQL, SQL fragments,
  table/column/schema identifiers, credentials, or unexpected fields (C6).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from enum import Enum
import hashlib
import hmac
import json
import math
from pathlib import Path
import re
import threading
import time
from typing import Annotated, Any, Literal, Protocol, runtime_checkable

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)

from .dialects import SUPPORTED_DIALECTS, normalize_dialect
from .limits import ExecutionLimits
from .models import ParseColumnRequest, ParseColumnResponse
from .parser import PARSER_VERSION, parse_column_lineage

INTEROP_CONTRACT_VERSION = "control-plane-interop/v1"
INTEROP_SIGNATURE_ALGORITHM = "HMAC-SHA256"
INTEROP_ASSURANCE_SCOPE = "local-offline-hmac-integrity"
INTEROP_PRODUCTION_SIGNING = "not-implemented"
INTEROP_SCHEMA_RELATIVE_PATH = "contracts/control-plane-interop.v1.schema.json"
INTEROP_OWNERSHIP_BOUNDARY = (
    "generic-optional-offline-interop-only: enterprise tenant administration, billing, "
    "metering, centralized policy management and commercial product features belong to "
    "DataGovernance; core LineageKit parsing runs 100% offline without registration"
)

MIN_ENTITLEMENT_KEY_SECRET_CHARS = 32
DEFAULT_ADAPTER_TIMEOUT_SECONDS = 0.25

ALLOWED_USAGE_EVENT_TYPES: tuple[str, ...] = (
    "parse.completed",
    "parse.failed",
    "parse.rejected",
)
ALLOWED_USAGE_STATUSES: tuple[str, ...] = (
    "OK",
    "PARTIAL",
    "INCONCLUSIVE",
    "ERROR",
    "LIMIT_EXCEEDED",
)
ALLOWED_USAGE_DIALECTS: tuple[str, ...] = (*SUPPORTED_DIALECTS, "unknown")
ALLOWED_USAGE_EVENT_FIELDS: frozenset[str] = frozenset(
    {
        "contractVersion",
        "eventType",
        "dialect",
        "status",
        "statementCount",
        "edgeCount",
        "elapsedMs",
        "parserVersion",
        "occurredAt",
    }
)

# Versioned, static sanitized reason codes. No SQL text, identifier, secret, or raw
# token payload is ever interpolated into reason messages (C6).
ENTITLEMENT_REASON_CODES: dict[str, str] = {
    "ENTITLEMENT_VERIFIED": "offline entitlement envelope signature, key state and validity window verified",
    "ENTITLEMENT_INPUT_INVALID": "entitlement envelope or verification input is invalid",
    "ENTITLEMENT_CONTRACT_UNSUPPORTED": "entitlement contract version is not supported",
    "ENTITLEMENT_ALGORITHM_UNSUPPORTED": "entitlement signature algorithm is not supported",
    "ENTITLEMENT_KEY_UNKNOWN": "entitlement key id is not present in the local trusted key registry",
    "ENTITLEMENT_KEY_REVOKED": "entitlement key id is revoked and must not verify tokens",
    "ENTITLEMENT_KEY_NOT_ACTIVE": "entitlement key id is not active and cannot issue new tokens",
    "ENTITLEMENT_SIGNATURE_INVALID": "HMAC-SHA256 signature does not match the local trusted key",
    "ENTITLEMENT_EXPIRED": "entitlement token has expired",
    "ENTITLEMENT_NOT_YET_VALID": "entitlement token is not yet valid",
    "ENTITLEMENT_TIME_WINDOW_INVALID": "entitlement token validity window is invalid",
}

ISOLATION_FAILURE_CODES: frozenset[str] = frozenset(
    {
        "ADAPTER_EXCEPTION",
        "ADAPTER_TIMEOUT",
        "ADAPTER_INVALID_RETURN",
        "TELEMETRY_REJECTED",
    }
)

_FROZEN = ConfigDict(extra="forbid", frozen=True)
_KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SUBJECT_PATTERN = re.compile(r"^[A-Za-z0-9._:@/-]{1,128}$")
_FEATURE_PATTERN = re.compile(r"^[a-z][a-z0-9._-]{0,63}$")
_SIGNATURE_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_SEMVER_PATTERN = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$")

# Defense-in-depth C6 guard against raw SQL fragments, comments, quotes, or credentials
# entering any string slot of opt-in telemetry.
_SQL_FRAGMENT_PATTERN = re.compile(
    r"(\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|MERGE|TRUNCATE|"
    r"FROM|WHERE|JOIN|UNION|INTO|TABLE|SCHEMA|COLUMN|VALUES|EXEC|EXECUTE|"
    r"PASSWORD|SECRET|CREDENTIAL|BEARER|API_KEY|ACCESS_TOKEN)\b"
    r"|--|/\*|\*/|[;'\"`\r\n\x00])",
    re.IGNORECASE,
)


class TelemetrySanitizationError(ValueError):
    """Raised fail-closed when opt-in telemetry violates allowlist or C6 sanitization rules."""


class AdapterHealthStatus(str, Enum):
    """Health and fault-isolation state of an optional control-plane adapter."""

    DISABLED = "DISABLED"
    ACTIVE = "ACTIVE"
    DEGRADED_ISOLATED = "DEGRADED_ISOLATED"


def _canonical_bytes(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _parse_iso_utc(value: str) -> datetime:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("timestamp must be a non-empty ISO-8601 string")
    if any(ord(ch) < 32 for ch in value):
        raise ValueError("timestamp must not contain control characters")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("timestamp must be timezone-aware")
    return parsed.astimezone(timezone.utc)


def _format_iso_utc(value: datetime) -> str:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _sign_hmac_sha256(secret: str, payload: Mapping[str, object]) -> str:
    return hmac.new(secret.encode("utf-8"), _canonical_bytes(payload), hashlib.sha256).hexdigest()


def _entitlement_signing_payload(
    *,
    contract_version: str,
    algorithm: str,
    key_id: str,
    subject: str,
    features: Sequence[str],
    issued_at: str,
    expires_at: str,
) -> dict[str, object]:
    return {
        "contractVersion": contract_version,
        "algorithm": algorithm,
        "keyId": key_id,
        "subject": subject,
        "features": list(features),
        "issuedAt": issued_at,
        "expiresAt": expires_at,
    }


def _reject_sql_or_identifier_leak(value: Any, *, field_label: str) -> str:
    if not isinstance(value, str):
        raise TelemetrySanitizationError(f"telemetry field '{field_label}' must be a string")
    if not value or value != value.strip():
        raise TelemetrySanitizationError(f"telemetry field '{field_label}' must be non-empty without surrounding whitespace")
    if any(ord(ch) < 32 for ch in value):
        raise TelemetrySanitizationError(f"telemetry field '{field_label}' contains control characters")
    if _SQL_FRAGMENT_PATTERN.search(value):
        raise TelemetrySanitizationError(
            f"telemetry field '{field_label}' rejected: potential SQL fragment or secret content"
        )
    return value


# --------------------------------------------------------------------------------------
# Local offline entitlement key registry and token models
# --------------------------------------------------------------------------------------


class EntitlementKey(BaseModel):
    """One locally held HMAC-SHA256 verification key.

    ``active`` keys may issue and verify; ``retired`` keys verify existing tokens during
    rotation; ``revoked`` keys fail closed for both issuance and verification.
    """

    model_config = _FROZEN

    keyId: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    secret: SecretStr
    state: Literal["active", "retired", "revoked"] = "active"

    @model_validator(mode="after")
    def _check_secret_length(self) -> "EntitlementKey":
        if len(self.secret.get_secret_value()) < MIN_ENTITLEMENT_KEY_SECRET_CHARS:
            raise ValueError(
                f"entitlement key secret must be at least {MIN_ENTITLEMENT_KEY_SECRET_CHARS} characters"
            )
        return self


class EntitlementKeyRegistry(BaseModel):
    """Caller-supplied local key registry for offline entitlement verification."""

    model_config = _FROZEN

    keys: tuple[EntitlementKey, ...] = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def _check_unique_key_ids(self) -> "EntitlementKeyRegistry":
        seen: set[str] = set()
        for key in self.keys:
            if key.keyId in seen:
                raise ValueError("entitlement key registry contains duplicate keyId")
            seen.add(key.keyId)
        return self

    def get(self, key_id: str) -> EntitlementKey | None:
        for key in self.keys:
            if key.keyId == key_id:
                return key
        return None


class EntitlementToken(BaseModel):
    """Signed offline local entitlement envelope (``control-plane-interop/v1``)."""

    model_config = _FROZEN

    contractVersion: str = Field(default=INTEROP_CONTRACT_VERSION, min_length=1, max_length=64)
    algorithm: str = Field(default=INTEROP_SIGNATURE_ALGORITHM, min_length=1, max_length=32)
    keyId: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    subject: str = Field(pattern=r"^[A-Za-z0-9._:@/-]{1,128}$")
    features: tuple[str, ...] = Field(default=(), max_length=64)
    issuedAt: str
    expiresAt: str
    signature: str = Field(pattern=r"^[0-9a-f]{64}$")

    @field_validator("features")
    @classmethod
    def _check_features(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        seen: set[str] = set()
        for item in value:
            if not _FEATURE_PATTERN.fullmatch(item):
                raise ValueError("feature name does not match allowlisted pattern")
            if item in seen:
                raise ValueError("features must be unique")
            seen.add(item)
        return value

    @field_validator("issuedAt", "expiresAt")
    @classmethod
    def _check_timestamp(cls, value: str) -> str:
        _parse_iso_utc(value)
        return value


class EntitlementVerificationResult(BaseModel):
    """Deterministic fail-closed result of offline local entitlement verification."""

    model_config = _FROZEN

    contractVersion: str = INTEROP_CONTRACT_VERSION
    verified: bool
    reasonCode: str
    reason: str
    keyId: str | None = None
    subject: str | None = None
    features: tuple[str, ...] = ()
    assuranceScope: str = INTEROP_ASSURANCE_SCOPE


def _failed_verification(reason_code: str) -> EntitlementVerificationResult:
    return EntitlementVerificationResult(
        contractVersion=INTEROP_CONTRACT_VERSION,
        verified=False,
        reasonCode=reason_code,
        reason=ENTITLEMENT_REASON_CODES[reason_code],
        keyId=None,
        subject=None,
        features=(),
        assuranceScope=INTEROP_ASSURANCE_SCOPE,
    )


def issue_local_entitlement(
    *,
    key_id: str,
    subject: str,
    features: Sequence[str],
    issued_at: datetime,
    expires_at: datetime,
    key_registry: EntitlementKeyRegistry,
) -> EntitlementToken:
    """Issue a signed offline :class:`EntitlementToken` using an active local key.

    Pure offline helper for caller-supplied local keys; never connects to any network
    and never affects community SQL parsing.
    """
    if not isinstance(key_registry, EntitlementKeyRegistry):
        raise ValueError("key_registry must be an EntitlementKeyRegistry")
    if not _KEY_ID_PATTERN.fullmatch(key_id):
        raise ValueError("invalid key_id")
    if not _SUBJECT_PATTERN.fullmatch(subject):
        raise ValueError("invalid subject")

    key = key_registry.get(key_id)
    if key is None:
        raise ValueError("ENTITLEMENT_KEY_UNKNOWN")
    if key.state == "revoked":
        raise ValueError("ENTITLEMENT_KEY_REVOKED")
    if key.state != "active":
        raise ValueError("ENTITLEMENT_KEY_NOT_ACTIVE")

    issued_iso = _format_iso_utc(issued_at)
    expires_iso = _format_iso_utc(expires_at)
    if _parse_iso_utc(expires_iso) <= _parse_iso_utc(issued_iso):
        raise ValueError("ENTITLEMENT_TIME_WINDOW_INVALID")

    normalized_features = tuple(features)
    if len(normalized_features) > 64 or len(set(normalized_features)) != len(normalized_features):
        raise ValueError("features must contain at most 64 unique entries")
    for feat in normalized_features:
        if not isinstance(feat, str) or not _FEATURE_PATTERN.fullmatch(feat):
            raise ValueError("feature name does not match allowlisted pattern")

    payload = _entitlement_signing_payload(
        contract_version=INTEROP_CONTRACT_VERSION,
        algorithm=INTEROP_SIGNATURE_ALGORITHM,
        key_id=key_id,
        subject=subject,
        features=normalized_features,
        issued_at=issued_iso,
        expires_at=expires_iso,
    )
    signature = _sign_hmac_sha256(key.secret.get_secret_value(), payload)
    return EntitlementToken(
        contractVersion=INTEROP_CONTRACT_VERSION,
        algorithm=INTEROP_SIGNATURE_ALGORITHM,
        keyId=key_id,
        subject=subject,
        features=normalized_features,
        issuedAt=issued_iso,
        expiresAt=expires_iso,
        signature=signature,
    )


def verify_local_entitlement(
    token: EntitlementToken | Mapping[str, Any],
    key_registry: EntitlementKeyRegistry,
    *,
    now: datetime | None = None,
) -> EntitlementVerificationResult:
    """Verify an :class:`EntitlementToken` deterministically and 100% offline.

    Fails closed on wrong contract version, unsupported algorithm, malformed envelope,
    invalid time window, unknown or revoked key, tampered payload/signature, expired
    token, or not-yet-valid token. Never raises unhandled exceptions for invalid token
    inputs and never disables or degrades community SQL parsing.
    """
    if not isinstance(key_registry, EntitlementKeyRegistry):
        return _failed_verification("ENTITLEMENT_INPUT_INVALID")

    if now is None:
        now_utc = datetime.now(timezone.utc)
    else:
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
            return _failed_verification("ENTITLEMENT_INPUT_INVALID")
        now_utc = now.astimezone(timezone.utc)

    # Inspect contractVersion / algorithm explicitly before general schema validation
    # so unsupported versions and algorithms return distinct, stable reason codes.
    if isinstance(token, Mapping):
        raw_version = token.get("contractVersion")
        if not isinstance(raw_version, str) or raw_version != INTEROP_CONTRACT_VERSION:
            return _failed_verification("ENTITLEMENT_CONTRACT_UNSUPPORTED")
        raw_algorithm = token.get("algorithm")
        if not isinstance(raw_algorithm, str) or raw_algorithm != INTEROP_SIGNATURE_ALGORITHM:
            return _failed_verification("ENTITLEMENT_ALGORITHM_UNSUPPORTED")
        try:
            parsed = EntitlementToken.model_validate(token)
        except ValidationError:
            return _failed_verification("ENTITLEMENT_INPUT_INVALID")
    elif isinstance(token, EntitlementToken):
        if token.contractVersion != INTEROP_CONTRACT_VERSION:
            return _failed_verification("ENTITLEMENT_CONTRACT_UNSUPPORTED")
        if token.algorithm != INTEROP_SIGNATURE_ALGORITHM:
            return _failed_verification("ENTITLEMENT_ALGORITHM_UNSUPPORTED")
        parsed = token
    else:
        return _failed_verification("ENTITLEMENT_INPUT_INVALID")

    try:
        issued_dt = _parse_iso_utc(parsed.issuedAt)
        expires_dt = _parse_iso_utc(parsed.expiresAt)
    except ValueError:
        return _failed_verification("ENTITLEMENT_INPUT_INVALID")

    if expires_dt <= issued_dt:
        return _failed_verification("ENTITLEMENT_TIME_WINDOW_INVALID")

    key = key_registry.get(parsed.keyId)
    if key is None:
        return _failed_verification("ENTITLEMENT_KEY_UNKNOWN")
    if key.state == "revoked":
        return _failed_verification("ENTITLEMENT_KEY_REVOKED")

    payload = _entitlement_signing_payload(
        contract_version=parsed.contractVersion,
        algorithm=parsed.algorithm,
        key_id=parsed.keyId,
        subject=parsed.subject,
        features=parsed.features,
        issued_at=parsed.issuedAt,
        expires_at=parsed.expiresAt,
    )
    expected_sig = _sign_hmac_sha256(key.secret.get_secret_value(), payload)
    if not _SIGNATURE_PATTERN.fullmatch(parsed.signature) or not hmac.compare_digest(expected_sig, parsed.signature):
        return _failed_verification("ENTITLEMENT_SIGNATURE_INVALID")

    if now_utc < issued_dt:
        return _failed_verification("ENTITLEMENT_NOT_YET_VALID")
    if now_utc >= expires_dt:
        return _failed_verification("ENTITLEMENT_EXPIRED")

    return EntitlementVerificationResult(
        contractVersion=INTEROP_CONTRACT_VERSION,
        verified=True,
        reasonCode="ENTITLEMENT_VERIFIED",
        reason=ENTITLEMENT_REASON_CODES["ENTITLEMENT_VERIFIED"],
        keyId=parsed.keyId,
        subject=parsed.subject,
        features=parsed.features,
        assuranceScope=INTEROP_ASSURANCE_SCOPE,
    )


# --------------------------------------------------------------------------------------
# Strictly sanitized opt-in telemetry (Constitution C6)
# --------------------------------------------------------------------------------------


class OptInUsageEvent(BaseModel):
    """Strictly sanitized aggregate usage event (``control-plane-interop/v1``).

    ``extra='forbid'`` enforces that raw SQL, table/column/schema identifiers, tenant
    secrets, credentials, and diagnostic fragments can never be attached.
    """

    model_config = _FROZEN

    contractVersion: Literal["control-plane-interop/v1"] = INTEROP_CONTRACT_VERSION
    eventType: Literal["parse.completed", "parse.failed", "parse.rejected"]
    dialect: Literal[
        "postgres",
        "mysql",
        "doris",
        "starrocks",
        "oracle",
        "spark",
        "hive",
        "tsql",
        "unknown",
    ]
    status: Literal["OK", "PARTIAL", "INCONCLUSIVE", "ERROR", "LIMIT_EXCEEDED"]
    statementCount: Annotated[int, Field(strict=True, ge=0)]
    edgeCount: Annotated[int, Field(strict=True, ge=0)]
    elapsedMs: float = Field(ge=0.0)
    parserVersion: str = Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$")
    occurredAt: str

    @field_validator("elapsedMs", mode="before")
    @classmethod
    def _check_elapsed_ms(cls, value: Any) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("elapsedMs must be a finite non-negative number")
        numeric = float(value)
        if not math.isfinite(numeric) or numeric < 0.0:
            raise ValueError("elapsedMs must be a finite non-negative number")
        return round(numeric, 3)

    @field_validator("occurredAt")
    @classmethod
    def _check_occurred_at(cls, value: str) -> str:
        _parse_iso_utc(value)
        return value


def validate_usage_event_payload(payload: Mapping[str, Any]) -> OptInUsageEvent:
    """Strictly validate an arbitrary mapping against the ``OptInUsageEvent`` contract.

    Fails closed (:class:`TelemetrySanitizationError`) if any extra/unexpected keys
    exist, if any string value contains SQL fragments or identifiers, or if any field
    falls outside the strict allowlist.
    """
    if not isinstance(payload, Mapping):
        raise TelemetrySanitizationError("telemetry payload must be a mapping")

    keys = set(payload.keys())
    extra_keys = keys - ALLOWED_USAGE_EVENT_FIELDS
    if extra_keys:
        raise TelemetrySanitizationError("unexpected or forbidden telemetry fields are not permitted")
    missing_keys = ALLOWED_USAGE_EVENT_FIELDS - keys
    if missing_keys:
        raise TelemetrySanitizationError("required telemetry fields are missing")

    for str_field in ("contractVersion", "eventType", "dialect", "status", "parserVersion", "occurredAt"):
        _reject_sql_or_identifier_leak(payload[str_field], field_label=str_field)

    raw_dialect = str(payload["dialect"])
    if raw_dialect != "unknown":
        canonical = normalize_dialect(raw_dialect)
        if canonical is None or canonical != raw_dialect:
            raise TelemetrySanitizationError("telemetry dialect is not in the canonical allowlist")

    if str(payload["eventType"]) not in ALLOWED_USAGE_EVENT_TYPES:
        raise TelemetrySanitizationError("telemetry eventType is not in the allowlist")
    if str(payload["status"]) not in ALLOWED_USAGE_STATUSES:
        raise TelemetrySanitizationError("telemetry status is not in the allowlist")
    if not _SEMVER_PATTERN.fullmatch(str(payload["parserVersion"])):
        raise TelemetrySanitizationError("telemetry parserVersion is not a valid semantic version")

    try:
        event = OptInUsageEvent.model_validate(dict(payload))
    except ValidationError as exc:
        raise TelemetrySanitizationError("telemetry payload failed strict contract validation") from exc

    if set(event.model_dump().keys()) != ALLOWED_USAGE_EVENT_FIELDS:
        raise TelemetrySanitizationError("telemetry payload fields diverged from allowlist")
    return event


def build_sanitized_usage_event(
    *,
    telemetry_opt_in: bool = False,
    event_type: str = "parse.completed",
    dialect: str = "unknown",
    status: str = "OK",
    statement_count: int = 0,
    edge_count: int = 0,
    elapsed_ms: float = 0.0,
    parser_version: str = PARSER_VERSION,
    occurred_at: datetime | str | None = None,
    response: ParseColumnResponse | None = None,
    extra_fields: Mapping[str, Any] | None = None,
    **unexpected_kwargs: Any,
) -> OptInUsageEvent | None:
    """Build a sanitized :class:`OptInUsageEvent` only when explicitly opted in.

    * Returns ``None`` when ``telemetry_opt_in`` is ``False`` (default opt-out).
    * Fails closed with :class:`TelemetrySanitizationError` if ``telemetry_opt_in`` is
      not a strict ``bool``, if any extra/unexpected fields are supplied, or if any
      argument contains SQL fragments, table/column identifiers, or out-of-allowlist
      values.
    * When ``response`` is supplied, extracts **only** canonical dialect, status,
      statement count, edge count, and parser version; raw SQL, table/column names,
      transform expressions, warnings, and diagnostics are never copied.
    """
    if not isinstance(telemetry_opt_in, bool):
        raise TelemetrySanitizationError("telemetry_opt_in must be a boolean")
    if telemetry_opt_in is False:
        return None

    if extra_fields is not None:
        if not isinstance(extra_fields, Mapping) or len(extra_fields) > 0:
            raise TelemetrySanitizationError("unexpected or forbidden telemetry fields are not permitted")
    if unexpected_kwargs:
        raise TelemetrySanitizationError("unexpected or forbidden telemetry fields are not permitted")

    if response is not None:
        if not isinstance(response, ParseColumnResponse):
            raise TelemetrySanitizationError("response must be a ParseColumnResponse")
        if response.evidence is not None:
            effective_dialect = normalize_dialect(response.evidence.dialect) or "unknown"
            effective_parser_version = response.evidence.parserVersion
            effective_statements = (
                response.evidence.statementCount
                if response.evidence.statementCount > 0
                else len(response.statements)
            )
        else:
            effective_dialect = normalize_dialect(dialect) or "unknown"
            effective_parser_version = PARSER_VERSION
            effective_statements = len(response.statements)
        effective_status = response.status if response.status in ALLOWED_USAGE_STATUSES else "ERROR"
        effective_edges = sum(len(stmt.edges) for stmt in response.statements)
    else:
        _reject_sql_or_identifier_leak(dialect, field_label="dialect")
        if dialect == "unknown":
            effective_dialect = "unknown"
        else:
            canonical_dialect = normalize_dialect(dialect)
            if canonical_dialect is None:
                raise TelemetrySanitizationError("telemetry dialect is not in the allowlist")
            effective_dialect = canonical_dialect
        effective_status = _reject_sql_or_identifier_leak(status, field_label="status")
        effective_statements = statement_count
        effective_edges = edge_count
        effective_parser_version = _reject_sql_or_identifier_leak(parser_version, field_label="parserVersion")

    effective_event_type = _reject_sql_or_identifier_leak(event_type, field_label="eventType")

    if occurred_at is None:
        occurred_iso = _format_iso_utc(datetime.now(timezone.utc))
    elif isinstance(occurred_at, datetime):
        try:
            occurred_iso = _format_iso_utc(occurred_at)
        except ValueError as exc:
            raise TelemetrySanitizationError("occurredAt must be a timezone-aware datetime") from exc
    elif isinstance(occurred_at, str):
        _reject_sql_or_identifier_leak(occurred_at, field_label="occurredAt")
        try:
            occurred_iso = _format_iso_utc(_parse_iso_utc(occurred_at))
        except ValueError as exc:
            raise TelemetrySanitizationError("occurredAt must be a valid timezone-aware ISO-8601 timestamp") from exc
    else:
        raise TelemetrySanitizationError("occurredAt must be a datetime or ISO-8601 string")

    candidate_payload: dict[str, Any] = {
        "contractVersion": INTEROP_CONTRACT_VERSION,
        "eventType": effective_event_type,
        "dialect": effective_dialect,
        "status": effective_status,
        "statementCount": effective_statements,
        "edgeCount": effective_edges,
        "elapsedMs": elapsed_ms,
        "parserVersion": effective_parser_version,
        "occurredAt": occurred_iso,
    }
    return validate_usage_event_payload(candidate_payload)


# --------------------------------------------------------------------------------------
# Optional adapter protocol, noop default, and strict fault-isolation wrapper
# --------------------------------------------------------------------------------------


@runtime_checkable
class ControlPlaneAdapter(Protocol):
    """Generic optional interoperability adapter protocol.

    Implementations live outside LineageKit core (e.g. in DataGovernance). Core
    LineageKit never requires an implementation to be installed or registered.
    """

    name: str

    def emit_usage_event(self, event: OptInUsageEvent) -> None:
        """Consume a strictly sanitized opt-in aggregate usage event."""

    def on_entitlement_verified(self, result: EntitlementVerificationResult) -> None:
        """Observe an offline entitlement verification result."""

    def health_status(self) -> AdapterHealthStatus:
        """Report current adapter health state."""


class NoopControlPlaneAdapter:
    """Default offline no-op control-plane adapter with zero side effects."""

    name: str = "noop"

    def emit_usage_event(self, event: OptInUsageEvent) -> None:
        return None

    def on_entitlement_verified(self, result: EntitlementVerificationResult) -> None:
        return None

    def health_status(self) -> AdapterHealthStatus:
        return AdapterHealthStatus.DISABLED


class AdapterIsolationStats(BaseModel):
    """Sanitized health and fault-isolation counters for :class:`IsolatedControlPlaneHook`."""

    model_config = _FROZEN

    status: AdapterHealthStatus
    telemetryOptIn: bool
    eventsEmitted: int = Field(ge=0)
    isolatedFailures: int = Field(ge=0)
    lastFailureCode: str | None = None


class IsolatedControlPlaneHook:
    """Fault- and timeout-isolating wrapper around an optional :class:`ControlPlaneAdapter`.

    Guarantees that exceptions, hangs/timeouts, or malformed return values from an
    optional adapter are caught, counted as :attr:`AdapterHealthStatus.DEGRADED_ISOLATED`,
    and **never** propagate to, alter, or disable community SQL parsing.
    """

    def __init__(
        self,
        adapter: ControlPlaneAdapter | None = None,
        *,
        telemetry_opt_in: bool = False,
        timeout_seconds: float = DEFAULT_ADAPTER_TIMEOUT_SECONDS,
    ) -> None:
        if not isinstance(telemetry_opt_in, bool):
            raise ValueError("telemetry_opt_in must be a boolean")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(float(timeout_seconds))
            or float(timeout_seconds) <= 0.0
        ):
            raise ValueError("timeout_seconds must be a finite positive number")

        self._adapter: ControlPlaneAdapter = adapter if adapter is not None else NoopControlPlaneAdapter()
        self._is_noop = isinstance(self._adapter, NoopControlPlaneAdapter)
        self._telemetry_opt_in = telemetry_opt_in
        self._timeout_seconds = float(timeout_seconds)
        self._lock = threading.Lock()
        self._status = AdapterHealthStatus.DISABLED if self._is_noop else AdapterHealthStatus.ACTIVE
        self._events_emitted = 0
        self._isolated_failures = 0
        self._last_failure_code: str | None = None

    @property
    def status(self) -> AdapterHealthStatus:
        with self._lock:
            return self._status

    @property
    def telemetry_opt_in(self) -> bool:
        return self._telemetry_opt_in

    @property
    def isolated_failures(self) -> int:
        with self._lock:
            return self._isolated_failures

    @property
    def events_emitted(self) -> int:
        with self._lock:
            return self._events_emitted

    def snapshot(self) -> AdapterIsolationStats:
        with self._lock:
            return AdapterIsolationStats(
                status=self._status,
                telemetryOptIn=self._telemetry_opt_in,
                eventsEmitted=self._events_emitted,
                isolatedFailures=self._isolated_failures,
                lastFailureCode=self._last_failure_code,
            )

    def _record_isolation_failure(self, failure_code: str) -> None:
        code = failure_code if failure_code in ISOLATION_FAILURE_CODES else "ADAPTER_EXCEPTION"
        with self._lock:
            self._isolated_failures += 1
            self._last_failure_code = code
            self._status = AdapterHealthStatus.DEGRADED_ISOLATED

    def _invoke_isolated(
        self,
        fn: Callable[[], Any],
        *,
        expect_type: type[Any] | None = None,
    ) -> tuple[bool, Any]:
        outcome: dict[str, Any] = {}

        def _runner() -> None:
            try:
                outcome["value"] = fn()
            except Exception:  # noqa: BLE001 - intentional isolation boundary
                outcome["failed"] = True

        worker = threading.Thread(target=_runner, daemon=True)
        worker.start()
        worker.join(timeout=self._timeout_seconds)
        if worker.is_alive():
            self._record_isolation_failure("ADAPTER_TIMEOUT")
            return False, None
        if outcome.get("failed"):
            self._record_isolation_failure("ADAPTER_EXCEPTION")
            return False, None

        value = outcome.get("value")
        if expect_type is None:
            if value is not None:
                self._record_isolation_failure("ADAPTER_INVALID_RETURN")
                return False, None
            return True, None

        if not isinstance(value, expect_type):
            self._record_isolation_failure("ADAPTER_INVALID_RETURN")
            return False, None
        return True, value

    def probe_health(self) -> AdapterHealthStatus:
        """Query optional adapter health under strict fault isolation."""
        if self._is_noop:
            return AdapterHealthStatus.DISABLED
        ok, reported = self._invoke_isolated(
            lambda: self._adapter.health_status(),
            expect_type=AdapterHealthStatus,
        )
        if not ok:
            return AdapterHealthStatus.DEGRADED_ISOLATED
        with self._lock:
            if self._isolated_failures > 0:
                return AdapterHealthStatus.DEGRADED_ISOLATED
            return reported

    def emit_usage_event(self, event: OptInUsageEvent) -> bool:
        """Emit a validated opt-in usage event to the optional adapter with full isolation."""
        if not self._telemetry_opt_in or self._is_noop:
            return False
        if not isinstance(event, OptInUsageEvent):
            self._record_isolation_failure("TELEMETRY_REJECTED")
            return False

        ok, _ = self._invoke_isolated(lambda: self._adapter.emit_usage_event(event))
        if ok:
            with self._lock:
                self._events_emitted += 1
            return True
        return False

    def record_parse_result(
        self,
        response: ParseColumnResponse,
        *,
        elapsed_ms: float = 0.0,
        event_type: str = "parse.completed",
        occurred_at: datetime | None = None,
    ) -> OptInUsageEvent | None:
        """Build and optionally emit a sanitized usage event from a parse response.

        Never raises and never modifies ``response``.
        """
        if not self._telemetry_opt_in:
            return None
        try:
            event = build_sanitized_usage_event(
                telemetry_opt_in=True,
                event_type=event_type,
                elapsed_ms=elapsed_ms,
                occurred_at=occurred_at,
                response=response,
            )
        except Exception:  # noqa: BLE001 - isolate telemetry failures from community parsing
            self._record_isolation_failure("TELEMETRY_REJECTED")
            return None
        if event is None:
            return None
        self.emit_usage_event(event)
        return event

    def verify_entitlement(
        self,
        token: EntitlementToken | Mapping[str, Any],
        key_registry: EntitlementKeyRegistry,
        *,
        now: datetime | None = None,
    ) -> EntitlementVerificationResult:
        """Run pure offline entitlement verification and isolate optional adapter notifications."""
        result = verify_local_entitlement(token, key_registry, now=now)
        if not self._is_noop:
            self._invoke_isolated(lambda: self._adapter.on_entitlement_verified(result))
        return result

    def parse_with_optional_telemetry(
        self,
        request: ParseColumnRequest,
        *,
        limits: ExecutionLimits | None = None,
    ) -> ParseColumnResponse:
        """Run community offline SQL parsing while fully isolating optional telemetry hooks.

        Community :func:`parse_column_lineage` executes unmodified and its exact
        :class:`ParseColumnResponse` is always returned even if the optional adapter
        raises, hangs, or returns invalid data.
        """
        started = time.perf_counter()
        response = parse_column_lineage(request, limits=limits)
        elapsed_ms = max(0.0, (time.perf_counter() - started) * 1000.0)
        if self._telemetry_opt_in and not self._is_noop:
            event_type = "parse.failed" if response.status == "ERROR" else "parse.completed"
            self.record_parse_result(response, elapsed_ms=elapsed_ms, event_type=event_type)
        return response


def describe_interop_contract() -> dict[str, Any]:
    """Return static contract discovery metadata for ``control-plane-interop/v1``."""
    schema_path = Path(__file__).resolve().parent.parent / INTEROP_SCHEMA_RELATIVE_PATH
    return {
        "contractVersion": INTEROP_CONTRACT_VERSION,
        "schemaPath": INTEROP_SCHEMA_RELATIVE_PATH,
        "schemaPresent": schema_path.is_file(),
        "signatureAlgorithm": INTEROP_SIGNATURE_ALGORITHM,
        "assuranceScope": INTEROP_ASSURANCE_SCOPE,
        "productionSigning": INTEROP_PRODUCTION_SIGNING,
        "ownershipBoundary": INTEROP_OWNERSHIP_BOUNDARY,
        "offlineCoreRequired": True,
        "telemetryDefaultOptIn": False,
        "allowedUsageEventFields": sorted(ALLOWED_USAGE_EVENT_FIELDS),
        "allowedUsageEventTypes": list(ALLOWED_USAGE_EVENT_TYPES),
        "allowedUsageDialects": list(ALLOWED_USAGE_DIALECTS),
        "allowedUsageStatuses": list(ALLOWED_USAGE_STATUSES),
        "healthStatuses": [status.value for status in AdapterHealthStatus],
        "reasonCodes": dict(ENTITLEMENT_REASON_CODES),
    }


__all__ = [
    "ALLOWED_USAGE_DIALECTS",
    "ALLOWED_USAGE_EVENT_FIELDS",
    "ALLOWED_USAGE_EVENT_TYPES",
    "ALLOWED_USAGE_STATUSES",
    "DEFAULT_ADAPTER_TIMEOUT_SECONDS",
    "ENTITLEMENT_REASON_CODES",
    "INTEROP_ASSURANCE_SCOPE",
    "INTEROP_CONTRACT_VERSION",
    "INTEROP_OWNERSHIP_BOUNDARY",
    "INTEROP_PRODUCTION_SIGNING",
    "INTEROP_SCHEMA_RELATIVE_PATH",
    "INTEROP_SIGNATURE_ALGORITHM",
    "ISOLATION_FAILURE_CODES",
    "MIN_ENTITLEMENT_KEY_SECRET_CHARS",
    "AdapterHealthStatus",
    "AdapterIsolationStats",
    "ControlPlaneAdapter",
    "EntitlementKey",
    "EntitlementKeyRegistry",
    "EntitlementToken",
    "EntitlementVerificationResult",
    "IsolatedControlPlaneHook",
    "NoopControlPlaneAdapter",
    "OptInUsageEvent",
    "TelemetrySanitizationError",
    "build_sanitized_usage_event",
    "describe_interop_contract",
    "issue_local_entitlement",
    "validate_usage_event_payload",
    "verify_local_entitlement",
]
