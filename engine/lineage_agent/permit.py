"""Versioned fail-closed execution authorization (``execution-permit/v1``).

An :class:`ExecutionPermit` is a short-lived, single-use authorization that binds the
*exact* SQL bytes digest and typed-parameter digest, target, principal, tenant, policy
snapshot identity, schema identity, session semantics, audience, issue/expiry instants,
key id and nonce, and seals the envelope with HMAC-SHA256 over a caller-supplied
trusted key registry.

Design constraints (constitution C1-C10 and the M7 guardrail change graph):

* LineageKit **never executes SQL** and never connects to a database or the network.
  The permit is authorization evidence only. Production enforcement belongs to an
  external executor that owns database privileges and a transaction-bound recheck;
  this module does not claim enforcement. The reference mock executor lives in
  :mod:`lineage_agent.mock_executor` and is explicitly a harness, not a database.
* Issuance requires a ``policy-decision/v1`` ``ALLOW`` for a read-only statement, a
  trusted principal and tenant, and an authoritative, complete, fresh metadata
  snapshot from a host-authorized provider. ``DENY``, ``NEED_CONTEXT``, parse errors,
  write statements, dynamic SQL, unsupported sessions and stale/untrusted metadata
  never yield a permit.
* Verification checks signature, audience, tenant/principal/target binding, exact
  SQL/parameter substitution, session semantics, expiry, policy/schema currency and
  revocation, then atomically consumes the nonce. Replay (including concurrent
  replay) and an unavailable nonce store fail closed.
* HMAC-SHA256 with locally held keys is **local-integrity authorization only**. It is
  not production PKI signing; Ed25519/PKI signing and key custody are an explicit
  follow-up, recorded in every permit (:class:`PermitAssurance`) and in the contract
  discovery payload.
* Digests are reproducibility fingerprints, not anonymization. Raw SQL text and raw
  parameter values are never stored in a permit, a reason, a verification result or
  evidence; only their canonical digests are bound.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import secrets
import threading
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Literal, Sequence

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)

from .limits import ExecutionLimits
from .metadata import MetadataSnapshot
from .parser import sql_hash
from .policy import (
    PolicyEvaluationRequest,
    PolicySnapshot,
    TrustedPrincipal,
    evaluate_policy,
)

PERMIT_CONTRACT_VERSION = "execution-permit/v1"
PERMIT_SIGNATURE_ALGORITHM = "HMAC-SHA256"
PERMIT_ASSURANCE_SCOPE = "local-integrity-authorization"
PERMIT_PRODUCTION_SIGNING = "not-implemented"
PERMIT_ENFORCEMENT_BOUNDARY = (
    "external-executor-only: LineageKit issues and verifies authorization evidence but "
    "never executes SQL; the production executor owns database privileges and a "
    "transaction-bound recheck"
)
DEFAULT_PERMIT_TTL_SECONDS = 60
MAX_PERMIT_TTL_SECONDS = 300
PERMIT_FUTURE_SKEW_SECONDS = 60
MIN_KEY_SECRET_CHARS = 32
MAX_AUDIENCE_ENTRIES = 8
MAX_PARAMETERS = 64
MAX_PARAMETER_STRING_CHARS = 65_536
MAX_AUDIENCE_CHARS = 128

# Versioned, sanitized reason codes. Every code maps to static text; no SQL text,
# identifier, tenant, target, parameter value or key material is ever interpolated.
PERMIT_REASON_CODES: dict[str, str] = {
    "PERMIT_ISSUED": "permit was issued for an ALLOW decision over fresh trusted metadata",
    "PERMIT_VERIFIED": "permit signature, bindings, currency and validity are verified",
    "PERMIT_ACCEPTED": "permit verified and its nonce was consumed exactly once",
    "PERMIT_POLICY_DENIED": "trusted policy denied execution authorization",
    "PERMIT_POLICY_NEED_CONTEXT": "trusted policy context is incomplete; cannot authorize execution",
    "PERMIT_POLICY_ERROR": "SQL could not be analyzed for authorization; failing closed",
    "PERMIT_DYNAMIC_SQL_DENIED": "dynamic SQL makes static authorization impossible",
    "PERMIT_WRITE_DENIED": "execution permits are issued only for read-only statements",
    "PERMIT_INPUT_INVALID": "permit issuance or verification input is invalid",
    "PERMIT_PARAMETER_UNSUPPORTED": "typed execution parameters are invalid or unsupported",
    "PERMIT_SESSION_UNSUPPORTED": "execution session is not a supported read-only session",
    "PERMIT_METADATA_ABSENT": "no authoritative metadata context is available for the permit scope",
    "PERMIT_METADATA_PARTIAL": "metadata context is partial and cannot ground execution authorization",
    "PERMIT_METADATA_STALE": "metadata context is stale and cannot ground execution authorization",
    "PERMIT_METADATA_UNTRUSTED": "metadata context is not authoritative for protected decisions",
    "PERMIT_METADATA_SCOPE_MISMATCH": "metadata context does not match the permit tenant, target or version",
    "PERMIT_KEY_UNKNOWN": "permit key id is not present in the trusted key registry",
    "PERMIT_KEY_NOT_ACTIVE": "key id is retired or revoked and must not issue new permits",
    "PERMIT_KEY_REVOKED": "key id is revoked and must not verify permits",
    "PERMIT_SIGNATURE_INVALID": "HMAC-SHA256 signature does not match the trusted key",
    "PERMIT_CONTRACT_UNSUPPORTED": "permit contract version is not supported",
    "PERMIT_AUDIENCE_MISMATCH": "permit audience does not include the verifying executor",
    "PERMIT_TENANT_MISMATCH": "permit tenant does not match the authorized tenant",
    "PERMIT_TARGET_MISMATCH": "permit target does not match the authorized target",
    "PERMIT_PRINCIPAL_MISMATCH": "trusted principal does not match the permit principal",
    "PERMIT_SQL_SUBSTITUTION": "exact SQL bytes digest does not match the permit",
    "PERMIT_PARAMETER_SUBSTITUTION": "typed parameter digest or count does not match the permit",
    "PERMIT_SESSION_MISMATCH": "execution session does not match the permit session semantics",
    "PERMIT_EXPIRED": "permit has expired",
    "PERMIT_NOT_YET_VALID": "permit issue time is in the future",
    "PERMIT_REVOKED": "permit nonce is revoked",
    "PERMIT_POLICY_STALE": "permit policy identity is not the current trusted policy snapshot",
    "PERMIT_SCHEMA_STALE": "permit schema identity is not the current trusted schema identity",
    "PERMIT_REPLAYED": "permit nonce was already consumed",
    "PERMIT_NONCE_STORE_UNAVAILABLE": "nonce store is unavailable; replay safety cannot be proven",
    "PERMIT_EXECUTOR_DIRECT_PATH_FORBIDDEN": "the mock executor refuses any path that bypasses permit verification",
    "PERMIT_EXECUTOR_RECHECK_FAILED": "policy or schema changed before the executor transaction bound the permit",
    "PERMIT_EXECUTOR_NOT_READY": "executor trusted policy, schema or revocation state is unavailable",
}

_FROZEN = ConfigDict(extra="forbid", frozen=True)
_PENDING_SIGNATURE = "0" * 64


class PermitError(Exception):
    """Typed permit failure with a stable reason code and a sanitized message."""

    def __init__(self, code: str, message: str | None = None) -> None:
        if code not in PERMIT_REASON_CODES:
            raise ValueError("unsupported permit reason code")
        text = message or PERMIT_REASON_CODES[code]
        if not text or "\n" in text:
            raise ValueError("permit error message must be a single non-empty line")
        super().__init__(text)
        self.code = code
        self.message = text


class NonceStoreUnavailable(Exception):
    """The nonce store cannot prove single use; callers must fail closed."""


def _canonical_bytes(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _canonical_sha256(obj: object) -> str:
    return hashlib.sha256(_canonical_bytes(obj)).hexdigest()


def _iso_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def _normalize_instant(value: datetime | None) -> datetime:
    instant = value or datetime.now(timezone.utc)
    if instant.tzinfo is None:
        raise PermitError("PERMIT_INPUT_INVALID")
    return instant.astimezone(timezone.utc)


def _bounded_identity(value: str, limit: int, field: str) -> str:
    if not value or len(value) > limit:
        raise ValueError(f"{field} must be between 1 and {limit} characters")
    if value != value.strip():
        raise ValueError(f"{field} must not have surrounding whitespace")
    if any(ord(char) < 32 for char in value):
        raise ValueError(f"{field} must not contain control characters")
    return value


# --------------------------------------------------------------------------------------
# Trusted key registry
# --------------------------------------------------------------------------------------


class PermitKey(BaseModel):
    """One trusted HMAC key.

    ``active`` keys issue and verify; ``retired`` keys verify history but never issue;
    ``revoked`` keys verify nothing.
    """

    model_config = _FROZEN

    keyId: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    secret: SecretStr
    state: Literal["active", "retired", "revoked"] = "active"

    @model_validator(mode="after")
    def _check_secret(self) -> "PermitKey":
        if len(self.secret.get_secret_value()) < MIN_KEY_SECRET_CHARS:
            raise ValueError(f"key secret must be at least {MIN_KEY_SECRET_CHARS} characters")
        return self


class PermitKeyRegistry(BaseModel):
    """Caller-supplied trusted keys. Rotation keeps retired keys for verification."""

    model_config = _FROZEN

    keys: tuple[PermitKey, ...] = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def _unique_ids(self) -> "PermitKeyRegistry":
        identifiers = [key.keyId for key in self.keys]
        if len(set(identifiers)) != len(identifiers):
            raise ValueError("key registry contains duplicate key ids")
        return self

    def verification_key(self, key_id: str) -> PermitKey:
        for key in self.keys:
            if key.keyId == key_id:
                if key.state == "revoked":
                    raise PermitError("PERMIT_KEY_REVOKED")
                return key
        raise PermitError("PERMIT_KEY_UNKNOWN")

    def signing_key(self, key_id: str) -> PermitKey:
        key = self.verification_key(key_id)
        if key.state != "active":
            raise PermitError("PERMIT_KEY_NOT_ACTIVE")
        return key


# --------------------------------------------------------------------------------------
# Typed parameters and identity models
# --------------------------------------------------------------------------------------

ParameterType = Literal["null", "boolean", "integer", "number", "string"]


class PermitParameter(BaseModel):
    """One typed execution parameter. Only its canonical digest is bound into a permit.

    The raw value is deliberately not stored in the permit envelope; it exists only in
    the issuer/verifier process and in the external executor's parameter binding.
    """

    model_config = _FROZEN

    name: str | None = Field(default=None, max_length=128)
    type: ParameterType
    value: str | bool | int | float | None = None

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _bounded_identity(value, 128, "parameter name")

    @model_validator(mode="after")
    def _value_matches_type(self) -> "PermitParameter":
        value = self.value
        if self.type == "null":
            matches = value is None
        elif self.type == "boolean":
            matches = isinstance(value, bool)
        elif self.type == "integer":
            matches = isinstance(value, int) and not isinstance(value, bool) and abs(value) <= 2**63 - 1
        elif self.type == "number":
            matches = (
                isinstance(value, (int, float))
                and not isinstance(value, bool)
                and math.isfinite(float(value))
            )
        else:
            matches = isinstance(value, str) and len(value) <= MAX_PARAMETER_STRING_CHARS
        if not matches:
            raise ValueError("parameter value does not match its declared type")
        return self


def compute_parameter_digest(parameters: Sequence[PermitParameter]) -> str:
    """Canonical SHA-256 over the ordered typed parameters (names, types and values)."""
    return _canonical_sha256(
        [{"name": item.name, "type": item.type, "value": item.value} for item in parameters]
    )


class PermitSubject(BaseModel):
    """Principal/tenant/target binding of the authorization."""

    model_config = _FROZEN

    tenant: str
    target: str
    principal: TrustedPrincipal

    @field_validator("tenant")
    @classmethod
    def _validate_tenant(cls, value: str) -> str:
        return _bounded_identity(value, 128, "tenant")

    @field_validator("target")
    @classmethod
    def _validate_target(cls, value: str) -> str:
        return _bounded_identity(value, 256, "target")

    @model_validator(mode="after")
    def _principal_tenant(self) -> "PermitSubject":
        if self.principal.tenantId is not None and self.principal.tenantId != self.tenant:
            raise ValueError("principal tenant does not match the permit tenant")
        return self


class PermitPolicyIdentity(BaseModel):
    """Trusted policy snapshot identity bound by the permit."""

    model_config = _FROZEN

    policyId: str = Field(min_length=1, max_length=128)
    policyVersion: str = Field(min_length=1, max_length=64)
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")


class PermitSchemaIdentity(BaseModel):
    """Trusted schema snapshot identity bound by the permit."""

    model_config = _FROZEN

    version: str
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")

    @field_validator("version")
    @classmethod
    def _validate_version(cls, value: str) -> str:
        return _bounded_identity(value, 256, "schema version")


SessionMode = Literal["single-statement", "read-only-transaction"]


class PermitSession(BaseModel):
    """Execution session semantics bound by the permit.

    Only read-only single statements and read-only transactions are supported; a
    session change at the executor is a verification failure, never a silent update.
    """

    model_config = _FROZEN

    sessionId: str
    mode: SessionMode = "single-statement"
    readOnly: Literal[True] = True

    @field_validator("sessionId")
    @classmethod
    def _validate_session(cls, value: str) -> str:
        return _bounded_identity(value, 128, "session id")


class PermitAssurance(BaseModel):
    """Explicit statement of what the signature does and does not prove."""

    model_config = _FROZEN

    integrity: Literal["HMAC-SHA256"] = "HMAC-SHA256"
    scope: Literal["local-integrity-authorization"] = "local-integrity-authorization"
    productionSigning: Literal["not-implemented"] = "not-implemented"
    enforcement: str = PERMIT_ENFORCEMENT_BOUNDARY
    note: str = (
        "HMAC-SHA256 with a caller-supplied trusted key registry proves local integrity "
        "of the authorization only; it is not production PKI signing and does not grant "
        "database privileges. Ed25519/PKI signing and key custody are a follow-up. A "
        "permit is enforceable only by an external executor that verifies and consumes "
        "it inside its own transaction; LineageKit never executes SQL."
    )


class PermitSignature(BaseModel):
    """Detached key id plus the HMAC-SHA256 value over the canonical permit payload."""

    model_config = _FROZEN

    algorithm: Literal["HMAC-SHA256"] = "HMAC-SHA256"
    keyId: str
    value: str = Field(pattern=r"^[0-9a-f]{64}$")


# --------------------------------------------------------------------------------------
# Permit envelope
# --------------------------------------------------------------------------------------


class ExecutionPermit(BaseModel):
    """ExecutionPermit v1: signed short-lived single-use authorization."""

    model_config = _FROZEN

    contractVersion: str = PERMIT_CONTRACT_VERSION
    subject: PermitSubject
    policy: PermitPolicyIdentity
    schemaIdentity: PermitSchemaIdentity
    session: PermitSession
    sqlDigest: str = Field(pattern=r"^[0-9a-f]{64}$")
    parameterDigest: str = Field(pattern=r"^[0-9a-f]{64}$")
    parameterCount: int = Field(ge=0, le=MAX_PARAMETERS)
    audience: list[str] = Field(min_length=1, max_length=MAX_AUDIENCE_ENTRIES)
    issuedAt: datetime
    expiresAt: datetime
    keyId: str
    nonce: str
    signature: PermitSignature
    assurance: PermitAssurance = Field(default_factory=PermitAssurance)

    @field_validator("audience")
    @classmethod
    def _validate_audience(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("audience entries must be unique")
        for entry in value:
            _bounded_identity(entry, MAX_AUDIENCE_CHARS, "audience entry")
            if entry == "*" or any(char.isspace() for char in entry):
                raise ValueError("audience entries must be explicit and contain no whitespace")
        return value

    @field_validator("issuedAt", "expiresAt")
    @classmethod
    def _require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("timestamps must include a timezone offset")
        return value

    @field_validator("nonce")
    @classmethod
    def _validate_nonce(cls, value: str) -> str:
        if not 8 <= len(value) <= 128:
            raise ValueError("nonce must be 8 to 128 characters")
        if any(char.isspace() or ord(char) < 32 for char in value):
            raise ValueError("nonce must not contain whitespace or control characters")
        return value

    @model_validator(mode="after")
    def _check_validity_window(self) -> "ExecutionPermit":
        lifetime = (self.expiresAt - self.issuedAt).total_seconds()
        if lifetime <= 0:
            raise ValueError("permit expiry must be after issue time")
        if lifetime > MAX_PERMIT_TTL_SECONDS:
            raise ValueError(f"permit lifetime must not exceed {MAX_PERMIT_TTL_SECONDS} seconds")
        return self


class PermitVerification(BaseModel):
    """Offline verification outcome of one execution permit."""

    model_config = _FROZEN

    contractVersion: str = PERMIT_CONTRACT_VERSION
    status: Literal["VERIFIED", "REJECTED"]
    signature: Literal["VERIFIED", "REJECTED", "UNKNOWN_KEY"]
    bindings: Literal["MATCH", "MISMATCH"]
    currency: Literal["CURRENT", "STALE"]
    validity: Literal["VALID", "EXPIRED", "NOT_YET_VALID"]
    keyId: str
    reasonCodes: list[str] = Field(default_factory=list)
    reasonDetails: list[str] = Field(default_factory=list)


class PermitConsumption(BaseModel):
    """Atomic verification + nonce-consumption outcome."""

    model_config = _FROZEN

    contractVersion: str = PERMIT_CONTRACT_VERSION
    status: Literal["ACCEPTED", "REJECTED"]
    replay: Literal["CONSUMED", "REPLAYED", "STORE_UNAVAILABLE", "NOT_ATTEMPTED"]
    keyId: str
    verification: PermitVerification
    reasonCodes: list[str] = Field(default_factory=list)
    reasonDetails: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------------------------
# Nonce stores
# --------------------------------------------------------------------------------------


class NonceStore(ABC):
    """Atomic single-use nonce store interface.

    ``consume`` MUST be atomic: concurrent calls for the same nonce return ``True``
    exactly once and ``False`` for every other caller. Any inability to decide or
    persist must raise :class:`NonceStoreUnavailable`; callers fail closed.
    """

    @abstractmethod
    def consume(self, nonce: str, *, expires_at: datetime) -> bool:
        """Return True exactly once for a nonce; False for a replay."""


class InMemoryNonceStore(NonceStore):
    """Bounded in-process nonce store. Not shared across processes."""

    def __init__(self, *, max_entries: int = 4_096) -> None:
        if not isinstance(max_entries, int) or isinstance(max_entries, bool) or max_entries < 1:
            raise ValueError("max_entries must be a positive integer")
        self._max_entries = max_entries
        self._entries: dict[str, datetime] = {}
        self._lock = threading.Lock()

    def consume(self, nonce: str, *, expires_at: datetime) -> bool:
        if not isinstance(nonce, str) or not nonce:
            raise NonceStoreUnavailable("nonce is invalid")
        with self._lock:
            if nonce in self._entries:
                return False
            if len(self._entries) >= self._max_entries:
                raise NonceStoreUnavailable("nonce store is at capacity")
            self._entries[nonce] = expires_at.astimezone(timezone.utc)
            return True

    def count(self) -> int:
        with self._lock:
            return len(self._entries)


class FileNonceStore(NonceStore):
    """Directory-backed atomic nonce store for separate processes.

    A nonce is claimed with ``O_CREAT | O_EXCL`` so two processes cannot both win.
    The current time is not used to recycle entries: an expired permit is already
    rejected by verification, and retaining the marker keeps replay detection
    monotonic. Any filesystem error raises :class:`NonceStoreUnavailable`.
    """

    def __init__(self, directory: str | Path) -> None:
        self._directory = Path(directory)

    @property
    def directory(self) -> Path:
        return self._directory

    def _marker(self, nonce: str) -> Path:
        return self._directory / f"{hashlib.sha256(nonce.encode('utf-8')).hexdigest()}.nonce"

    def consume(self, nonce: str, *, expires_at: datetime) -> bool:
        if not isinstance(nonce, str) or not nonce:
            raise NonceStoreUnavailable("nonce is invalid")
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            self._directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not self._directory.is_dir():
                raise NonceStoreUnavailable("nonce store path is not a directory")
        except FileExistsError as err:
            raise NonceStoreUnavailable("nonce store path is not a directory") from err
        except OSError as err:
            raise NonceStoreUnavailable("nonce store is unavailable") from err
        try:
            marker = self._marker(nonce)
            descriptor = os.open(marker, flags, 0o600)
        except FileExistsError:
            return False
        except OSError as err:
            raise NonceStoreUnavailable("nonce store is unavailable") from err
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(_iso_utc(expires_at).encode("utf-8") + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
        except OSError as err:
            try:
                marker.unlink(missing_ok=True)
            except OSError:
                pass
            raise NonceStoreUnavailable("nonce store is unavailable") from err
        return True

    def count(self) -> int:
        try:
            return sum(1 for _ in self._directory.glob("*.nonce"))
        except OSError as err:
            raise NonceStoreUnavailable("nonce store is unavailable") from err


# --------------------------------------------------------------------------------------
# Signing
# --------------------------------------------------------------------------------------


def _permit_payload(permit: ExecutionPermit) -> dict[str, object]:
    """Everything the signature binds; the detached signature is excluded."""
    return {
        "contractVersion": permit.contractVersion,
        "subject": permit.subject.model_dump(mode="json"),
        "policy": permit.policy.model_dump(mode="json"),
        "schemaIdentity": permit.schemaIdentity.model_dump(mode="json"),
        "session": permit.session.model_dump(mode="json"),
        "sqlDigest": permit.sqlDigest,
        "parameterDigest": permit.parameterDigest,
        "parameterCount": permit.parameterCount,
        "audience": list(permit.audience),
        "issuedAt": _iso_utc(permit.issuedAt),
        "expiresAt": _iso_utc(permit.expiresAt),
        "keyId": permit.keyId,
        "nonce": permit.nonce,
        "assurance": permit.assurance.model_dump(mode="json"),
    }


def _sign(key: PermitKey, message: bytes) -> str:
    return hmac.new(key.secret.get_secret_value().encode("utf-8"), message, hashlib.sha256).hexdigest()


def _signature_matches(key: PermitKey, message: bytes, value: str) -> bool:
    return hmac.compare_digest(_sign(key, message), value)


# --------------------------------------------------------------------------------------
# Issuance
# --------------------------------------------------------------------------------------


def _require_parameters(parameters: Sequence[PermitParameter]) -> list[PermitParameter]:
    if isinstance(parameters, (str, bytes)) or not isinstance(parameters, Sequence):
        raise PermitError("PERMIT_PARAMETER_UNSUPPORTED")
    if len(parameters) > MAX_PARAMETERS:
        raise PermitError("PERMIT_PARAMETER_UNSUPPORTED")
    if not all(isinstance(item, PermitParameter) for item in parameters):
        raise PermitError("PERMIT_PARAMETER_UNSUPPORTED")
    return list(parameters)


def _check_metadata(metadata: MetadataSnapshot, *, tenant: str, target: str, issued_at: datetime) -> None:
    if not isinstance(metadata, MetadataSnapshot):
        raise TypeError("metadata must be a validated MetadataSnapshot")
    if metadata.tenant != tenant or metadata.target != target:
        raise PermitError("PERMIT_METADATA_SCOPE_MISMATCH")
    if not metadata.authoritative:
        raise PermitError("PERMIT_METADATA_UNTRUSTED")
    if metadata.completeness == "absent":
        raise PermitError("PERMIT_METADATA_ABSENT")
    if metadata.completeness != "complete":
        raise PermitError("PERMIT_METADATA_PARTIAL")
    if metadata.freshness.state != "fresh":
        raise PermitError("PERMIT_METADATA_STALE")
    generated_at = metadata.provenance.generatedAt.astimezone(timezone.utc)
    age = (issued_at - generated_at).total_seconds()
    if age < -PERMIT_FUTURE_SKEW_SECONDS:
        raise PermitError("PERMIT_METADATA_STALE")
    if age > metadata.freshness.maxAgeSeconds:
        raise PermitError("PERMIT_METADATA_STALE")


def issue_execution_permit(
    request: PolicyEvaluationRequest,
    *,
    tenant: str,
    target: str,
    principal: TrustedPrincipal | None,
    policy: PolicySnapshot,
    metadata: MetadataSnapshot,
    session: PermitSession,
    audience: Sequence[str],
    keys: PermitKeyRegistry,
    key_id: str,
    parameters: Sequence[PermitParameter] = (),
    issued_at: datetime | None = None,
    ttl_seconds: int = DEFAULT_PERMIT_TTL_SECONDS,
    nonce: str | None = None,
    limits: ExecutionLimits | None = None,
) -> ExecutionPermit:
    """Issue a signed permit, or raise :class:`PermitError` with a stable reason code.

    All trusted inputs (policy, principal, metadata, session, audience, keys) must
    come from a trusted adapter boundary, never from an untrusted SQL request.
    """
    if not isinstance(request, PolicyEvaluationRequest):
        raise TypeError("request must be a validated PolicyEvaluationRequest")
    if not isinstance(policy, PolicySnapshot):
        raise TypeError("policy must be a validated PolicySnapshot")
    if principal is not None and not isinstance(principal, TrustedPrincipal):
        raise TypeError("principal must be a validated TrustedPrincipal")
    if not isinstance(session, PermitSession):
        raise PermitError("PERMIT_SESSION_UNSUPPORTED")
    if not isinstance(keys, PermitKeyRegistry):
        raise TypeError("keys must be a validated PermitKeyRegistry")
    if not isinstance(ttl_seconds, int) or isinstance(ttl_seconds, bool):
        raise PermitError("PERMIT_INPUT_INVALID")
    if not 1 <= ttl_seconds <= MAX_PERMIT_TTL_SECONDS:
        raise PermitError("PERMIT_INPUT_INVALID")

    typed_parameters = _require_parameters(parameters)
    issued = _normalize_instant(issued_at)
    _check_metadata(metadata, tenant=tenant, target=target, issued_at=issued)

    report = evaluate_policy(request, policy, principal=principal, limits=limits)
    if report.parseStatus == "ERROR" or report.decision == "DENY":
        if "POLICY_DENIED_DYNAMIC_SQL" in report.reasonCodes:
            raise PermitError("PERMIT_DYNAMIC_SQL_DENIED")
        raise PermitError("PERMIT_POLICY_ERROR" if report.parseStatus == "ERROR" else "PERMIT_POLICY_DENIED")
    if report.decision == "NEED_CONTEXT":
        raise PermitError("PERMIT_POLICY_NEED_CONTEXT")
    if report.parseStatus != "OK" or not report.statements:
        raise PermitError("PERMIT_POLICY_ERROR")
    if any(
        statement.operation != "SELECT"
        or statement.decision != "ALLOW"
        or "POLICY_ALLOWED_READ" not in statement.reasonCodes
        for statement in report.statements
    ):
        raise PermitError("PERMIT_WRITE_DENIED")
    if report.sqlHash != sql_hash(request.sql):
        raise PermitError("PERMIT_INPUT_INVALID")

    key = keys.signing_key(key_id)
    try:
        subject = PermitSubject(tenant=tenant, target=target, principal=principal)  # type: ignore[arg-type]
        draft = ExecutionPermit(
            subject=subject,
            policy=PermitPolicyIdentity(
                policyId=report.policySnapshot.policyId,
                policyVersion=report.policySnapshot.policyVersion,
                digest=report.policySnapshot.digest,
            ),
            schemaIdentity=PermitSchemaIdentity(version=metadata.version, digest=metadata.snapshotDigest),
            session=session,
            sqlDigest=sql_hash(request.sql),
            parameterDigest=compute_parameter_digest(typed_parameters),
            parameterCount=len(typed_parameters),
            audience=list(audience),
            issuedAt=issued,
            expiresAt=issued + timedelta(seconds=ttl_seconds),
            keyId=key.keyId,
            nonce=nonce or secrets.token_hex(16),
            signature=PermitSignature(keyId=key.keyId, value=_PENDING_SIGNATURE),
        )
    except ValidationError:
        raise PermitError("PERMIT_INPUT_INVALID") from None

    value = _sign(key, _canonical_bytes(_permit_payload(draft)))
    return draft.model_copy(update={"signature": PermitSignature(keyId=key.keyId, value=value)})


# --------------------------------------------------------------------------------------
# Verification
# --------------------------------------------------------------------------------------


def _details(codes: list[str]) -> list[str]:
    return [PERMIT_REASON_CODES[code] for code in codes]


def verify_execution_permit(
    permit: ExecutionPermit,
    *,
    keys: PermitKeyRegistry,
    audience: str,
    tenant: str,
    principal: TrustedPrincipal,
    target: str,
    sql: str,
    session: PermitSession,
    policy: PolicySnapshot,
    schema: PermitSchemaIdentity,
    parameters: Sequence[PermitParameter] = (),
    now: datetime | None = None,
    revoked_permits: Iterable[str] = (),
) -> PermitVerification:
    """Verify one permit offline. Never consumes the nonce and never executes SQL.

    ``tenant``, ``principal``, ``target``, ``audience``, ``session``, ``policy`` and
    ``schema`` are the verifier's trusted current state; nothing here is read from the
    permit itself except the fields being verified.
    """
    if not isinstance(permit, ExecutionPermit):
        raise TypeError("permit must be a validated ExecutionPermit")
    if not isinstance(keys, PermitKeyRegistry):
        raise TypeError("keys must be a validated PermitKeyRegistry")
    if not isinstance(principal, TrustedPrincipal):
        raise TypeError("principal must be a validated TrustedPrincipal")
    if not isinstance(session, PermitSession):
        raise PermitError("PERMIT_SESSION_UNSUPPORTED")
    if not isinstance(policy, PolicySnapshot):
        raise TypeError("policy must be a validated PolicySnapshot")
    if not isinstance(schema, PermitSchemaIdentity):
        raise TypeError("schema must be a validated PermitSchemaIdentity")

    typed_parameters = _require_parameters(parameters)
    instant = _normalize_instant(now)

    def result(
        status: Literal["VERIFIED", "REJECTED"],
        signature: Literal["VERIFIED", "REJECTED", "UNKNOWN_KEY"],
        bindings: Literal["MATCH", "MISMATCH"],
        currency: Literal["CURRENT", "STALE"],
        validity: Literal["VALID", "EXPIRED", "NOT_YET_VALID"],
        codes: list[str],
    ) -> PermitVerification:
        return PermitVerification(
            status=status,
            signature=signature,
            bindings=bindings,
            currency=currency,
            validity=validity,
            keyId=permit.keyId,
            reasonCodes=codes,
            reasonDetails=_details(codes),
        )

    if permit.contractVersion != PERMIT_CONTRACT_VERSION:
        return result(
            "REJECTED", "REJECTED", "MISMATCH", "STALE", "VALID",
            ["PERMIT_CONTRACT_UNSUPPORTED"],
        )

    codes: list[str] = []

    # Signature and key state first: key id is part of the signed payload.
    key: PermitKey | None = None
    signature_state: Literal["VERIFIED", "REJECTED", "UNKNOWN_KEY"]
    if permit.signature.keyId != permit.keyId:
        signature_state = "REJECTED"
        codes.append("PERMIT_SIGNATURE_INVALID")
    else:
        try:
            key = keys.verification_key(permit.keyId)
        except PermitError as err:
            signature_state = "UNKNOWN_KEY" if err.code == "PERMIT_KEY_UNKNOWN" else "REJECTED"
            codes.append(err.code)
    if key is not None:
        if not _signature_matches(key, _canonical_bytes(_permit_payload(permit)), permit.signature.value):
            signature_state = "REJECTED"
            codes.append("PERMIT_SIGNATURE_INVALID")
        else:
            signature_state = "VERIFIED"

    binding_codes: list[str] = []
    if permit.subject.tenant != tenant:
        binding_codes.append("PERMIT_TENANT_MISMATCH")
    if permit.subject.target != target:
        binding_codes.append("PERMIT_TARGET_MISMATCH")
    if permit.subject.principal != principal:
        binding_codes.append("PERMIT_PRINCIPAL_MISMATCH")
    if audience not in permit.audience:
        binding_codes.append("PERMIT_AUDIENCE_MISMATCH")
    if permit.session != session:
        binding_codes.append("PERMIT_SESSION_MISMATCH")
    if permit.sqlDigest != sql_hash(sql):
        binding_codes.append("PERMIT_SQL_SUBSTITUTION")
    if permit.parameterDigest != compute_parameter_digest(typed_parameters) or permit.parameterCount != len(
        typed_parameters
    ):
        binding_codes.append("PERMIT_PARAMETER_SUBSTITUTION")

    policy_current = (
        permit.policy.policyId == policy.policyId
        and permit.policy.policyVersion == policy.policyVersion
        and permit.policy.digest == policy.digest()
    )
    schema_current = permit.schemaIdentity == schema
    if not policy_current:
        binding_codes.append("PERMIT_POLICY_STALE")
    if not schema_current:
        binding_codes.append("PERMIT_SCHEMA_STALE")

    validity: Literal["VALID", "EXPIRED", "NOT_YET_VALID"] = "VALID"
    if instant.timestamp() < permit.issuedAt.timestamp() - PERMIT_FUTURE_SKEW_SECONDS:
        validity = "NOT_YET_VALID"
        codes.append("PERMIT_NOT_YET_VALID")
    elif instant > permit.expiresAt:
        validity = "EXPIRED"
        codes.append("PERMIT_EXPIRED")

    if permit.nonce in set(revoked_permits):
        codes.append("PERMIT_REVOKED")

    codes.extend(binding_codes)
    bindings: Literal["MATCH", "MISMATCH"] = "MISMATCH" if binding_codes else "MATCH"
    currency: Literal["CURRENT", "STALE"] = "CURRENT" if policy_current and schema_current else "STALE"

    if not codes:
        return result("VERIFIED", "VERIFIED", "MATCH", "CURRENT", "VALID", ["PERMIT_VERIFIED"])
    return result("REJECTED", signature_state, bindings, currency, validity, codes)


# --------------------------------------------------------------------------------------
# Consumption
# --------------------------------------------------------------------------------------


def consume_execution_permit(
    permit: ExecutionPermit,
    *,
    keys: PermitKeyRegistry,
    audience: str,
    tenant: str,
    principal: TrustedPrincipal,
    target: str,
    sql: str,
    session: PermitSession,
    policy: PolicySnapshot,
    schema: PermitSchemaIdentity,
    nonce_store: NonceStore | None,
    parameters: Sequence[PermitParameter] = (),
    now: datetime | None = None,
    revoked_permits: Iterable[str] = (),
) -> PermitConsumption:
    """Verify a permit and atomically consume its nonce. Fails closed on any uncertainty."""
    verification = verify_execution_permit(
        permit,
        keys=keys,
        audience=audience,
        tenant=tenant,
        principal=principal,
        target=target,
        sql=sql,
        session=session,
        policy=policy,
        schema=schema,
        parameters=parameters,
        now=now,
        revoked_permits=revoked_permits,
    )

    def outcome(
        status: Literal["ACCEPTED", "REJECTED"],
        replay: Literal["CONSUMED", "REPLAYED", "STORE_UNAVAILABLE", "NOT_ATTEMPTED"],
        codes: list[str],
    ) -> PermitConsumption:
        return PermitConsumption(
            status=status,
            replay=replay,
            keyId=permit.keyId,
            verification=verification,
            reasonCodes=codes,
            reasonDetails=_details(codes),
        )

    if verification.status != "VERIFIED":
        return outcome("REJECTED", "NOT_ATTEMPTED", list(verification.reasonCodes))
    if not isinstance(nonce_store, NonceStore):
        return outcome("REJECTED", "STORE_UNAVAILABLE", ["PERMIT_NONCE_STORE_UNAVAILABLE"])
    try:
        consumed = nonce_store.consume(permit.nonce, expires_at=permit.expiresAt)
    except Exception:
        # Never echo store internals: paths can carry operator or tenant information.
        return outcome("REJECTED", "STORE_UNAVAILABLE", ["PERMIT_NONCE_STORE_UNAVAILABLE"])
    if not consumed:
        return outcome("REJECTED", "REPLAYED", ["PERMIT_REPLAYED"])
    return outcome("ACCEPTED", "CONSUMED", ["PERMIT_ACCEPTED"])


# --------------------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------------------


def describe_permit_contract() -> dict[str, object]:
    """Return deterministic discovery metadata for the additive permit contract."""
    return {
        "contractVersion": PERMIT_CONTRACT_VERSION,
        "signature": {
            "algorithm": PERMIT_SIGNATURE_ALGORITHM,
            "assurance": PERMIT_ASSURANCE_SCOPE,
            "productionSigning": PERMIT_PRODUCTION_SIGNING,
            "note": PermitAssurance().note,
        },
        "keyRotation": (
            "active keys issue and verify; retired keys verify history but never issue; "
            "revoked keys verify nothing"
        ),
        "nonceStore": "atomic single-use consumption; unavailable store fails closed",
        "sessionModes": ["single-statement", "read-only-transaction"],
        "maxTtlSeconds": MAX_PERMIT_TTL_SECONDS,
        "parameters": {
            "types": ["null", "boolean", "integer", "number", "string"],
            "maxCount": MAX_PARAMETERS,
        },
        "reasonCodes": dict(sorted(PERMIT_REASON_CODES.items())),
        "execution": "authorization-only-no-sql-execution",
        "enforcementBoundary": PERMIT_ENFORCEMENT_BOUNDARY,
    }
