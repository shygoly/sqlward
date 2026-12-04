"""Versioned, replayable decision evidence (``decision-receipt/v1``).

A :class:`DecisionReceipt` *references* the existing
:class:`~lineage_agent.models.ParseEvidence` envelope instead of re-declaring its
fields, binds a ``policy-decision/v1`` outcome to it, and seals the whole envelope
with HMAC-SHA256 using a caller-supplied trusted key registry.

Design constraints (constitution C1-C10 and the M6 guardrail change graph):

* Never executes SQL, never connects to a database, never calls the network. Receipt
  issuance and replay reuse :func:`lineage_agent.parser.parse_column_lineage` and
  :func:`lineage_agent.policy.evaluate_policy`; there is no second parser or policy.
* The deterministic *decision digest* covers every pinned input and output of the
  decision (request parameters, principal/tenant/target, referenced evidence, policy
  snapshot identity, decision, reason codes, graph digest) and deliberately excludes
  ``issuedAt`` and ``nonce``. Same pinned inputs + same policy snapshot therefore
  reproduce the same decision digest, while the signature still binds time and nonce.
* Replay requires the authorized original ``ParseColumnRequest``, ``PolicySnapshot``,
  ``TrustedPrincipal`` and target. Missing inputs are ``NOT_REPLAYABLE``; the module
  never infers or fabricates them.
* Verification distinguishes ``VERIFIED`` (signature + content + tenant), ``REJECTED``
  (tamper, wrong tenant/key, unsupported contract) and ``NOT_REPLAYABLE`` (authorized
  inputs missing). Reason codes are a versioned telemetry contract; reason text is
  static and never echoes SQL, identifiers or key material.
* HMAC-SHA256 is **local integrity evidence only**. It is not production PKI signing;
  Ed25519/PKI signing and key custody are an explicit follow-up. This is recorded in
  every receipt (:class:`ReceiptAssurance`) and in the contract discovery payload.
* Digest fields are reproducibility fingerprints, not anonymization: the underlying
  SQL and catalog metadata remain sensitive.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

from .limits import ExecutionLimits
from .models import ParseColumnRequest, ParseColumnResponse, ParseEvidence
from .parser import CONTRACT_VERSION, EVIDENCE_VERSION, PARSER_VERSION, parse_column_lineage
from .policy import (
    POLICY_CONTRACT_VERSION,
    POLICY_FUNCTION_REGISTRY_VERSION,
    POLICY_REASON_VERSION,
    Decision,
    PolicyDecisionReport,
    PolicyEvaluationRequest,
    PolicySnapshot,
    PolicySnapshotIdentity,
    StatementPolicyResult,
    TrustedPrincipal,
    evaluate_policy,
)

RECEIPT_CONTRACT_VERSION = "decision-receipt/v1"
DECISION_DIGEST_VERSION = "decision-digest/v1"
DECISION_IR_VERSION = "typed-ast-ir/v1"
RECEIPT_SIGNATURE_ALGORITHM = "HMAC-SHA256"
RECEIPT_ASSURANCE_SCOPE = "local-integrity-evidence"
RECEIPT_PRODUCTION_SIGNING = "not-implemented"
MIN_KEY_SECRET_CHARS = 32

# Versioned, sanitized reason codes. Every code maps to static text; no SQL text,
# catalog identifier, tenant, target or key material is ever interpolated.
RECEIPT_REASON_CODES: dict[str, str] = {
    "RECEIPT_VERIFIED": "receipt content, evidence reference, tenant and signature are verified",
    "RECEIPT_SIGNATURE_INVALID": "HMAC-SHA256 signature does not match the trusted key",
    "RECEIPT_KEY_UNKNOWN": "receipt key id is not present in the trusted key registry",
    "RECEIPT_KEY_NOT_ACTIVE": "key id is retired and must not issue new receipts",
    "RECEIPT_TENANT_MISMATCH": "receipt tenant does not match the authorized tenant",
    "RECEIPT_TARGET_MISMATCH": "receipt target does not match the authorized target",
    "RECEIPT_PRINCIPAL_MISMATCH": "trusted principal does not match the receipt principal",
    "RECEIPT_CONTRACT_UNSUPPORTED": "receipt contract or digest version is not supported",
    "RECEIPT_CONTENT_DIGEST_MISMATCH": "deterministic decision digest does not match the receipt content",
    "RECEIPT_EVIDENCE_DIGEST_MISMATCH": "referenced ParseEvidence does not match its recorded digest",
    "RECEIPT_REFERENCE_MISMATCH": "receipt references disagree with the embedded ParseEvidence",
    "RECEIPT_EVIDENCE_UNAVAILABLE": "parse evidence is unavailable; a receipt cannot reference it",
    "RECEIPT_ISSUE_FAILED": "receipt issuance inputs are inconsistent",
    "RECEIPT_NOT_REPLAYABLE": "authorized original request, policy snapshot, principal and target are required",
    "RECEIPT_REPLAY_MATCH": "authorized inputs reproduce the receipt decision and digests",
    "RECEIPT_REPLAY_MISMATCH": "authorized inputs do not reproduce the receipt decision digest",
    "RECEIPT_REPLAY_REQUEST_MISMATCH": "exact request/parameter digest does not reproduce",
    "RECEIPT_REPLAY_EVIDENCE_MISMATCH": "parse evidence digest does not reproduce",
    "RECEIPT_REPLAY_POLICY_MISMATCH": "policy snapshot identity does not reproduce",
    "RECEIPT_REPLAY_DECISION_MISMATCH": "decision or reason codes do not reproduce",
    "RECEIPT_REPLAY_GRAPH_MISMATCH": "lineage graph digest does not reproduce",
}

_PENDING_DIGEST = "0" * 64
_FROZEN = ConfigDict(extra="forbid", frozen=True)


class ReceiptError(Exception):
    """Typed receipt failure with a stable reason code and a sanitized message."""

    def __init__(self, code: str, message: str) -> None:
        if code not in RECEIPT_REASON_CODES:
            raise ValueError("unsupported receipt reason code")
        if not message or "\n" in message:
            raise ValueError("receipt error message must be a single non-empty line")
        super().__init__(message)
        self.code = code
        self.message = message


def _canonical_bytes(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _canonical_sha256(obj: object) -> str:
    return hashlib.sha256(_canonical_bytes(obj)).hexdigest()


def _iso_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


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


class ReceiptKey(BaseModel):
    """One trusted HMAC key. ``retired`` keys verify history but never issue."""

    model_config = _FROZEN

    keyId: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    secret: SecretStr
    state: Literal["active", "retired"] = "active"

    @model_validator(mode="after")
    def _check_secret(self) -> "ReceiptKey":
        if len(self.secret.get_secret_value()) < MIN_KEY_SECRET_CHARS:
            raise ValueError(f"key secret must be at least {MIN_KEY_SECRET_CHARS} characters")
        return self


class ReceiptKeyRegistry(BaseModel):
    """Caller-supplied trusted keys. Rotation keeps retired keys for verification."""

    model_config = _FROZEN

    keys: tuple[ReceiptKey, ...] = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def _unique_ids(self) -> "ReceiptKeyRegistry":
        identifiers = [key.keyId for key in self.keys]
        if len(set(identifiers)) != len(identifiers):
            raise ValueError("key registry contains duplicate key ids")
        return self

    def verification_key(self, key_id: str) -> ReceiptKey | None:
        for key in self.keys:
            if key.keyId == key_id:
                return key
        return None

    def signing_key(self, key_id: str) -> ReceiptKey:
        key = self.verification_key(key_id)
        if key is None:
            raise ReceiptError("RECEIPT_KEY_UNKNOWN", RECEIPT_REASON_CODES["RECEIPT_KEY_UNKNOWN"])
        if key.state != "active":
            raise ReceiptError("RECEIPT_KEY_NOT_ACTIVE", RECEIPT_REASON_CODES["RECEIPT_KEY_NOT_ACTIVE"])
        return key


# --------------------------------------------------------------------------------------
# Receipt envelope
# --------------------------------------------------------------------------------------


class ReceiptSubject(BaseModel):
    """Principal/tenant/target binding of the decision."""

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
    def _principal_tenant(self) -> "ReceiptSubject":
        if self.principal.tenantId is not None and self.principal.tenantId != self.tenant:
            raise ValueError("principal tenant does not match the receipt tenant")
        return self


class ReceiptVersions(BaseModel):
    """Versioned references. Parser/evidence/schema values are read from the evidence."""

    model_config = _FROZEN

    receipt: str = RECEIPT_CONTRACT_VERSION
    decisionDigest: str = DECISION_DIGEST_VERSION
    ir: str = DECISION_IR_VERSION
    parser: str
    parseContract: str
    evidence: str
    schemaState: Literal["absent", "empty", "provided"]
    schemaSha256: str | None = None
    policy: str = POLICY_CONTRACT_VERSION
    policyReason: str = POLICY_REASON_VERSION
    policyFunctionRegistry: str = POLICY_FUNCTION_REGISTRY_VERSION


class ReceiptAssurance(BaseModel):
    """Explicit statement of what the signature does and does not prove."""

    model_config = _FROZEN

    integrity: Literal["HMAC-SHA256"] = "HMAC-SHA256"
    scope: Literal["local-integrity-evidence"] = "local-integrity-evidence"
    productionSigning: Literal["not-implemented"] = "not-implemented"
    note: str = (
        "HMAC-SHA256 with a caller-supplied trusted key registry proves local integrity only; "
        "it is not production PKI signing. Ed25519/PKI signing and key custody are a follow-up. "
        "Digests are reproducibility fingerprints, not anonymization."
    )


class ReceiptSignature(BaseModel):
    """Detached key id plus the HMAC-SHA256 value over digest, timestamp and nonce."""

    model_config = _FROZEN

    algorithm: Literal["HMAC-SHA256"] = "HMAC-SHA256"
    keyId: str
    value: str = Field(pattern=r"^[0-9a-f]{64}$")


class DecisionReceipt(BaseModel):
    """DecisionReceipt v1: referenced ParseEvidence + signed policy decision."""

    model_config = _FROZEN

    contractVersion: str = RECEIPT_CONTRACT_VERSION
    decisionDigestVersion: str = DECISION_DIGEST_VERSION
    subject: ReceiptSubject
    versions: ReceiptVersions
    policy: PolicySnapshotIdentity
    requestDigest: str
    parseEvidence: ParseEvidence
    parseEvidenceSha256: str
    sqlHash: str
    parseStatus: Literal["OK", "INCONCLUSIVE", "ERROR"]
    statementCount: int = Field(ge=0)
    decision: Decision
    reasonCodes: list[str] = Field(default_factory=list)
    statements: list[StatementPolicyResult] = Field(default_factory=list)
    graphDigest: str
    decisionDigest: str
    issuedAt: datetime
    nonce: str
    signature: ReceiptSignature
    assurance: ReceiptAssurance = Field(default_factory=ReceiptAssurance)

    @field_validator("issuedAt")
    @classmethod
    def _require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("issuedAt must include a timezone offset")
        return value

    @field_validator("nonce")
    @classmethod
    def _validate_nonce(cls, value: str) -> str:
        if not 8 <= len(value) <= 128:
            raise ValueError("nonce must be 8 to 128 characters")
        if any(char.isspace() or ord(char) < 32 for char in value):
            raise ValueError("nonce must not contain whitespace or control characters")
        return value


class ReceiptVerification(BaseModel):
    """Outcome of offline signature/content/tenant verification of one receipt."""

    model_config = _FROZEN

    contractVersion: str = RECEIPT_CONTRACT_VERSION
    status: Literal["VERIFIED", "REJECTED"]
    signature: Literal["VERIFIED", "REJECTED", "UNKNOWN_KEY"]
    contentDigest: Literal["MATCH", "MISMATCH"]
    evidenceDigest: Literal["MATCH", "MISMATCH"]
    tenant: str
    keyId: str
    reasonCodes: list[str] = Field(default_factory=list)
    reasonDetails: list[str] = Field(default_factory=list)


class ReceiptReplay(BaseModel):
    """Outcome of replaying a receipt from its authorized original inputs."""

    model_config = _FROZEN

    contractVersion: str = RECEIPT_CONTRACT_VERSION
    status: Literal["REPLAY_MATCH", "NOT_REPLAYABLE", "REJECTED"]
    signature: Literal["VERIFIED", "REJECTED", "UNKNOWN_KEY"]
    decision: Decision | None = None
    receiptDecision: Decision
    decisionDigest: str | None = None
    receiptDecisionDigest: str
    reasonCodes: list[str] = Field(default_factory=list)
    reasonDetails: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------------------------
# Deterministic digests (time and nonce deliberately excluded)
# --------------------------------------------------------------------------------------


def compute_parse_evidence_digest(evidence: ParseEvidence) -> str:
    """Canonical SHA-256 of the referenced ParseEvidence envelope."""
    return _canonical_sha256(evidence.model_dump(mode="json"))


def compute_request_digest(evidence: ParseEvidence) -> str:
    """Exact request/parameter digest: SQL is bound by its SHA-256, never stored."""
    return _canonical_sha256(
        {
            "dialect": evidence.dialect,
            "identifierPolicy": evidence.identifierPolicy,
            "dialectContext": None
            if evidence.dialectContext is None
            else evidence.dialectContext.model_dump(mode="json"),
            "profile": evidence.profile,
            "defaultSchemaState": evidence.defaultSchemaState,
            "defaultSchemaSha256": evidence.defaultSchemaSha256,
            "catalogSchemaState": evidence.catalogSchemaState,
            "schemaSha256": evidence.schemaSha256,
            "inputSha256": evidence.inputSha256,
            "effectiveLimitsSha256": evidence.effectiveLimitsSha256,
        }
    )


def compute_graph_digest(response: ParseColumnResponse) -> str:
    """Canonical lineage-graph digest.

    Statement and edge order is preserved because it is part of the analyzed script.
    Warning text is reduced to a count so no identifier is embedded in the digest input.
    """
    statements = [
        {
            "targetTable": statement.targetTable,
            "edges": [
                {
                    "sourceTable": edge.sourceTable,
                    "sourceColumn": edge.sourceColumn,
                    "targetTable": edge.targetTable,
                    "targetColumn": edge.targetColumn,
                    "dependencyType": edge.dependencyType,
                    "relation": edge.relation,
                    "transformExpr": edge.transformExpr,
                    "maskingApplied": edge.maskingApplied,
                }
                for edge in statement.edges
            ],
            "warningCount": len(statement.warnings),
        }
        for statement in response.statements
    ]
    return _canonical_sha256(
        {"status": response.status, "sqlHash": response.sqlHash, "statements": statements}
    )


def _decision_payload(receipt: DecisionReceipt) -> dict[str, object]:
    """Everything the decision digest binds; signature, issuedAt and nonce excluded."""
    return {
        "contractVersion": receipt.contractVersion,
        "decisionDigestVersion": receipt.decisionDigestVersion,
        "assurance": receipt.assurance.model_dump(mode="json"),
        "subject": receipt.subject.model_dump(mode="json"),
        "versions": receipt.versions.model_dump(mode="json"),
        "policy": receipt.policy.model_dump(mode="json"),
        "requestDigest": receipt.requestDigest,
        "parseEvidence": receipt.parseEvidence.model_dump(mode="json"),
        "parseEvidenceSha256": receipt.parseEvidenceSha256,
        "sqlHash": receipt.sqlHash,
        "parseStatus": receipt.parseStatus,
        "statementCount": receipt.statementCount,
        "decision": receipt.decision,
        "reasonCodes": list(receipt.reasonCodes),
        "statements": [statement.model_dump(mode="json") for statement in receipt.statements],
        "graphDigest": receipt.graphDigest,
    }


def compute_decision_digest(receipt: DecisionReceipt) -> str:
    """Recompute the deterministic decision digest from receipt content."""
    return _canonical_sha256(_decision_payload(receipt))


def _signature_message(
    *,
    contract_version: str,
    decision_digest: str,
    issued_at: datetime,
    nonce: str,
    key_id: str,
) -> bytes:
    """Canonical signed payload: decision digest + time + nonce + key identity."""
    return _canonical_bytes(
        {
            "contractVersion": contract_version,
            "decisionDigest": decision_digest,
            "issuedAt": _iso_utc(issued_at),
            "nonce": nonce,
            "keyId": key_id,
        }
    )


def _sign(key: ReceiptKey, message: bytes) -> str:
    return hmac.new(key.secret.get_secret_value().encode("utf-8"), message, hashlib.sha256).hexdigest()


def _signature_matches(key: ReceiptKey, message: bytes, value: str) -> bool:
    return hmac.compare_digest(_sign(key, message), value)


# --------------------------------------------------------------------------------------
# Issuance
# --------------------------------------------------------------------------------------


def _evaluation_request(request: ParseColumnRequest) -> PolicyEvaluationRequest:
    return PolicyEvaluationRequest(
        dialect=request.dialect,
        sql=request.sql,
        defaultSchema=request.defaultSchema,
        dialectContext=request.dialectContext,
    )


def _assemble(
    response: ParseColumnResponse,
    report: PolicyDecisionReport,
    subject: ReceiptSubject,
    *,
    issued_at: datetime,
    nonce: str,
) -> DecisionReceipt:
    """Build an unsigned draft from one parse and one policy decision."""
    evidence = response.evidence
    if evidence is None:
        raise ReceiptError(
            "RECEIPT_EVIDENCE_UNAVAILABLE", RECEIPT_REASON_CODES["RECEIPT_EVIDENCE_UNAVAILABLE"]
        )
    if report.sqlHash != response.sqlHash or evidence.inputSha256 != response.sqlHash:
        raise ReceiptError("RECEIPT_ISSUE_FAILED", RECEIPT_REASON_CODES["RECEIPT_ISSUE_FAILED"])
    return DecisionReceipt(
        subject=subject,
        versions=ReceiptVersions(
            parser=evidence.parserVersion,
            parseContract=evidence.contractVersion,
            evidence=evidence.evidenceVersion,
            schemaState=evidence.catalogSchemaState,
            schemaSha256=evidence.schemaSha256,
        ),
        policy=report.policySnapshot,
        requestDigest=compute_request_digest(evidence),
        parseEvidence=evidence,
        parseEvidenceSha256=compute_parse_evidence_digest(evidence),
        sqlHash=evidence.inputSha256,
        parseStatus=report.parseStatus,
        statementCount=report.statementCount,
        decision=report.decision,
        reasonCodes=list(report.reasonCodes),
        statements=list(report.statements),
        graphDigest=compute_graph_digest(response),
        decisionDigest=_PENDING_DIGEST,
        issuedAt=issued_at,
        nonce=nonce,
        signature=ReceiptSignature(keyId="unissued", value=_PENDING_DIGEST),
    )


def _normalize_instant(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ValueError("issuedAt must include a timezone offset")
    return value.astimezone(timezone.utc)


def issue_decision_receipt(
    request: ParseColumnRequest,
    snapshot: PolicySnapshot,
    principal: TrustedPrincipal,
    *,
    tenant: str,
    target: str,
    keys: ReceiptKeyRegistry,
    key_id: str,
    issued_at: datetime | None = None,
    nonce: str | None = None,
    limits: ExecutionLimits | None = None,
) -> DecisionReceipt:
    """Issue a signed receipt from authorized inputs (never from caller assertions).

    ``snapshot``, ``principal``, ``tenant``, ``target`` and ``keys`` must come from a
    trusted adapter boundary. The request is re-parsed with the same bounded core and
    re-evaluated with ``policy-decision/v1`` so the receipt cannot disagree with the
    accepted parse/policy contracts.
    """
    if not isinstance(request, ParseColumnRequest):
        raise TypeError("request must be a validated ParseColumnRequest")
    if not isinstance(snapshot, PolicySnapshot):
        raise TypeError("policy snapshot must be a validated PolicySnapshot")
    if not isinstance(principal, TrustedPrincipal):
        raise TypeError("principal must be a validated TrustedPrincipal supplied by a trusted adapter")
    if not isinstance(keys, ReceiptKeyRegistry):
        raise TypeError("keys must be a validated ReceiptKeyRegistry")

    key = keys.signing_key(key_id)
    subject = ReceiptSubject(tenant=tenant, target=target, principal=principal)
    active = limits or ExecutionLimits.for_profile("private")
    issued = _normalize_instant(issued_at or datetime.now(timezone.utc))
    token = nonce or secrets.token_hex(16)

    response = parse_column_lineage(request, active)
    report = evaluate_policy(_evaluation_request(request), snapshot, principal=principal, limits=active)
    draft = _assemble(response, report, subject, issued_at=issued, nonce=token)

    digest = compute_decision_digest(draft)
    signed = draft.model_copy(update={"decisionDigest": digest})
    value = _sign(
        key,
        _signature_message(
            contract_version=signed.contractVersion,
            decision_digest=digest,
            issued_at=signed.issuedAt,
            nonce=signed.nonce,
            key_id=key.keyId,
        ),
    )
    return signed.model_copy(update={"signature": ReceiptSignature(keyId=key.keyId, value=value)})


# --------------------------------------------------------------------------------------
# Verification
# --------------------------------------------------------------------------------------


def _details(codes: list[str]) -> list[str]:
    return [RECEIPT_REASON_CODES[code] for code in codes]


def _references_consistent(receipt: DecisionReceipt) -> bool:
    evidence = receipt.parseEvidence
    return (
        receipt.versions.evidence == evidence.evidenceVersion
        and receipt.versions.parseContract == evidence.contractVersion
        and receipt.versions.parser == evidence.parserVersion
        and receipt.versions.schemaState == evidence.catalogSchemaState
        and receipt.versions.schemaSha256 == evidence.schemaSha256
        and receipt.sqlHash == evidence.inputSha256
        and receipt.requestDigest == compute_request_digest(evidence)
    )


def verify_decision_receipt(
    receipt: DecisionReceipt,
    *,
    keys: ReceiptKeyRegistry,
    authorized_tenant: str,
) -> ReceiptVerification:
    """Verify signature, content digest, evidence reference and tenant binding offline.

    ``authorized_tenant`` is supplied by the verifying adapter, never by the receipt.
    """
    if not isinstance(receipt, DecisionReceipt):
        raise TypeError("receipt must be a validated DecisionReceipt")
    if not isinstance(keys, ReceiptKeyRegistry):
        raise TypeError("keys must be a validated ReceiptKeyRegistry")

    def result(
        status: Literal["VERIFIED", "REJECTED"],
        signature: Literal["VERIFIED", "REJECTED", "UNKNOWN_KEY"],
        content: Literal["MATCH", "MISMATCH"],
        evidence: Literal["MATCH", "MISMATCH"],
        codes: list[str],
    ) -> ReceiptVerification:
        return ReceiptVerification(
            status=status,
            signature=signature,
            contentDigest=content,
            evidenceDigest=evidence,
            tenant=authorized_tenant,
            keyId=receipt.signature.keyId,
            reasonCodes=codes,
            reasonDetails=_details(codes),
        )

    if (
        receipt.contractVersion != RECEIPT_CONTRACT_VERSION
        or receipt.decisionDigestVersion != DECISION_DIGEST_VERSION
        or receipt.versions.receipt != RECEIPT_CONTRACT_VERSION
    ):
        code = "RECEIPT_CONTRACT_UNSUPPORTED"
        return result("REJECTED", "REJECTED", "MISMATCH", "MISMATCH", [code])

    expected_digest = compute_decision_digest(receipt)
    content: Literal["MATCH", "MISMATCH"] = (
        "MATCH" if hmac.compare_digest(expected_digest, receipt.decisionDigest) else "MISMATCH"
    )
    expected_evidence = compute_parse_evidence_digest(receipt.parseEvidence)
    evidence_state: Literal["MATCH", "MISMATCH"] = (
        "MATCH" if hmac.compare_digest(expected_evidence, receipt.parseEvidenceSha256) else "MISMATCH"
    )

    codes: list[str] = []
    if content == "MISMATCH":
        codes.append("RECEIPT_CONTENT_DIGEST_MISMATCH")
    if evidence_state == "MISMATCH":
        codes.append("RECEIPT_EVIDENCE_DIGEST_MISMATCH")
    if not _references_consistent(receipt):
        codes.append("RECEIPT_REFERENCE_MISMATCH")
    if not hmac.compare_digest(receipt.subject.tenant, authorized_tenant):
        codes.append("RECEIPT_TENANT_MISMATCH")

    key = keys.verification_key(receipt.signature.keyId)
    if key is None:
        signature: Literal["VERIFIED", "REJECTED", "UNKNOWN_KEY"] = "UNKNOWN_KEY"
        codes.append("RECEIPT_KEY_UNKNOWN")
    elif not _signature_matches(key, _signature_message(
        contract_version=receipt.contractVersion,
        decision_digest=expected_digest,
        issued_at=receipt.issuedAt,
        nonce=receipt.nonce,
        key_id=receipt.signature.keyId,
    ), receipt.signature.value):
        signature = "REJECTED"
        codes.append("RECEIPT_SIGNATURE_INVALID")
    else:
        signature = "VERIFIED"

    verified = signature == "VERIFIED" and content == "MATCH" and evidence_state == "MATCH" and not codes
    if verified:
        codes = ["RECEIPT_VERIFIED"]
    return result(
        "VERIFIED" if verified else "REJECTED",
        signature,
        content,
        evidence_state,
        codes,
    )


# --------------------------------------------------------------------------------------
# Replay
# --------------------------------------------------------------------------------------


def replay_decision_receipt(
    receipt: DecisionReceipt,
    *,
    keys: ReceiptKeyRegistry,
    tenant: str,
    target: str | None = None,
    request: ParseColumnRequest | None = None,
    snapshot: PolicySnapshot | None = None,
    principal: TrustedPrincipal | None = None,
    limits: ExecutionLimits | None = None,
) -> ReceiptReplay:
    """Replay a receipt from its authorized original inputs.

    The original request, policy snapshot, trusted principal and target must be supplied
    by the caller. Anything missing yields ``NOT_REPLAYABLE``; nothing is invented.
    """
    verification = verify_decision_receipt(receipt, keys=keys, authorized_tenant=tenant)

    def rejected(codes: list[str]) -> ReceiptReplay:
        return ReceiptReplay(
            status="REJECTED",
            signature=verification.signature,
            decision=None,
            receiptDecision=receipt.decision,
            decisionDigest=None,
            receiptDecisionDigest=receipt.decisionDigest,
            reasonCodes=codes,
            reasonDetails=_details(codes),
        )

    if verification.status != "VERIFIED":
        return rejected(verification.reasonCodes)

    if request is None or snapshot is None or principal is None or target is None:
        code = "RECEIPT_NOT_REPLAYABLE"
        return ReceiptReplay(
            status="NOT_REPLAYABLE",
            signature=verification.signature,
            decision=None,
            receiptDecision=receipt.decision,
            decisionDigest=None,
            receiptDecisionDigest=receipt.decisionDigest,
            reasonCodes=[code],
            reasonDetails=_details([code]),
        )

    if not isinstance(request, ParseColumnRequest):
        raise TypeError("request must be a validated ParseColumnRequest")
    if not isinstance(snapshot, PolicySnapshot):
        raise TypeError("policy snapshot must be a validated PolicySnapshot")
    if not isinstance(principal, TrustedPrincipal):
        raise TypeError("principal must be a validated TrustedPrincipal supplied by a trusted adapter")

    codes: list[str] = []
    if target != receipt.subject.target:
        codes.append("RECEIPT_TARGET_MISMATCH")
    if principal.tenantId is not None and principal.tenantId != tenant:
        codes.append("RECEIPT_TENANT_MISMATCH")
    if principal != receipt.subject.principal:
        codes.append("RECEIPT_PRINCIPAL_MISMATCH")
    if codes:
        return rejected(codes)

    active = limits or ExecutionLimits.for_profile("private")
    response = parse_column_lineage(request, active)
    report = evaluate_policy(_evaluation_request(request), snapshot, principal=principal, limits=active)
    subject = ReceiptSubject(tenant=tenant, target=target, principal=principal)
    replay = _assemble(response, report, subject, issued_at=receipt.issuedAt, nonce=receipt.nonce)
    digest = compute_decision_digest(replay)

    if replay.requestDigest != receipt.requestDigest:
        codes.append("RECEIPT_REPLAY_REQUEST_MISMATCH")
    if replay.parseEvidenceSha256 != receipt.parseEvidenceSha256:
        codes.append("RECEIPT_REPLAY_EVIDENCE_MISMATCH")
    if replay.policy != receipt.policy:
        codes.append("RECEIPT_REPLAY_POLICY_MISMATCH")
    if replay.decision != receipt.decision or replay.reasonCodes != receipt.reasonCodes:
        codes.append("RECEIPT_REPLAY_DECISION_MISMATCH")
    if replay.graphDigest != receipt.graphDigest:
        codes.append("RECEIPT_REPLAY_GRAPH_MISMATCH")
    if digest != receipt.decisionDigest:
        codes.append("RECEIPT_REPLAY_MISMATCH")

    mismatches = list(codes)
    if not mismatches:
        mismatches = ["RECEIPT_REPLAY_MATCH"]
    return ReceiptReplay(
        status="REPLAY_MATCH" if mismatches == ["RECEIPT_REPLAY_MATCH"] else "REJECTED",
        signature=verification.signature,
        decision=replay.decision,
        receiptDecision=receipt.decision,
        decisionDigest=digest,
        receiptDecisionDigest=receipt.decisionDigest,
        reasonCodes=mismatches,
        reasonDetails=_details(mismatches),
    )


# --------------------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------------------


def describe_receipt_contract() -> dict[str, object]:
    """Return deterministic discovery metadata for the additive receipt contract."""
    return {
        "contractVersion": RECEIPT_CONTRACT_VERSION,
        "decisionDigestVersion": DECISION_DIGEST_VERSION,
        "irVersion": DECISION_IR_VERSION,
        "signature": {
            "algorithm": RECEIPT_SIGNATURE_ALGORITHM,
            "assurance": RECEIPT_ASSURANCE_SCOPE,
            "productionSigning": RECEIPT_PRODUCTION_SIGNING,
            "note": ReceiptAssurance().note,
        },
        "keyRotation": "trusted registry; retired keys verify history but never issue",        "referencedEvidence": {"evidenceVersion": EVIDENCE_VERSION, "parseContractVersion": CONTRACT_VERSION,
                               "parserVersion": PARSER_VERSION},
        "reasonCodes": dict(sorted(RECEIPT_REASON_CODES.items())),
        "execution": "offline-static-analysis-only",
    }
