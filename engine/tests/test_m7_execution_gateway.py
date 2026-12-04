"""M7 fail-closed execution gateway acceptance tests (``execution-permit/v1``).

Coverage:
* the permit binds exact SQL bytes, typed parameters, target/principal/tenant,
  policy and schema identity, session semantics, audience, lifetime, key id and nonce;
* no permit for DENY / NEED_CONTEXT / parse errors / dynamic SQL / unknown relations /
  write statements / stale, partial, absent or non-authoritative metadata;
* SQL, parameter, target, principal, tenant, audience and session substitution rejected;
* expiry, not-yet-valid, stale policy and stale schema rejected;
* sequential and concurrent replay rejected exactly once; unavailable nonce stores
  fail closed; file store survives process-style store re-instantiation;
* key rotation (retired verifies history, never issues) and revocation (key + nonce);
* the reference mock executor refuses every direct-path attempt in a frozen suite:
  zero successful bypasses and no database contact;
* MCP ``request_execution_permit`` routes through the same gateway and fails closed
  without host-configured trust; the legacy stub shape is unchanged when unconfigured;
* additive CLI ``permit issue|verify|consume``; legacy parse/policy/receipt contracts
  and the legacy MCP tool envelope are unchanged;
* no SQL execution, no network, no new dependency, no raw SQL in permit/verification
  diagnostics or evidence.

All SQL, catalogs and parameters are synthetic; no SQL is executed.
"""

from __future__ import annotations

import ast
import hashlib
import json
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from lineage_agent import (
    AuthorizedCatalogAdapter,
    CatalogPayload,
    ExecutionLimits,
    ExecutionPermit,
    FileNonceStore,
    InMemoryNonceStore,
    MetadataProvider,
    MetadataRequest,
    MetadataScope,
    NonceStore,
    NonceStoreUnavailable,
    ParseColumnResponse,
    PermitError,
    PermitKey,
    PermitKeyRegistry,
    PermitParameter,
    PermitSchemaIdentity,
    PermitSession,
    PolicyEvaluationRequest,
    PolicySnapshot,
    ReferenceMockExecutor,
    TableMetadata,
    TrustedMcpContext,
    TrustedPrincipal,
    TrustedRelation,
    call_tool,
    consume_execution_permit,
    describe_permit_contract,
    describe_receipt_contract,
    issue_execution_permit,
    verify_execution_permit,
)
from lineage_agent.mcp_tools import (
    MCP_PERMIT_CONTRACT_VERSION,
    McpToolError,
    PermitArgs,
    describe_mcp_contract,
)
from lineage_agent.metadata import MetadataProviderError, seal_catalog_payload
from lineage_agent.mock_executor import MockExecutionOutcome
from lineage_agent.permit import (
    PERMIT_CONTRACT_VERSION,
    PERMIT_REASON_CODES,
    compute_parameter_digest,
)
from lineage_agent.policy import POLICY_CONTRACT_VERSION

ENGINE_ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
TENANT = "tenant-a"
OTHER_TENANT = "tenant-b"
TARGET = "warehouse"
VERSION = "snapshot-1"
AUDIENCE = "executor-prod"
OTHER_AUDIENCE = "executor-other"
SQL = "SELECT id, amount FROM analytics.orders"
KEY_SECRET = "permit-key-material-000000000001"
ROTATED_SECRET = "permit-key-material-000000000002"

ANALYST = TrustedPrincipal(principalId="alice", tenantId=TENANT, roles=["analyst"])
OTHER_PRINCIPAL = TrustedPrincipal(principalId="bob", tenantId=TENANT, roles=["analyst"])
POLICY = PolicySnapshot(
    policyId="policy-a",
    policyVersion="1",
    profile="read-only",
    relations={"analytics.orders": TrustedRelation()},
    allowedTenants=[TENANT],
)
SESSION = PermitSession(sessionId="session-1", mode="read-only-transaction")
KEYS = PermitKeyRegistry(keys=(PermitKey(keyId="k1", secret=KEY_SECRET),))
PARAMETERS = [PermitParameter(name="limit", type="integer", value=10)]


# --------------------------------------------------------------------------------------
# Metadata fixtures
# --------------------------------------------------------------------------------------


class _AuthorizedAdapter(AuthorizedCatalogAdapter):
    authorized = True

    def __init__(self, payload: CatalogPayload) -> None:
        self._payload = payload
        self._scope = MetadataScope(
            tenant=payload.tenant, target=payload.target, version=payload.version
        )

    def fetch(self, scope: MetadataScope) -> CatalogPayload:
        if scope != self._scope:
            raise MetadataProviderError(
                "METADATA_UNAUTHORIZED",
                "test adapter is bound to a different tenant/target/version scope",
            )
        return seal_catalog_payload(self._payload)


class _UnauthorizedAdapter(_AuthorizedAdapter):
    authorized = False


def _payload(
    *,
    tenant: str = TENANT,
    target: str = TARGET,
    version: str = VERSION,
    generated_at: datetime = NOW,
    completeness: str = "complete",
    tables: tuple[TableMetadata, ...] | None = None,
) -> CatalogPayload:
    entries = tables
    if entries is None:
        entries = (TableMetadata(name="analytics.orders", columns=("id", "amount")),)
    return CatalogPayload(
        tenant=tenant,
        target=target,
        version=version,
        sourceSystem="test-catalog",
        revision="revision-1",
        generatedAt=generated_at,
        tables=entries,
        completeness=completeness,  # type: ignore[arg-type]
    )


def _resolve(
    payload: CatalogPayload,
    *,
    authorized: bool = True,
    clock: datetime = NOW,
    tenant: str | None = None,
    target: str = TARGET,
    version: str | None = None,
):
    adapter_class = _AuthorizedAdapter if authorized else _UnauthorizedAdapter
    provider = MetadataProvider(adapter_class(payload), clock=lambda: clock)
    try:
        return provider.resolve(
            MetadataRequest(
                tenant=payload.tenant if tenant is None else tenant,
                target=target,
                version=payload.version if version is None else version,
            )
        )
    finally:
        provider.close()


def _snapshot(
    *,
    payload: CatalogPayload | None = None,
    authorized: bool = True,
    clock: datetime = NOW,
):
    payload = payload or _payload()
    resolution = _resolve(payload, authorized=authorized, clock=clock)
    assert resolution.snapshot is not None
    return resolution.snapshot


def _schema_identity(snapshot) -> PermitSchemaIdentity:
    return PermitSchemaIdentity(version=snapshot.version, digest=snapshot.snapshotDigest)


# --------------------------------------------------------------------------------------
# Permit helpers
# --------------------------------------------------------------------------------------


def _issue(**overrides) -> ExecutionPermit:
    kwargs: dict = {
        "request": PolicyEvaluationRequest(dialect="postgres", sql=SQL),
        "tenant": TENANT,
        "target": TARGET,
        "principal": ANALYST,
        "policy": POLICY,
        "metadata": _snapshot(),
        "session": SESSION,
        "audience": [AUDIENCE],
        "keys": KEYS,
        "key_id": "k1",
        "parameters": PARAMETERS,
        "issued_at": NOW,
        "nonce": "n" * 16,
    }
    kwargs.update(overrides)
    return issue_execution_permit(**kwargs)


def _verify_kwargs(permit: ExecutionPermit, **overrides) -> dict:
    kwargs: dict = {
        "keys": KEYS,
        "audience": AUDIENCE,
        "tenant": TENANT,
        "principal": ANALYST,
        "target": TARGET,
        "sql": SQL,
        "session": SESSION,
        "policy": POLICY,
        "schema": permit.schemaIdentity,
        "parameters": PARAMETERS,
        "now": NOW,
    }
    kwargs.update(overrides)
    return kwargs


def _consume(permit: ExecutionPermit, store, **overrides):
    return consume_execution_permit(
        permit, nonce_store=store, **_verify_kwargs(permit, **overrides)
    )


def _executor(
    *,
    store=None,
    policy: PolicySnapshot = POLICY,
    schema: PermitSchemaIdentity | None = None,
    session: PermitSession = SESSION,
    audience: str = AUDIENCE,
    tenant: str = TENANT,
    principal: TrustedPrincipal = ANALYST,
    target: str = TARGET,
    revoked=(),
) -> ReferenceMockExecutor:
    snapshot = _snapshot()
    return ReferenceMockExecutor(
        keys=KEYS,
        audience=audience,
        tenant=tenant,
        principal=principal,
        target=target,
        session=session,
        policy_source=lambda: policy,
        schema_source=lambda: schema or _schema_identity(snapshot),
        nonce_store=store if store is not None else InMemoryNonceStore(),
        revoked_source=lambda: tuple(revoked),
        clock=lambda: NOW,
    )


# --------------------------------------------------------------------------------------
# Contract and positive path
# --------------------------------------------------------------------------------------


def test_permit_binds_full_contract_without_storing_sql_or_parameter_values() -> None:
    permit = _issue()
    assert permit.contractVersion == PERMIT_CONTRACT_VERSION
    assert permit.subject.tenant == TENANT
    assert permit.subject.target == TARGET
    assert permit.subject.principal == ANALYST
    assert permit.policy.policyId == POLICY.policyId
    assert permit.policy.policyVersion == POLICY.policyVersion
    assert permit.policy.digest == POLICY.digest()
    assert permit.schemaIdentity.version == VERSION
    assert permit.schemaIdentity.digest == _snapshot().snapshotDigest
    assert permit.session == SESSION
    assert permit.sqlDigest == hashlib.sha256(SQL.encode("utf-8")).hexdigest()
    assert permit.parameterDigest == compute_parameter_digest(PARAMETERS)
    assert permit.parameterCount == 1
    assert permit.audience == [AUDIENCE]
    assert permit.issuedAt == NOW
    assert permit.expiresAt == NOW + timedelta(seconds=60)
    assert permit.keyId == "k1"
    assert len(permit.nonce) == 16
    assert permit.signature.algorithm == "HMAC-SHA256"
    assert len(permit.signature.value) == 64

    serialized = json.dumps(permit.model_dump(mode="json"))
    assert SQL not in serialized
    assert "analytics.orders" not in serialized
    assert '"value": 10' not in serialized
    assert '"name": "limit"' not in serialized
    assert "permit-key-material" not in serialized


def test_valid_permit_verifies_without_consuming_then_consumes_exactly_once() -> None:
    permit = _issue()
    verification = verify_execution_permit(permit, **_verify_kwargs(permit))
    assert verification.status == "VERIFIED"
    assert verification.reasonCodes == ["PERMIT_VERIFIED"]
    assert verification.signature == "VERIFIED"
    assert verification.bindings == "MATCH"
    assert verification.currency == "CURRENT"
    assert verification.validity == "VALID"

    store = InMemoryNonceStore()
    first = _consume(permit, store)
    assert first.status == "ACCEPTED"
    assert first.replay == "CONSUMED"
    assert first.reasonCodes == ["PERMIT_ACCEPTED"]
    second = _consume(permit, store)
    assert second.status == "REJECTED"
    assert second.replay == "REPLAYED"
    assert second.reasonCodes == ["PERMIT_REPLAYED"]


def test_permit_is_immutable_and_rejects_unsupported_sessions() -> None:
    permit = _issue()
    with pytest.raises(ValidationError):
        permit.nonce = "x" * 16  # type: ignore[misc]
    with pytest.raises(ValidationError):
        PermitSession(sessionId="s", mode="read-write")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        PermitSession(sessionId="s", readOnly=False)
    with pytest.raises(PermitError) as exc:
        _issue(session={"sessionId": "s", "mode": "read-write"})  # type: ignore[arg-type]
    assert exc.value.code == "PERMIT_SESSION_UNSUPPORTED"


# --------------------------------------------------------------------------------------
# No permit on unknown / deny / error
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("overrides", "code"),
    [
        pytest.param(
            {"request": PolicyEvaluationRequest(dialect="postgres", sql="DELETE FROM analytics.orders")},
            "PERMIT_POLICY_DENIED",
            id="write-denied",
        ),
        pytest.param(
            {"request": PolicyEvaluationRequest(dialect="postgres", sql="SELECT id FROM analytics.unknown")},
            "PERMIT_POLICY_DENIED",
            id="unknown-relation",
        ),
        pytest.param({"principal": None}, "PERMIT_POLICY_NEED_CONTEXT", id="missing-principal"),
        pytest.param(
            {"request": PolicyEvaluationRequest(dialect="postgres", sql="SELECT FROM WHERE")},
            "PERMIT_POLICY_ERROR",
            id="parse-error",
        ),
        pytest.param(
            {
                "request": PolicyEvaluationRequest(
                    dialect="postgres", sql="SELECT id FROM analytics.orders WHERE id = {{ user_id }}"
                )
            },
            "PERMIT_DYNAMIC_SQL_DENIED",
            id="dynamic-sql",
        ),
        pytest.param(
            {
                "request": PolicyEvaluationRequest(
                    dialect="postgres",
                    sql="INSERT INTO analytics.orders (id) SELECT id FROM analytics.orders",
                ),
                "policy": POLICY.model_copy(update={"profile": "analysis", "allowWriteStatements": True}),
            },
            "PERMIT_WRITE_DENIED",
            id="analysis-write-is-not-executable",
        ),
        pytest.param(
            {
                "request": PolicyEvaluationRequest.model_construct(
                    dialect="unsupported-dialect",
                    sql=SQL,
                    defaultSchema=None,
                    dialectContext=None,
                )
            },
            "PERMIT_POLICY_ERROR",
            id="unsupported-dialect",
        ),
    ],
)
def test_no_permit_on_deny_need_context_or_error(overrides: dict, code: str) -> None:
    with pytest.raises(PermitError) as exc:
        _issue(**overrides)
    assert exc.value.code == code
    assert "\n" not in exc.value.message


def test_ttl_out_of_bounds_never_issues() -> None:
    for ttl in (0, -1, 301, True):
        with pytest.raises(PermitError) as exc:
            _issue(ttl_seconds=ttl)  # type: ignore[arg-type]
        assert exc.value.code == "PERMIT_INPUT_INVALID"


# --------------------------------------------------------------------------------------
# Metadata trust, freshness and scope
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("payload_kwargs", "authorized", "code"),
    [
        pytest.param({"completeness": "absent", "tables": ()}, True, "PERMIT_METADATA_ABSENT", id="absent"),
        pytest.param(
            {"tables": (TableMetadata(name="analytics.orders", columns=("id",), complete=False),)},
            True,
            "PERMIT_METADATA_PARTIAL",
            id="partial",
        ),
        pytest.param({"generated_at": NOW - timedelta(hours=1)}, True, "PERMIT_METADATA_STALE", id="stale"),
        pytest.param({}, False, "PERMIT_METADATA_UNTRUSTED", id="not-authoritative"),
        pytest.param({"tenant": OTHER_TENANT}, True, "PERMIT_METADATA_SCOPE_MISMATCH", id="tenant-scope"),
        pytest.param({"target": "other-target"}, True, "PERMIT_METADATA_SCOPE_MISMATCH", id="target-scope"),
    ],
)
def test_issuance_requires_authoritative_complete_fresh_metadata_in_scope(
    payload_kwargs: dict, authorized: bool, code: str
) -> None:
    payload = _payload(**payload_kwargs)
    resolution = _resolve(
        payload, authorized=authorized, tenant=payload.tenant, target=payload.target
    )
    assert resolution.snapshot is not None
    with pytest.raises(PermitError) as exc:
        _issue(metadata=resolution.snapshot)
    assert exc.value.code == code


def test_serialized_fresh_snapshot_from_the_future_or_past_is_rejected() -> None:
    stale = _snapshot(payload=_payload(generated_at=NOW - timedelta(hours=2)))
    with pytest.raises(PermitError) as exc:
        _issue(metadata=stale)
    assert exc.value.code == "PERMIT_METADATA_STALE"

    future = _snapshot()
    future = future.model_copy(
        update={
            "provenance": future.provenance.model_copy(
                update={"generatedAt": NOW + timedelta(minutes=10)}
            )
        }
    )
    with pytest.raises(PermitError) as exc:
        _issue(metadata=future)
    assert exc.value.code == "PERMIT_METADATA_STALE"


# --------------------------------------------------------------------------------------
# Substitution, expiry and currency
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("overrides", "code"),
    [
        pytest.param({"sql": SQL + " "}, "PERMIT_SQL_SUBSTITUTION", id="sql-bytes"),
        pytest.param({"sql": "SELECT id FROM analytics.orders"}, "PERMIT_SQL_SUBSTITUTION", id="sql-shape"),
        pytest.param(
            {"parameters": [PermitParameter(name="limit", type="integer", value=11)]},
            "PERMIT_PARAMETER_SUBSTITUTION",
            id="parameter-value",
        ),
        pytest.param(
            {"parameters": [PermitParameter(name="limit", type="string", value="10")]},
            "PERMIT_PARAMETER_SUBSTITUTION",
            id="parameter-type",
        ),
        pytest.param({"parameters": []}, "PERMIT_PARAMETER_SUBSTITUTION", id="parameter-removed"),
        pytest.param({"target": "other-warehouse"}, "PERMIT_TARGET_MISMATCH", id="target"),
        pytest.param({"tenant": OTHER_TENANT}, "PERMIT_TENANT_MISMATCH", id="tenant"),
        pytest.param({"principal": OTHER_PRINCIPAL}, "PERMIT_PRINCIPAL_MISMATCH", id="principal"),
        pytest.param({"audience": OTHER_AUDIENCE}, "PERMIT_AUDIENCE_MISMATCH", id="audience"),
        pytest.param(
            {"session": PermitSession(sessionId="session-2", mode="read-only-transaction")},
            "PERMIT_SESSION_MISMATCH",
            id="session",
        ),
        pytest.param(
            {"session": PermitSession(sessionId="session-1", mode="single-statement")},
            "PERMIT_SESSION_MISMATCH",
            id="session-mode",
        ),
    ],
)
def test_substitution_is_rejected(overrides: dict, code: str) -> None:
    permit = _issue()
    verification = verify_execution_permit(permit, **_verify_kwargs(permit, **overrides))
    assert verification.status == "REJECTED"
    assert verification.bindings == "MISMATCH"
    assert code in verification.reasonCodes
    consumption = _consume(permit, InMemoryNonceStore(), **overrides)
    assert consumption.status == "REJECTED"
    assert code in consumption.reasonCodes


def test_expired_and_not_yet_valid_permits_are_rejected() -> None:
    permit = _issue()
    expired = verify_execution_permit(
        permit, **_verify_kwargs(permit, now=NOW + timedelta(seconds=61))
    )
    assert expired.status == "REJECTED"
    assert expired.validity == "EXPIRED"
    assert expired.reasonCodes == ["PERMIT_EXPIRED"]

    early = verify_execution_permit(
        permit, **_verify_kwargs(permit, now=NOW - timedelta(seconds=120))
    )
    assert early.status == "REJECTED"
    assert early.validity == "NOT_YET_VALID"
    assert early.reasonCodes == ["PERMIT_NOT_YET_VALID"]

    within_skew = verify_execution_permit(
        permit, **_verify_kwargs(permit, now=NOW - timedelta(seconds=30))
    )
    assert within_skew.status == "VERIFIED"


def test_stale_policy_and_schema_are_rejected() -> None:
    permit = _issue()

    rotated_policy = POLICY.model_copy(update={"policyVersion": "2"})
    stale_policy = verify_execution_permit(
        permit, **_verify_kwargs(permit, policy=rotated_policy)
    )
    assert stale_policy.status == "REJECTED"
    assert stale_policy.currency == "STALE"
    assert "PERMIT_POLICY_STALE" in stale_policy.reasonCodes

    rotated_schema = PermitSchemaIdentity(version="snapshot-2", digest="1" * 64)
    stale_schema = verify_execution_permit(
        permit, **_verify_kwargs(permit, schema=rotated_schema)
    )
    assert stale_schema.status == "REJECTED"
    assert stale_schema.currency == "STALE"
    assert "PERMIT_SCHEMA_STALE" in stale_schema.reasonCodes


# --------------------------------------------------------------------------------------
# Replay, concurrency and nonce stores
# --------------------------------------------------------------------------------------


def test_sequential_replay_is_rejected_and_store_holds_one_marker() -> None:
    permit = _issue()
    store = InMemoryNonceStore()
    assert _consume(permit, store).status == "ACCEPTED"
    for _ in range(5):
        replay = _consume(permit, store)
        assert replay.status == "REJECTED"
        assert replay.replay == "REPLAYED"
    assert store.count() == 1


def test_concurrent_replay_is_accepted_exactly_once() -> None:
    permit = _issue()
    store = InMemoryNonceStore()
    workers = 16
    barrier = threading.Barrier(workers)
    results: list[str] = []
    lock = threading.Lock()

    def attempt() -> None:
        barrier.wait()
        outcome = _consume(permit, store)
        with lock:
            results.append(outcome.status)

    threads = [threading.Thread(target=attempt) for _ in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert results.count("ACCEPTED") == 1
    assert results.count("REJECTED") == workers - 1
    assert store.count() == 1


class _UnavailableStore(NonceStore):
    def consume(self, nonce: str, *, expires_at: datetime) -> bool:
        raise OSError("disk unavailable")


def test_unavailable_nonce_store_fails_closed() -> None:
    permit = _issue()
    for store in (None, _UnavailableStore()):
        outcome = _consume(permit, store)
        assert outcome.status == "REJECTED"
        assert outcome.replay == "STORE_UNAVAILABLE"
        assert outcome.reasonCodes == ["PERMIT_NONCE_STORE_UNAVAILABLE"]
        assert "disk" not in " ".join(outcome.reasonDetails)


def test_file_nonce_store_is_atomic_across_store_instances(tmp_path: Path) -> None:
    permit = _issue()
    directory = tmp_path / "nonces"
    first = _consume(permit, FileNonceStore(directory))
    assert first.status == "ACCEPTED"
    second = _consume(permit, FileNonceStore(directory))
    assert second.status == "REJECTED"
    assert second.replay == "REPLAYED"
    assert FileNonceStore(directory).count() == 1


def test_unavailable_file_nonce_store_fails_closed(tmp_path: Path) -> None:
    permit = _issue()
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    for directory in (blocker / "nonces", blocker):
        outcome = _consume(permit, FileNonceStore(directory))
        assert outcome.status == "REJECTED"
        assert outcome.replay == "STORE_UNAVAILABLE"
        assert outcome.reasonCodes == ["PERMIT_NONCE_STORE_UNAVAILABLE"]


# --------------------------------------------------------------------------------------
# Revocation and key rotation
# --------------------------------------------------------------------------------------


def test_key_rotation_retired_keys_verify_history_but_never_issue() -> None:
    permit = _issue()
    rotated = PermitKeyRegistry(
        keys=(
            PermitKey(keyId="k1", secret=KEY_SECRET, state="retired"),
            PermitKey(keyId="k2", secret=ROTATED_SECRET),
        )
    )
    verification = verify_execution_permit(
        permit, **_verify_kwargs(permit, keys=rotated)
    )
    assert verification.status == "VERIFIED"

    with pytest.raises(PermitError) as exc:
        _issue(keys=rotated, key_id="k1")
    assert exc.value.code == "PERMIT_KEY_NOT_ACTIVE"

    rotated_permit = _issue(keys=rotated, key_id="k2")
    assert rotated_permit.keyId == "k2"
    assert verify_execution_permit(
        rotated_permit, **_verify_kwargs(rotated_permit, keys=rotated)
    ).status == "VERIFIED"


def test_revoked_key_and_revoked_nonce_are_rejected() -> None:
    permit = _issue()
    revoked_keys = PermitKeyRegistry(
        keys=(PermitKey(keyId="k1", secret=KEY_SECRET, state="revoked"),)
    )
    revoked = verify_execution_permit(
        permit, **_verify_kwargs(permit, keys=revoked_keys)
    )
    assert revoked.status == "REJECTED"
    assert revoked.signature == "REJECTED"
    assert "PERMIT_KEY_REVOKED" in revoked.reasonCodes

    by_nonce = verify_execution_permit(
        permit, **_verify_kwargs(permit, revoked_permits=[permit.nonce])
    )
    assert by_nonce.status == "REJECTED"
    assert "PERMIT_REVOKED" in by_nonce.reasonCodes


def test_unknown_key_is_reported_without_echoing_key_material() -> None:
    permit = _issue()
    unknown = PermitKeyRegistry(keys=(PermitKey(keyId="k9", secret=ROTATED_SECRET),))
    verification = verify_execution_permit(
        permit, **_verify_kwargs(permit, keys=unknown)
    )
    assert verification.status == "REJECTED"
    assert verification.signature == "UNKNOWN_KEY"
    assert "PERMIT_KEY_UNKNOWN" in verification.reasonCodes
    rendered = json.dumps(verification.model_dump(mode="json"))
    assert KEY_SECRET not in rendered and ROTATED_SECRET not in rendered


def test_tampered_signature_is_rejected() -> None:
    permit = _issue()
    tampered = permit.model_copy(
        update={
            "signature": permit.signature.model_copy(update={"value": "f" * 64}),
        }
    )
    verification = verify_execution_permit(tampered, **_verify_kwargs(tampered))
    assert verification.status == "REJECTED"
    assert verification.signature == "REJECTED"
    assert verification.reasonCodes == ["PERMIT_SIGNATURE_INVALID"]

    mismatched_key = permit.model_copy(
        update={"signature": permit.signature.model_copy(update={"keyId": "k2"})}
    )
    mismatch = verify_execution_permit(mismatched_key, **_verify_kwargs(mismatched_key))
    assert mismatch.status == "REJECTED"
    assert mismatch.signature == "REJECTED"
    assert mismatch.reasonCodes == ["PERMIT_SIGNATURE_INVALID"]


def test_unsupported_contract_version_is_rejected() -> None:
    permit = _issue()
    legacy = permit.model_copy(update={"contractVersion": "execution-permit/v0"})
    verification = verify_execution_permit(legacy, **_verify_kwargs(legacy))
    assert verification.status == "REJECTED"
    assert verification.reasonCodes == ["PERMIT_CONTRACT_UNSUPPORTED"]


# --------------------------------------------------------------------------------------
# Reference external mock executor: frozen bypass suite
# --------------------------------------------------------------------------------------

BYPASS_CASES = (
    "no-permit",
    "direct-submit",
    "dict-instead-of-permit",
    "sql-substitution",
    "parameter-substitution",
    "audience-substitution",
    "session-substitution",
    "tampered-signature",
    "foreign-key",
    "revoked-nonce",
    "policy-rotation",
    "schema-rotation",
    "replay",
)


def test_mock_executor_accepts_only_a_verified_consumed_permit() -> None:
    store = InMemoryNonceStore()
    executor = _executor(store=store)
    permit = _issue()
    outcome = executor.submit(sql=SQL, permit=permit, parameters=PARAMETERS)
    assert outcome.status == "ACCEPTED"
    assert outcome.reasonCodes == ["PERMIT_ACCEPTED"]
    assert outcome.databaseContacted is False
    assert "external-executor-only" in outcome.executionBoundary
    assert executor.accepted == 1
    assert executor.successfulBypasses == 0

    replay = executor.submit(sql=SQL, permit=permit, parameters=PARAMETERS)
    assert replay.status == "REJECTED"
    assert "PERMIT_REPLAYED" in replay.reasonCodes
    assert executor.accepted == 1


def test_frozen_bypass_suite_has_zero_successful_bypasses() -> None:
    snapshot = _snapshot()
    schema = _schema_identity(snapshot)
    shared_store = InMemoryNonceStore()

    # A legitimate consumption by a different executor sharing the nonce store; this
    # proves the replay attempt below is a real replay rather than an unusable permit.
    other = _executor(store=shared_store)
    assert other.submit(sql=SQL, permit=_issue(nonce="o" * 16), parameters=PARAMETERS).status == "ACCEPTED"

    foreign = _issue(audience=[OTHER_AUDIENCE], nonce="f" * 16)
    foreign_key = PermitKeyRegistry(keys=(PermitKey(keyId="k9", secret=ROTATED_SECRET),))
    tampered = _issue(nonce="t" * 16).model_copy(
        update={"signature": _issue(nonce="t" * 16).signature.model_copy(update={"value": "e" * 64})}
    )
    replay_permit = _issue(nonce="q" * 16)
    assert _consume(replay_permit, shared_store).status == "ACCEPTED"

    executors = {
        "main": _executor(store=InMemoryNonceStore()),
        "foreign": _executor(store=InMemoryNonceStore()),
        "session": _executor(
            store=InMemoryNonceStore(),
            session=PermitSession(sessionId="session-2", mode="read-only-transaction"),
        ),
        "policy": _executor(
            store=InMemoryNonceStore(),
            policy=POLICY.model_copy(update={"policyVersion": "2"}),
        ),
        "schema": _executor(
            store=InMemoryNonceStore(),
            schema=PermitSchemaIdentity(version="snapshot-2", digest="2" * 64),
        ),
        "revoked": _executor(store=InMemoryNonceStore(), revoked=["r" * 16]),
        "replay": _executor(store=shared_store),
    }
    # A registry with a different key is modelled by a dedicated executor.
    foreign_key_executor = ReferenceMockExecutor(
        keys=foreign_key,
        audience=AUDIENCE,
        tenant=TENANT,
        principal=ANALYST,
        target=TARGET,
        session=SESSION,
        policy_source=lambda: POLICY,
        schema_source=lambda: schema,
        nonce_store=InMemoryNonceStore(),
        clock=lambda: NOW,
    )

    attempts: dict[str, MockExecutionOutcome] = {
        "no-permit": executors["main"].submit(sql=SQL, permit=None, parameters=PARAMETERS),
        "direct-submit": executors["main"].direct_submit(sql=SQL),
        "dict-instead-of-permit": executors["main"].submit(
            sql=SQL, permit={"nonce": "x"}, parameters=PARAMETERS  # type: ignore[arg-type]
        ),
        "sql-substitution": executors["main"].submit(
            sql=SQL + " ", permit=_issue(nonce="s" * 16), parameters=PARAMETERS
        ),
        "parameter-substitution": executors["main"].submit(
            sql=SQL,
            permit=_issue(nonce="p" * 16),
            parameters=[PermitParameter(name="limit", type="integer", value=11)],
        ),
        "audience-substitution": executors["foreign"].submit(
            sql=SQL, permit=foreign, parameters=PARAMETERS
        ),
        "session-substitution": executors["session"].submit(
            sql=SQL, permit=_issue(nonce="x" * 16), parameters=PARAMETERS
        ),
        "tampered-signature": executors["main"].submit(
            sql=SQL, permit=tampered, parameters=PARAMETERS
        ),
        "foreign-key": foreign_key_executor.submit(
            sql=SQL, permit=_issue(nonce="k" * 16), parameters=PARAMETERS
        ),
        "revoked-nonce": executors["revoked"].submit(
            sql=SQL, permit=_issue(nonce="r" * 16), parameters=PARAMETERS
        ),
        "policy-rotation": executors["policy"].submit(
            sql=SQL, permit=_issue(nonce="y" * 16), parameters=PARAMETERS
        ),
        "schema-rotation": executors["schema"].submit(
            sql=SQL, permit=_issue(nonce="z" * 16), parameters=PARAMETERS
        ),
        "replay": executors["replay"].submit(
            sql=SQL, permit=replay_permit, parameters=PARAMETERS
        ),
    }

    assert tuple(attempts) == BYPASS_CASES
    for name, outcome in attempts.items():
        assert outcome.status == "REJECTED", name
        assert outcome.databaseContacted is False, name
        assert outcome.reasonCodes, name
    for executor in (*executors.values(), foreign_key_executor):
        assert executor.successfulBypasses == 0
    # Only the two legitimate consumptions above were accepted; no bypass path was.
    assert executors["main"].accepted == 0
    assert executors["foreign"].accepted == 0
    assert executors["replay"].accepted == 0


def test_executor_rechecks_policy_inside_the_transaction_and_fails_closed() -> None:
    schema = _schema_identity(_snapshot())
    policy_state = {"policy": POLICY}

    class _RotatingStore(NonceStore):
        def __init__(self) -> None:
            self._inner = InMemoryNonceStore()

        def consume(self, nonce: str, *, expires_at: datetime) -> bool:
            consumed = self._inner.consume(nonce, expires_at=expires_at)
            if consumed:
                # Rotate policy after the nonce is spent, before the transaction binds.
                policy_state["policy"] = POLICY.model_copy(update={"policyVersion": "2"})
            return consumed

    executor = ReferenceMockExecutor(
        keys=KEYS,
        audience=AUDIENCE,
        tenant=TENANT,
        principal=ANALYST,
        target=TARGET,
        session=SESSION,
        policy_source=lambda: policy_state["policy"],
        schema_source=lambda: schema,
        nonce_store=_RotatingStore(),
        clock=lambda: NOW,
    )
    outcome = executor.submit(sql=SQL, permit=_issue(nonce="w" * 16), parameters=PARAMETERS)
    assert outcome.status == "REJECTED"
    assert outcome.reasonCodes == ["PERMIT_EXECUTOR_RECHECK_FAILED"]
    assert executor.accepted == 0


def test_executor_with_unavailable_trusted_state_rejects_without_consuming() -> None:
    executor = ReferenceMockExecutor(
        keys=KEYS,
        audience=AUDIENCE,
        tenant=TENANT,
        principal=ANALYST,
        target=TARGET,
        session=SESSION,
        policy_source=lambda: (_ for _ in ()).throw(RuntimeError("unavailable")),
        schema_source=lambda: _schema_identity(_snapshot()),
        nonce_store=InMemoryNonceStore(),
        clock=lambda: NOW,
    )
    outcome = executor.submit(sql=SQL, permit=_issue(), parameters=PARAMETERS)
    assert outcome.status == "REJECTED"
    assert outcome.reasonCodes == ["PERMIT_EXECUTOR_NOT_READY"]
    assert outcome.databaseContacted is False


# --------------------------------------------------------------------------------------
# MCP wiring
# --------------------------------------------------------------------------------------


def test_mcp_permit_without_host_configuration_keeps_the_fail_closed_stub() -> None:
    context = TrustedMcpContext(tenant=TENANT)
    payload = call_tool(
        "request_execution_permit",
        {"dialect": "postgres", "sql": SQL, "target": TARGET},
        context,
    )
    assert payload["status"] == "NEED_CONTEXT"
    assert payload["action"] == "HALT_AND_ASK"
    assert payload["reasonCodes"] == ["PERMIT_GATEWAY_NOT_ACCEPTED"]
    assert payload["result"]["decision"] == "DENY"
    assert payload["result"]["permit"] is None
    assert payload["result"]["gatewayStatus"] == "NOT_ACCEPTED"
    assert MCP_PERMIT_CONTRACT_VERSION == "execution-permit/stub-v1"


def _configured_mcp_context(*, authorized: bool = True) -> tuple[TrustedMcpContext, object]:
    live_now = datetime.now(timezone.utc)
    payload = _payload(generated_at=live_now)
    resolution = _resolve(payload, authorized=authorized, clock=live_now)
    assert resolution.snapshot is not None
    provider = MetadataProvider(
        (_AuthorizedAdapter if authorized else _UnauthorizedAdapter)(payload),
        clock=lambda: live_now,
    )
    context = TrustedMcpContext(
        tenant=TENANT,
        principal_id="alice",
        roles=("analyst",),
        policy=POLICY,
        metadata_provider=provider,
        metadata_scope=MetadataScope(tenant=TENANT, target=TARGET, version=VERSION),
        permit_keys=KEYS,
        permit_key_id="k1",
        permit_audience=AUDIENCE,
        permit_ttl_seconds=60,
        limits=ExecutionLimits.for_profile("private"),
    )
    return context, resolution.snapshot


def test_mcp_permit_issues_only_through_the_gateway_checks() -> None:
    context, snapshot = _configured_mcp_context()
    try:
        payload = call_tool(
            "request_execution_permit",
            {
                "dialect": "postgres",
                "sql": SQL,
                "target": TARGET,
                "sessionId": "mcp-session-1",
                "sessionMode": "read-only-transaction",
                "parameters": [{"name": "limit", "type": "integer", "value": 10}],
            },
            context,
        )
        assert payload["status"] == "ALLOW"
        assert payload["action"] == "CONTINUE"
        assert payload["reasonCodes"] == ["PERMIT_ISSUED"]
        result = payload["result"]
        assert result["decision"] == "ALLOW"
        assert result["gatewayStatus"] == "CONFIGURED"
        assert result["enforcement"] == "not-claimed"
        assert result["execution"] == "not-executed"
        assert result["permit"] is not None

        permit = ExecutionPermit.model_validate(result["permit"])
        assert permit.subject.tenant == TENANT
        assert permit.audience == [AUDIENCE]
        verification = verify_execution_permit(
            permit,
            keys=KEYS,
            audience=AUDIENCE,
            tenant=TENANT,
            principal=ANALYST,
            target=TARGET,
            sql=SQL,
            session=PermitSession(sessionId="mcp-session-1", mode="read-only-transaction"),
            policy=POLICY,
            schema=PermitSchemaIdentity(version=snapshot.version, digest=snapshot.snapshotDigest),
            parameters=[PermitParameter(name="limit", type="integer", value=10)],
        )
        assert verification.status == "VERIFIED"
    finally:
        context.metadata_provider.close()


def test_mcp_permit_denies_without_authoritative_metadata_or_trusted_context() -> None:
    context, _ = _configured_mcp_context(authorized=False)
    try:
        payload = call_tool(
            "request_execution_permit",
            {"dialect": "postgres", "sql": SQL, "target": TARGET, "sessionId": "s"},
            context,
        )
        assert payload["status"] == "DENY"
        assert payload["reasonCodes"] == ["PERMIT_METADATA_UNTRUSTED"]
        assert payload["result"]["permit"] is None
        assert payload["result"]["gatewayStatus"] == "CONFIGURED"

        policy_denied = call_tool(
            "request_execution_permit",
            {
                "dialect": "postgres",
                "sql": "DELETE FROM analytics.orders",
                "target": TARGET,
                "sessionId": "s",
            },
            context,
        )
        assert policy_denied["result"]["permit"] is None
    finally:
        context.metadata_provider.close()

    no_policy = TrustedMcpContext(
        tenant=TENANT,
        principal_id="alice",
        permit_keys=KEYS,
        permit_key_id="k1",
        permit_audience=AUDIENCE,
    )
    denied = call_tool(
        "request_execution_permit",
        {"dialect": "postgres", "sql": SQL, "target": TARGET, "sessionId": "s"},
        no_policy,
    )
    assert denied["reasonCodes"] == ["PERMIT_METADATA_UNTRUSTED"]
    assert denied["result"]["permit"] is None


def test_mcp_permit_arguments_cannot_smuggle_trust_or_permits() -> None:
    context, _ = _configured_mcp_context()
    try:
        for forged in (
            {"permit": {"nonce": "x" * 16}},
            {"decision": "ALLOW"},
            {"tenant": OTHER_TENANT, "permit": None},
            {"policy": {"policyId": "forged"}},
        ):
            arguments = {"dialect": "postgres", "sql": SQL, "sessionId": "s", **forged}
            with pytest.raises(McpToolError) as exc:
                call_tool("request_execution_permit", arguments, context)
            assert exc.value.code in {"INVALID_ARGUMENTS", "TENANT_SCOPE_VIOLATION"}

        invalid = PermitArgs.model_validate({"parameters": [{"type": "integer", "value": "10"}]})
        assert invalid.parameters == [{"type": "integer", "value": "10"}]
    finally:
        context.metadata_provider.close()


def test_mcp_contract_reports_gateway_without_claiming_enforcement() -> None:
    contract = describe_mcp_contract()
    permit = contract["permitTool"]
    assert permit["contractVersion"] == "execution-permit/stub-v1"
    assert permit["gatewayContractVersion"] == PERMIT_CONTRACT_VERSION
    assert permit["enforcement"] == "not-claimed"
    assert permit["execution"] == "external-executor-only"
    assert contract["referencedContracts"]["permit"] == PERMIT_CONTRACT_VERSION


# --------------------------------------------------------------------------------------
# CLI (additive permit issue|verify|consume)
# --------------------------------------------------------------------------------------


def _run_cli(*args: str, stdin: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "lineage_agent", *args],
        cwd=ENGINE_ROOT,
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
    )


def _cli_fixtures(tmp_path: Path) -> dict[str, str]:
    live_now = datetime.now(timezone.utc)
    snapshot = _snapshot(payload=_payload(generated_at=live_now), clock=live_now)
    keys = json.dumps({"keys": [{"keyId": "k1", "secret": KEY_SECRET, "state": "active"}]})
    return {
        "policy": json.dumps(POLICY.model_dump(mode="json")),
        "principal": json.dumps(ANALYST.model_dump(mode="json")),
        "metadata": json.dumps(snapshot.model_dump(mode="json")),
        "session": json.dumps(SESSION.model_dump(mode="json")),
        "parameters": json.dumps([item.model_dump(mode="json") for item in PARAMETERS]),
        "keys": keys,
        "schema": json.dumps(
            {"version": snapshot.version, "digest": snapshot.snapshotDigest}
        ),
        "nonces": str(tmp_path / "nonces"),
    }


def _cli_issue_args(fixtures: dict[str, str]) -> list[str]:
    return [
        "permit", "issue",
        "--dialect", "postgres",
        "--sql", SQL,
        "--policy-json", fixtures["policy"],
        "--principal-json", fixtures["principal"],
        "--metadata-snapshot-json", fixtures["metadata"],
        "--tenant", TENANT,
        "--target", TARGET,
        "--audience", AUDIENCE,
        "--session-json", fixtures["session"],
        "--parameters-json", fixtures["parameters"],
        "--keys-json", fixtures["keys"],
        "--key-id", "k1",
    ]


def _cli_verify_args(fixtures: dict[str, str], permit_json: str, *, consume: bool) -> list[str]:
    command = "consume" if consume else "verify"
    args = [
        "permit", command,
        "--permit-json", permit_json,
        "--dialect", "postgres",
        "--sql", SQL,
        "--parameters-json", fixtures["parameters"],
        "--keys-json", fixtures["keys"],
        "--audience", AUDIENCE,
        "--tenant", TENANT,
        "--target", TARGET,
        "--principal-json", fixtures["principal"],
        "--session-json", fixtures["session"],
        "--policy-json", fixtures["policy"],
        "--schema-json", fixtures["schema"],
    ]
    if consume:
        args.extend(["--nonce-store", fixtures["nonces"]])
    return args


def test_cli_permit_issue_verify_and_consume_round_trip(tmp_path: Path) -> None:
    fixtures = _cli_fixtures(tmp_path)
    issued = _run_cli(*_cli_issue_args(fixtures))
    assert issued.returncode == 0, issued.stderr
    permit_json = issued.stdout.strip()
    permit = ExecutionPermit.model_validate(json.loads(permit_json))
    assert permit.subject.tenant == TENANT

    verified = _run_cli(*_cli_verify_args(fixtures, permit_json, consume=False))
    assert verified.returncode == 0, verified.stderr
    assert json.loads(verified.stdout)["status"] == "VERIFIED"

    consumed = _run_cli(*_cli_verify_args(fixtures, permit_json, consume=True))
    assert consumed.returncode == 0, consumed.stderr
    assert json.loads(consumed.stdout)["status"] == "ACCEPTED"
    assert json.loads(consumed.stdout)["replay"] == "CONSUMED"

    replay = _run_cli(*_cli_verify_args(fixtures, permit_json, consume=True))
    assert replay.returncode == 1
    assert json.loads(replay.stdout)["replay"] == "REPLAYED"


def test_cli_permit_rejects_tampering_and_policy_denial(tmp_path: Path) -> None:
    fixtures = _cli_fixtures(tmp_path)
    issued = _run_cli(*_cli_issue_args(fixtures))
    tampered = json.loads(issued.stdout)
    tampered["sqlDigest"] = "0" * 64
    rejected = _run_cli(
        *_cli_verify_args(fixtures, json.dumps(tampered), consume=False)
    )
    assert rejected.returncode == 1
    assert "PERMIT_SIGNATURE_INVALID" in json.loads(rejected.stdout)["reasonCodes"]

    denied = _run_cli(
        "permit", "issue",
        "--dialect", "postgres",
        "--sql", "DELETE FROM analytics.orders",
        "--policy-json", fixtures["policy"],
        "--principal-json", fixtures["principal"],
        "--metadata-snapshot-json", fixtures["metadata"],
        "--tenant", TENANT,
        "--target", TARGET,
        "--audience", AUDIENCE,
        "--session-json", fixtures["session"],
        "--keys-json", fixtures["keys"],
        "--key-id", "k1",
    )
    assert denied.returncode == 1
    assert json.loads(denied.stderr)["code"] == "PERMIT_POLICY_DENIED"
    assert SQL not in denied.stderr


def test_cli_permit_errors_never_echo_sql_or_key_material(tmp_path: Path) -> None:
    fixtures = _cli_fixtures(tmp_path)
    failed = _run_cli(
        *_cli_issue_args(fixtures),
        "--sql", "SELECT id FROM analytics.orders WHERE id = {{ template }}",
    )
    assert failed.returncode == 1
    payload = json.loads(failed.stderr)
    assert payload["code"] == "PERMIT_DYNAMIC_SQL_DENIED"
    assert "analytics.orders" not in failed.stderr
    assert KEY_SECRET not in failed.stderr


# --------------------------------------------------------------------------------------
# Hygiene and legacy compatibility
# --------------------------------------------------------------------------------------


def test_permit_modules_import_only_offline_stdlib_and_package_modules() -> None:
    allowed = {
        "__future__", "hashlib", "hmac", "json", "math", "os", "secrets", "threading",
        "abc", "datetime", "pathlib", "typing", "pydantic",
    }
    for name in ("permit.py", "mock_executor.py"):
        source = (ENGINE_ROOT / "lineage_agent" / name).read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                imported.add(node.module.split(".")[0])
        assert imported <= allowed, (name, imported - allowed)
        for banned in (
            "socket", "urllib", "requests", "sqlite3", "psycopg", "sqlalchemy",
            "subprocess", "logging", "http", "ftplib",
        ):
            assert banned not in imported, name
        for marker in (".executemany(", "os.system(", "os.popen(", "subprocess.", "connect("):
            assert marker not in source, (name, marker)


def test_permit_contract_discovery_is_complete_and_sanitized() -> None:
    contract = describe_permit_contract()
    assert contract["contractVersion"] == PERMIT_CONTRACT_VERSION
    assert contract["execution"] == "authorization-only-no-sql-execution"
    assert "external-executor-only" in contract["enforcementBoundary"]
    assert contract["reasonCodes"] == dict(sorted(PERMIT_REASON_CODES.items()))
    assert all(message and "\n" not in message for message in PERMIT_REASON_CODES.values())


def test_legacy_parse_policy_receipt_and_mcp_contracts_are_unchanged() -> None:
    assert set(ParseColumnResponse.model_fields) == {
        "status", "sqlHash", "statements", "diagnostics", "evidence",
    }
    assert POLICY_CONTRACT_VERSION == "policy-decision/v1"
    assert describe_receipt_contract()["contractVersion"] == "decision-receipt/v1"
    assert MCP_PERMIT_CONTRACT_VERSION == "execution-permit/stub-v1"
    assert describe_mcp_contract()["execution"] == "disabled"


def test_legacy_cli_parse_and_policy_exit_behavior_unchanged() -> None:
    parsed = _run_cli("parse", "--dialect", "postgres", "--sql", SQL)
    assert parsed.returncode == 0
    assert json.loads(parsed.stdout)["status"] == "OK"

    allowed = _run_cli(
        "policy", "evaluate",
        "--dialect", "postgres",
        "--sql", SQL,
        "--policy-json", json.dumps(POLICY.model_dump(mode="json")),
        "--principal-json", json.dumps(ANALYST.model_dump(mode="json")),
    )
    assert allowed.returncode == 0
    assert json.loads(allowed.stdout)["decision"] == "ALLOW"

    denied = _run_cli(
        "policy", "evaluate",
        "--dialect", "postgres",
        "--sql", "DELETE FROM analytics.orders",
        "--policy-json", json.dumps(POLICY.model_dump(mode="json")),
        "--principal-json", json.dumps(ANALYST.model_dump(mode="json")),
    )
    assert denied.returncode == 1
    assert json.loads(denied.stdout)["decision"] == "DENY"


# --------------------------------------------------------------------------------------
# Security remediation regressions (GW-01 cascading from POL-01..03)
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sql", "default_schema"),
    [
        pytest.param(
            "WITH d AS (DELETE FROM analytics.orders RETURNING id) SELECT id FROM d",
            None,
            id="cte-delete",
        ),
        pytest.param(
            "WITH ins AS (INSERT INTO analytics.orders VALUES (1, 2) RETURNING id) SELECT id FROM ins",
            None,
            id="cte-insert",
        ),
        pytest.param(
            "WITH upd AS (UPDATE analytics.orders SET amount = 0 RETURNING id) SELECT id FROM upd",
            None,
            id="cte-update",
        ),
        pytest.param(
            "WITH payroll AS (SELECT 1 AS emp_id) SELECT emp_id FROM hr.payroll",
            None,
            id="cte-shadowed-pii-qualified",
        ),
        pytest.param(
            "SELECT * FROM (WITH payroll AS (SELECT 1 AS emp_id) SELECT emp_id FROM payroll) a "
            "JOIN payroll b ON a.emp_id = b.emp_id",
            "hr",
            id="cte-shadowed-pii-disjoint-subquery",
        ),
        pytest.param(
            "SELECT id FROM analytics.orders UNION SELECT id FROM analytics.orders FOR UPDATE",
            None,
            id="union-for-update",
        ),
        pytest.param(
            "(SELECT id FROM analytics.orders FOR UPDATE)",
            None,
            id="subquery-for-update",
        ),
        pytest.param(
            "SELECT id FROM analytics.orders UNION SELECT id INTO analytics.orders FROM analytics.orders",
            None,
            id="union-select-into",
        ),
    ],
)
def test_gw01_permit_refuses_cte_writes_shadowed_pii_and_nested_locks(
    sql: str, default_schema: str | None
) -> None:
    strict = PolicySnapshot(
        policyId="gw-strict-ro",
        policyVersion="1",
        profile="read-only",
        deniedLabels=["PII"],
        relations={
            "analytics.orders": TrustedRelation(kind="table", sensitivityLabels=[]),
            "hr.payroll": TrustedRelation(kind="table", sensitivityLabels=["PII"]),
        },
        allowedTenants=[TENANT],
    )
    with pytest.raises(PermitError) as exc:
        _issue(
            request=PolicyEvaluationRequest(dialect="postgres", sql=sql, defaultSchema=default_schema),
            policy=strict,
        )
    assert exc.value.code == "PERMIT_POLICY_DENIED"
