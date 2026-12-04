"""Reference *external mock executor* harness for ``execution-permit/v1``.

This module is deliberately not a database client and not an execution engine. It
models the only boundary at which a permit may be honoured: an external executor that

1. receives a permit plus the exact SQL bytes and typed parameters,
2. verifies the permit against its own trusted tenant/principal/target/audience,
   session semantics, current policy and current schema,
3. atomically consumes the nonce *inside its own transaction*, then
4. rechecks policy/schema/revocation before binding the permit to the transaction.

The harness reports ``ACCEPTED``/``REJECTED`` and never contacts a database. It counts
direct-path attempts so a frozen negative suite can assert zero successful bypasses.
Production database privileges, statement execution and the real transaction-bound
recheck belong to the external executor, not to LineageKit.
"""

from __future__ import annotations

import threading
from datetime import datetime
from typing import Callable, Iterable, Literal, Sequence

from pydantic import BaseModel, ConfigDict, Field

from .permit import (
    PERMIT_ENFORCEMENT_BOUNDARY,
    ExecutionPermit,
    NonceStore,
    PermitConsumption,
    PermitKeyRegistry,
    PermitParameter,
    PermitSchemaIdentity,
    PermitSession,
    PermitVerification,
    consume_execution_permit,
    verify_execution_permit,
)
from .policy import PolicySnapshot, TrustedPrincipal

EXECUTOR_BOUNDARY = PERMIT_ENFORCEMENT_BOUNDARY


class MockExecutionOutcome(BaseModel):
    """One executor decision. ``databaseContacted`` is always false by construction."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Literal["ACCEPTED", "REJECTED"]
    reasonCodes: list[str] = Field(min_length=1)
    consumption: PermitConsumption | None = None
    verification: PermitVerification | None = None
    executionBoundary: str = EXECUTOR_BOUNDARY
    databaseContacted: Literal[False] = False


class ReferenceMockExecutor:
    """Permit-consuming mock executor with an explicit, always-rejected direct path."""

    def __init__(
        self,
        *,
        keys: PermitKeyRegistry,
        audience: str,
        tenant: str,
        principal: TrustedPrincipal,
        target: str,
        session: PermitSession,
        policy_source: Callable[[], PolicySnapshot],
        schema_source: Callable[[], PermitSchemaIdentity],
        nonce_store: NonceStore | None,
        revoked_source: Callable[[], Iterable[str]] | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._keys = keys
        self._audience = audience
        self._tenant = tenant
        self._principal = principal
        self._target = target
        self._session = session
        self._policy_source = policy_source
        self._schema_source = schema_source
        self._nonce_store = nonce_store
        self._revoked_source = revoked_source or (lambda: ())
        self._clock = clock
        self._lock = threading.Lock()
        self._accepted = 0
        self._rejected = 0
        self._direct_path_attempts = 0
        self._successful_bypasses = 0

    # -- observability -----------------------------------------------------------------

    @property
    def accepted(self) -> int:
        with self._lock:
            return self._accepted

    @property
    def rejected(self) -> int:
        with self._lock:
            return self._rejected

    @property
    def directPathAttempts(self) -> int:
        with self._lock:
            return self._direct_path_attempts

    @property
    def successfulBypasses(self) -> int:
        with self._lock:
            return self._successful_bypasses

    # -- submission --------------------------------------------------------------------

    def submit(
        self,
        *,
        sql: str,
        permit: ExecutionPermit | None,
        parameters: Sequence[PermitParameter] = (),
    ) -> MockExecutionOutcome:
        """Verify + consume a permit and report accept/reject. Never contacts a database."""
        if not isinstance(permit, ExecutionPermit):
            return self._direct_path_rejected()
        if not isinstance(sql, str):
            with self._lock:
                self._rejected += 1
            return MockExecutionOutcome(
                status="REJECTED", reasonCodes=["PERMIT_INPUT_INVALID"]
            )

        policy, schema, revoked = self._trusted_state()
        if policy is None or schema is None:
            return self._rejected_outcome(["PERMIT_EXECUTOR_NOT_READY"], verification=None)

        consumption = consume_execution_permit(
            permit,
            keys=self._keys,
            audience=self._audience,
            tenant=self._tenant,
            principal=self._principal,
            target=self._target,
            sql=sql,
            session=self._session,
            policy=policy,
            schema=schema,
            nonce_store=self._nonce_store,
            parameters=parameters,
            now=None if self._clock is None else self._clock(),
            revoked_permits=revoked,
        )
        if consumption.status != "ACCEPTED":
            return self._rejected_outcome(
                list(consumption.reasonCodes),
                verification=consumption.verification,
                consumption=consumption,
            )

        # Transaction-bound recheck: the executor re-reads its trusted state after the
        # nonce is spent. If policy, schema or revocation changed in that window the
        # permit is not bound to this transaction and the request is rejected (the
        # nonce remains consumed: fail closed, never re-use).
        recheck_policy, recheck_schema, recheck_revoked = self._trusted_state()
        if (
            recheck_policy is None
            or recheck_schema is None
            or recheck_policy.digest() != policy.digest()
            or recheck_schema != schema
            or permit.nonce in set(recheck_revoked)
            or permit.nonce in set(revoked)
        ):
            return self._rejected_outcome(
                ["PERMIT_EXECUTOR_RECHECK_FAILED"],
                verification=consumption.verification,
                consumption=consumption,
            )

        with self._lock:
            self._accepted += 1
        return MockExecutionOutcome(
            status="ACCEPTED",
            reasonCodes=["PERMIT_ACCEPTED"],
            consumption=consumption,
            verification=consumption.verification,
        )

    def verify_only(
        self,
        *,
        sql: str,
        permit: ExecutionPermit,
        parameters: Sequence[PermitParameter] = (),
    ) -> PermitVerification:
        """Verify without consuming. This can never authorize execution."""
        policy, schema, revoked = self._trusted_state()
        if policy is None or schema is None:
            raise RuntimeError("executor trusted state is unavailable")
        return verify_execution_permit(
            permit,
            keys=self._keys,
            audience=self._audience,
            tenant=self._tenant,
            principal=self._principal,
            target=self._target,
            sql=sql,
            session=self._session,
            policy=policy,
            schema=schema,
            parameters=parameters,
            now=None if self._clock is None else self._clock(),
            revoked_permits=revoked,
        )

    def direct_submit(self, *, sql: str) -> MockExecutionOutcome:
        """The forbidden direct path. Always rejected; exists to prove zero bypasses."""
        return self._direct_path_rejected()

    # -- internals ---------------------------------------------------------------------

    def _trusted_state(
        self,
    ) -> tuple[PolicySnapshot | None, PermitSchemaIdentity | None, frozenset[str]]:
        try:
            policy = self._policy_source()
            schema = self._schema_source()
            revoked = frozenset(self._revoked_source())
        except Exception:
            return None, None, frozenset()
        if not isinstance(policy, PolicySnapshot) or not isinstance(schema, PermitSchemaIdentity):
            return None, None, frozenset()
        return policy, schema, revoked

    def _direct_path_rejected(self) -> MockExecutionOutcome:
        with self._lock:
            self._direct_path_attempts += 1
            self._rejected += 1
        return MockExecutionOutcome(
            status="REJECTED", reasonCodes=["PERMIT_EXECUTOR_DIRECT_PATH_FORBIDDEN"]
        )

    def _rejected_outcome(
        self,
        codes: list[str],
        *,
        verification: PermitVerification | None,
        consumption: PermitConsumption | None = None,
    ) -> MockExecutionOutcome:
        with self._lock:
            self._rejected += 1
        return MockExecutionOutcome(
            status="REJECTED",
            reasonCodes=list(codes) or ["PERMIT_EXECUTOR_NOT_READY"],
            verification=verification,
            consumption=consumption,
        )
