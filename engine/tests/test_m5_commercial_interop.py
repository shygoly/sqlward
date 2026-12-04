"""M5 optional offline control-plane interoperability contract tests.

Verifies compliance with:
* Constitution C1-C10 (offline core, zero SQL execution, C6 telemetry sanitization, fail closed).
* Commercial ownership boundary in ``docs/architecture/guardrail-change-graph.md``.
* Excluded-file invariant in ``scripts/ci/verify-import.py``
  (``engine/contracts/control-plane-adapter.schema.json`` MUST NOT exist).
"""

from __future__ import annotations

import ast
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import time
from typing import Any

from pydantic import SecretStr
import pytest

import lineage_agent
from lineage_agent import (
    ALLOWED_USAGE_EVENT_FIELDS,
    INTEROP_ASSURANCE_SCOPE,
    INTEROP_CONTRACT_VERSION,
    INTEROP_SIGNATURE_ALGORITHM,
    PARSER_VERSION,
    AdapterHealthStatus,
    ControlPlaneAdapter,
    EntitlementKey,
    EntitlementKeyRegistry,
    EntitlementToken,
    EntitlementVerificationResult,
    IsolatedControlPlaneHook,
    NoopControlPlaneAdapter,
    OptInUsageEvent,
    ParseColumnRequest,
    TelemetrySanitizationError,
    build_sanitized_usage_event,
    describe_interop_contract,
    issue_local_entitlement,
    parse_column_lineage,
    validate_usage_event_payload,
    verify_local_entitlement,
)
import lineagekit

ENGINE_ROOT = Path(__file__).resolve().parent.parent
INTEROP_SCHEMA_PATH = ENGINE_ROOT / "contracts" / "control-plane-interop.v1.schema.json"
FORBIDDEN_COMMERCIAL_SCHEMA_PATH = ENGINE_ROOT / "contracts" / "control-plane-adapter.schema.json"
CONTROL_PLANE_MODULE_PATH = ENGINE_ROOT / "lineage_agent" / "control_plane.py"
PARSER_MODULE_PATH = ENGINE_ROOT / "lineage_agent" / "parser.py"
HTTP_APP_MODULE_PATH = ENGINE_ROOT / "lineage_agent" / "http_app.py"

FORBIDDEN_NETWORK_MODULES = frozenset(
    {
        "aiohttp",
        "ftplib",
        "grpc",
        "http",
        "httpx",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
        "urllib3",
        "websocket",
        "websockets",
        "xmlrpc",
    }
)

BASE_TIME = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
SYNTHETIC_SECRET_ACTIVE = "synthetic-local-interop-key-active-0123456789abcdef"
SYNTHETIC_SECRET_RETIRED = "synthetic-local-interop-key-retired-0123456789abcdef"
SYNTHETIC_SECRET_REVOKED = "synthetic-local-interop-key-revoked-0123456789abcdef"


def _sample_registry() -> EntitlementKeyRegistry:
    return EntitlementKeyRegistry(
        keys=(
            EntitlementKey(keyId="lk-local-active-1", secret=SecretStr(SYNTHETIC_SECRET_ACTIVE), state="active"),
            EntitlementKey(keyId="lk-local-retired-1", secret=SecretStr(SYNTHETIC_SECRET_RETIRED), state="retired"),
            EntitlementKey(keyId="lk-local-revoked-1", secret=SecretStr(SYNTHETIC_SECRET_REVOKED), state="revoked"),
        )
    )


def _sample_parse_request() -> ParseColumnRequest:
    return ParseColumnRequest(
        dialect="postgres",
        sql=(
            "INSERT INTO synthetic_dw.target_orders (order_id, masked_ref) "
            "SELECT src.order_id, MD5(src.customer_ref) FROM synthetic_raw.src_orders src"
        ),
        catalogSchema={
            "synthetic_raw.src_orders": ["order_id", "customer_ref"],
            "synthetic_dw.target_orders": ["order_id", "masked_ref"],
        },
    )


# --------------------------------------------------------------------------------------
# 1. Commercial boundary, schema integrity, and offline module hygiene
# --------------------------------------------------------------------------------------


def test_forbidden_commercial_adapter_schema_does_not_exist() -> None:
    """scripts/ci/verify-import.py explicitly forbids contracts/control-plane-adapter.schema.json."""
    assert not FORBIDDEN_COMMERCIAL_SCHEMA_PATH.exists()
    assert INTEROP_SCHEMA_PATH.is_file()


def test_interop_schema_defines_required_v1_contract_entities() -> None:
    schema = json.loads(INTEROP_SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["x-contract-version"] == INTEROP_CONTRACT_VERSION
    defs = schema["$defs"]

    entitlement = defs["EntitlementToken"]
    assert entitlement["additionalProperties"] is False
    assert set(entitlement["required"]) == {
        "contractVersion",
        "algorithm",
        "keyId",
        "subject",
        "features",
        "issuedAt",
        "expiresAt",
        "signature",
    }
    assert entitlement["properties"]["contractVersion"]["const"] == INTEROP_CONTRACT_VERSION
    assert entitlement["properties"]["algorithm"]["const"] == INTEROP_SIGNATURE_ALGORITHM

    usage = defs["OptInUsageEvent"]
    assert usage["additionalProperties"] is False
    assert set(usage["required"]) == ALLOWED_USAGE_EVENT_FIELDS
    assert set(usage["properties"].keys()) == ALLOWED_USAGE_EVENT_FIELDS
    assert usage["properties"]["contractVersion"]["const"] == INTEROP_CONTRACT_VERSION

    health = defs["AdapterHealthStatus"]
    assert health["enum"] == ["DISABLED", "ACTIVE", "DEGRADED_ISOLATED"]


def test_control_plane_module_has_zero_network_imports() -> None:
    tree = ast.parse(CONTROL_PLANE_MODULE_PATH.read_text(encoding="utf-8"))
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])

    overlap = imported_roots & FORBIDDEN_NETWORK_MODULES
    assert overlap == set(), f"Unexpected network imports in control_plane.py: {overlap}"


def test_core_parser_and_http_app_have_no_mandatory_control_plane_wiring() -> None:
    for path in (PARSER_MODULE_PATH, HTTP_APP_MODULE_PATH):
        source = path.read_text(encoding="utf-8")
        assert "control_plane" not in source


def test_additive_exports_available_on_both_namespaces() -> None:
    expected_symbols = (
        "INTEROP_CONTRACT_VERSION",
        "AdapterHealthStatus",
        "ControlPlaneAdapter",
        "NoopControlPlaneAdapter",
        "EntitlementKey",
        "EntitlementKeyRegistry",
        "EntitlementToken",
        "EntitlementVerificationResult",
        "OptInUsageEvent",
        "IsolatedControlPlaneHook",
        "TelemetrySanitizationError",
        "issue_local_entitlement",
        "verify_local_entitlement",
        "build_sanitized_usage_event",
        "validate_usage_event_payload",
        "describe_interop_contract",
    )
    for symbol in expected_symbols:
        assert hasattr(lineage_agent, symbol), f"missing {symbol} on lineage_agent"
        assert hasattr(lineagekit, symbol), f"missing {symbol} on lineagekit"
        assert getattr(lineage_agent, symbol) is getattr(lineagekit, symbol)

    meta = describe_interop_contract()
    assert meta["contractVersion"] == INTEROP_CONTRACT_VERSION
    assert meta["schemaPresent"] is True
    assert meta["offlineCoreRequired"] is True
    assert meta["telemetryDefaultOptIn"] is False
    assert meta["signatureAlgorithm"] == INTEROP_SIGNATURE_ALGORITHM


# --------------------------------------------------------------------------------------
# 2. Core offline parsing without registration, license, or telemetry
# --------------------------------------------------------------------------------------


def test_core_parsing_runs_identically_offline_without_control_plane_config() -> None:
    request = _sample_parse_request()
    direct = parse_column_lineage(request)

    default_hook = IsolatedControlPlaneHook()
    assert default_hook.status is AdapterHealthStatus.DISABLED
    assert default_hook.telemetry_opt_in is False
    assert default_hook.probe_health() is AdapterHealthStatus.DISABLED

    via_default_hook = default_hook.parse_with_optional_telemetry(request)
    assert via_default_hook == direct
    assert direct.status == "OK"
    assert len(direct.statements) == 1
    assert len(direct.statements[0].edges) == 2

    stats = default_hook.snapshot()
    assert stats.status is AdapterHealthStatus.DISABLED
    assert stats.eventsEmitted == 0
    assert stats.isolatedFailures == 0
    assert stats.lastFailureCode is None


def test_noop_adapter_satisfies_protocol_with_zero_side_effects() -> None:
    adapter = NoopControlPlaneAdapter()
    assert isinstance(adapter, ControlPlaneAdapter)
    assert adapter.health_status() is AdapterHealthStatus.DISABLED

    event = build_sanitized_usage_event(
        telemetry_opt_in=True,
        dialect="postgres",
        status="OK",
        statement_count=1,
        edge_count=2,
        elapsed_ms=1.5,
        occurred_at=BASE_TIME,
    )
    assert event is not None
    assert adapter.emit_usage_event(event) is None


# --------------------------------------------------------------------------------------
# 3. Fault and timeout isolation for optional adapters
# --------------------------------------------------------------------------------------


class _CrashingAdapter:
    name = "crashing-test-adapter"

    def emit_usage_event(self, event: OptInUsageEvent) -> None:
        raise RuntimeError("simulated control-plane outage: secret-backend-503")

    def on_entitlement_verified(self, result: EntitlementVerificationResult) -> None:
        raise RuntimeError("simulated entitlement callback crash")

    def health_status(self) -> AdapterHealthStatus:
        raise RuntimeError("simulated health probe crash")


class _SlowAdapter:
    name = "slow-test-adapter"

    def emit_usage_event(self, event: OptInUsageEvent) -> None:
        time.sleep(0.35)

    def on_entitlement_verified(self, result: EntitlementVerificationResult) -> None:
        time.sleep(0.35)

    def health_status(self) -> AdapterHealthStatus:
        time.sleep(0.35)
        return AdapterHealthStatus.ACTIVE


class _BadReturnAdapter:
    name = "bad-return-test-adapter"

    def emit_usage_event(self, event: OptInUsageEvent) -> Any:
        return {"unexpected": "payload"}

    def on_entitlement_verified(self, result: EntitlementVerificationResult) -> Any:
        return "unexpected-string"

    def health_status(self) -> Any:
        return "NOT_AN_ENUM"


class _RecordingAdapter:
    name = "recording-test-adapter"

    def __init__(self) -> None:
        self.events: list[OptInUsageEvent] = []
        self.verifications: list[EntitlementVerificationResult] = []

    def emit_usage_event(self, event: OptInUsageEvent) -> None:
        self.events.append(event)

    def on_entitlement_verified(self, result: EntitlementVerificationResult) -> None:
        self.verifications.append(result)

    def health_status(self) -> AdapterHealthStatus:
        return AdapterHealthStatus.ACTIVE


def test_crashing_adapter_is_isolated_and_never_breaks_community_parsing() -> None:
    request = _sample_parse_request()
    expected = parse_column_lineage(request)

    hook = IsolatedControlPlaneHook(_CrashingAdapter(), telemetry_opt_in=True, timeout_seconds=0.2)
    assert hook.status is AdapterHealthStatus.ACTIVE

    actual = hook.parse_with_optional_telemetry(request)
    assert actual == expected

    stats = hook.snapshot()
    assert stats.status is AdapterHealthStatus.DEGRADED_ISOLATED
    assert stats.isolatedFailures == 1
    assert stats.eventsEmitted == 0
    assert stats.lastFailureCode == "ADAPTER_EXCEPTION"
    # Health probe crash is also isolated and returns DEGRADED_ISOLATED.
    assert hook.probe_health() is AdapterHealthStatus.DEGRADED_ISOLATED
    assert hook.isolated_failures == 2

    # Community parsing continues cleanly on subsequent invocations.
    assert hook.parse_with_optional_telemetry(request) == expected


def test_slow_adapter_timeout_is_isolated_without_blocking_community_parsing() -> None:
    request = _sample_parse_request()
    expected = parse_column_lineage(request)

    hook = IsolatedControlPlaneHook(_SlowAdapter(), telemetry_opt_in=True, timeout_seconds=0.05)
    started = time.perf_counter()
    actual = hook.parse_with_optional_telemetry(request)
    elapsed = time.perf_counter() - started

    assert actual == expected
    assert elapsed < 0.30
    stats = hook.snapshot()
    assert stats.status is AdapterHealthStatus.DEGRADED_ISOLATED
    assert stats.isolatedFailures == 1
    assert stats.lastFailureCode == "ADAPTER_TIMEOUT"


def test_bad_return_adapter_is_isolated_as_degraded() -> None:
    request = _sample_parse_request()
    expected = parse_column_lineage(request)

    hook = IsolatedControlPlaneHook(_BadReturnAdapter(), telemetry_opt_in=True, timeout_seconds=0.2)
    actual = hook.parse_with_optional_telemetry(request)
    assert actual == expected

    stats = hook.snapshot()
    assert stats.status is AdapterHealthStatus.DEGRADED_ISOLATED
    assert stats.isolatedFailures == 1
    assert stats.lastFailureCode == "ADAPTER_INVALID_RETURN"
    assert hook.probe_health() is AdapterHealthStatus.DEGRADED_ISOLATED


def test_healthy_adapter_receives_sanitized_opt_in_event_only() -> None:
    request = _sample_parse_request()
    expected = parse_column_lineage(request)
    recorder = _RecordingAdapter()

    hook = IsolatedControlPlaneHook(recorder, telemetry_opt_in=True)
    actual = hook.parse_with_optional_telemetry(request)
    assert actual == expected
    assert hook.probe_health() is AdapterHealthStatus.ACTIVE

    stats = hook.snapshot()
    assert stats.status is AdapterHealthStatus.ACTIVE
    assert stats.eventsEmitted == 1
    assert stats.isolatedFailures == 0
    assert len(recorder.events) == 1

    serialized = recorder.events[0].model_dump_json()
    assert set(json.loads(serialized).keys()) == ALLOWED_USAGE_EVENT_FIELDS
    for forbidden in ("synthetic_dw", "target_orders", "synthetic_raw", "src_orders", "customer_ref", "SELECT", "MD5"):
        assert forbidden not in serialized


def test_opt_out_hook_never_invokes_registered_adapter_for_telemetry() -> None:
    request = _sample_parse_request()
    recorder = _RecordingAdapter()

    hook = IsolatedControlPlaneHook(recorder, telemetry_opt_in=False)
    hook.parse_with_optional_telemetry(request)

    assert recorder.events == []
    assert hook.events_emitted == 0
    assert hook.status is AdapterHealthStatus.ACTIVE


# --------------------------------------------------------------------------------------
# 4. Local offline entitlement verification (HMAC-SHA256)
# --------------------------------------------------------------------------------------


def test_valid_local_entitlement_verifies_offline() -> None:
    registry = _sample_registry()
    token = issue_local_entitlement(
        key_id="lk-local-active-1",
        subject="org:synthetic-tenant-01",
        features=("interop.telemetry", "interop.audit"),
        issued_at=BASE_TIME,
        expires_at=BASE_TIME + timedelta(hours=24),
        key_registry=registry,
    )

    result = verify_local_entitlement(token, registry, now=BASE_TIME + timedelta(hours=1))
    assert result.verified is True
    assert result.reasonCode == "ENTITLEMENT_VERIFIED"
    assert result.keyId == "lk-local-active-1"
    assert result.subject == "org:synthetic-tenant-01"
    assert result.features == ("interop.telemetry", "interop.audit")
    assert result.assuranceScope == INTEROP_ASSURANCE_SCOPE

    # Also verifies from plain JSON-decoded mapping identically.
    as_dict = json.loads(token.model_dump_json())
    assert verify_local_entitlement(as_dict, registry, now=BASE_TIME + timedelta(hours=1)) == result


def test_retired_key_verifies_rotated_token_but_cannot_issue_new_tokens() -> None:
    # Issue while active, then rotate key state to retired.
    active_registry = EntitlementKeyRegistry(
        keys=(EntitlementKey(keyId="lk-rotate-1", secret=SecretStr(SYNTHETIC_SECRET_RETIRED), state="active"),)
    )
    token = issue_local_entitlement(
        key_id="lk-rotate-1",
        subject="org:synthetic-tenant-02",
        features=("interop.telemetry",),
        issued_at=BASE_TIME,
        expires_at=BASE_TIME + timedelta(hours=12),
        key_registry=active_registry,
    )

    rotated_registry = EntitlementKeyRegistry(
        keys=(EntitlementKey(keyId="lk-rotate-1", secret=SecretStr(SYNTHETIC_SECRET_RETIRED), state="retired"),)
    )
    verified = verify_local_entitlement(token, rotated_registry, now=BASE_TIME + timedelta(minutes=30))
    assert verified.verified is True
    assert verified.reasonCode == "ENTITLEMENT_VERIFIED"

    with pytest.raises(ValueError, match="ENTITLEMENT_KEY_NOT_ACTIVE"):
        issue_local_entitlement(
            key_id="lk-rotate-1",
            subject="org:synthetic-tenant-02",
            features=("interop.telemetry",),
            issued_at=BASE_TIME,
            expires_at=BASE_TIME + timedelta(hours=12),
            key_registry=rotated_registry,
        )


def test_entitlement_expired_and_not_yet_valid_fail_closed() -> None:
    registry = _sample_registry()
    token = issue_local_entitlement(
        key_id="lk-local-active-1",
        subject="org:synthetic-tenant-03",
        features=("interop.telemetry",),
        issued_at=BASE_TIME,
        expires_at=BASE_TIME + timedelta(hours=2),
        key_registry=registry,
    )

    not_yet = verify_local_entitlement(token, registry, now=BASE_TIME - timedelta(seconds=1))
    assert not_yet.verified is False
    assert not_yet.reasonCode == "ENTITLEMENT_NOT_YET_VALID"
    assert not_yet.subject is None
    assert not_yet.features == ()

    at_boundary = verify_local_entitlement(token, registry, now=BASE_TIME + timedelta(hours=2))
    assert at_boundary.verified is False
    assert at_boundary.reasonCode == "ENTITLEMENT_EXPIRED"

    after_expiry = verify_local_entitlement(token, registry, now=BASE_TIME + timedelta(hours=3))
    assert after_expiry.verified is False
    assert after_expiry.reasonCode == "ENTITLEMENT_EXPIRED"
    assert after_expiry.subject is None
    assert after_expiry.features == ()


def test_entitlement_tampered_payload_or_signature_fails_closed() -> None:
    registry = _sample_registry()
    token = issue_local_entitlement(
        key_id="lk-local-active-1",
        subject="org:synthetic-tenant-04",
        features=("interop.telemetry",),
        issued_at=BASE_TIME,
        expires_at=BASE_TIME + timedelta(hours=2),
        key_registry=registry,
    )

    tampered_features = token.model_copy(update={"features": ("interop.telemetry", "interop.admin")})
    res_features = verify_local_entitlement(tampered_features, registry, now=BASE_TIME + timedelta(minutes=5))
    assert res_features.verified is False
    assert res_features.reasonCode == "ENTITLEMENT_SIGNATURE_INVALID"
    assert res_features.features == ()

    tampered_subject = token.model_copy(update={"subject": "org:other-tenant"})
    res_subject = verify_local_entitlement(tampered_subject, registry, now=BASE_TIME + timedelta(minutes=5))
    assert res_subject.verified is False
    assert res_subject.reasonCode == "ENTITLEMENT_SIGNATURE_INVALID"

    flipped_last = "0" if token.signature[-1] != "0" else "1"
    tampered_sig = token.model_copy(update={"signature": token.signature[:-1] + flipped_last})
    res_sig = verify_local_entitlement(tampered_sig, registry, now=BASE_TIME + timedelta(minutes=5))
    assert res_sig.verified is False
    assert res_sig.reasonCode == "ENTITLEMENT_SIGNATURE_INVALID"


def test_entitlement_revoked_or_unknown_key_fails_closed() -> None:
    # Issue with a key that is later revoked in the verifier's registry.
    issuer_reg = EntitlementKeyRegistry(
        keys=(EntitlementKey(keyId="lk-local-revoked-1", secret=SecretStr(SYNTHETIC_SECRET_REVOKED), state="active"),)
    )
    token = issue_local_entitlement(
        key_id="lk-local-revoked-1",
        subject="org:synthetic-tenant-05",
        features=("interop.telemetry",),
        issued_at=BASE_TIME,
        expires_at=BASE_TIME + timedelta(hours=2),
        key_registry=issuer_reg,
    )

    verifier_reg = _sample_registry()
    res_revoked = verify_local_entitlement(token, verifier_reg, now=BASE_TIME + timedelta(minutes=5))
    assert res_revoked.verified is False
    assert res_revoked.reasonCode == "ENTITLEMENT_KEY_REVOKED"

    unknown_token = token.model_copy(update={"keyId": "lk-nonexistent-99"})
    res_unknown = verify_local_entitlement(unknown_token, verifier_reg, now=BASE_TIME + timedelta(minutes=5))
    assert res_unknown.verified is False
    assert res_unknown.reasonCode == "ENTITLEMENT_KEY_UNKNOWN"


def test_entitlement_wrong_contract_version_algorithm_or_malformed_input_fails_closed() -> None:
    registry = _sample_registry()
    token = issue_local_entitlement(
        key_id="lk-local-active-1",
        subject="org:synthetic-tenant-06",
        features=("interop.telemetry",),
        issued_at=BASE_TIME,
        expires_at=BASE_TIME + timedelta(hours=2),
        key_registry=registry,
    )

    wrong_version_dict = token.model_dump()
    wrong_version_dict["contractVersion"] = "control-plane-interop/v0"
    res_ver_dict = verify_local_entitlement(wrong_version_dict, registry, now=BASE_TIME + timedelta(minutes=5))
    assert res_ver_dict.verified is False
    assert res_ver_dict.reasonCode == "ENTITLEMENT_CONTRACT_UNSUPPORTED"

    wrong_version_model = token.model_copy(update={"contractVersion": "control-plane-interop/v99"})
    res_ver_model = verify_local_entitlement(wrong_version_model, registry, now=BASE_TIME + timedelta(minutes=5))
    assert res_ver_model.verified is False
    assert res_ver_model.reasonCode == "ENTITLEMENT_CONTRACT_UNSUPPORTED"

    wrong_alg_dict = token.model_dump()
    wrong_alg_dict["algorithm"] = "NONE"
    res_alg = verify_local_entitlement(wrong_alg_dict, registry, now=BASE_TIME + timedelta(minutes=5))
    assert res_alg.verified is False
    assert res_alg.reasonCode == "ENTITLEMENT_ALGORITHM_UNSUPPORTED"

    inverted_window = token.model_copy(update={"expiresAt": token.issuedAt})
    res_window = verify_local_entitlement(inverted_window, registry, now=BASE_TIME)
    assert res_window.verified is False
    assert res_window.reasonCode == "ENTITLEMENT_TIME_WINDOW_INVALID"

    # Naive datetime fails closed.
    res_naive = verify_local_entitlement(token, registry, now=datetime(2026, 12, 1, 12, 5, 0))
    assert res_naive.verified is False
    assert res_naive.reasonCode == "ENTITLEMENT_INPUT_INVALID"

    # Non-mapping / malformed input fails closed without raising.
    res_bad = verify_local_entitlement("not-a-token", registry, now=BASE_TIME)  # type: ignore[arg-type]
    assert res_bad.verified is False
    assert res_bad.reasonCode == "ENTITLEMENT_INPUT_INVALID"


def test_entitlement_verification_failure_and_adapter_crash_never_disable_parsing() -> None:
    registry = _sample_registry()
    hook = IsolatedControlPlaneHook(_CrashingAdapter(), telemetry_opt_in=False)

    result = hook.verify_entitlement({"contractVersion": "bad/v0"}, registry, now=BASE_TIME)
    assert result.verified is False
    assert result.reasonCode == "ENTITLEMENT_CONTRACT_UNSUPPORTED"
    assert hook.status is AdapterHealthStatus.DEGRADED_ISOLATED

    # Community parsing remains completely unaffected.
    req = _sample_parse_request()
    assert hook.parse_with_optional_telemetry(req) == parse_column_lineage(req)


# --------------------------------------------------------------------------------------
# 5. Opt-in telemetry sanitization (Constitution C6)
# --------------------------------------------------------------------------------------


def test_telemetry_opt_out_by_default_emits_nothing() -> None:
    assert build_sanitized_usage_event(dialect="postgres", status="OK") is None
    assert build_sanitized_usage_event(telemetry_opt_in=False, dialect="postgres", status="OK") is None

    with pytest.raises(TelemetrySanitizationError):
        build_sanitized_usage_event(telemetry_opt_in="yes")  # type: ignore[arg-type]


def test_telemetry_opt_in_emits_strict_allowlisted_counters() -> None:
    event = build_sanitized_usage_event(
        telemetry_opt_in=True,
        event_type="parse.completed",
        dialect="postgresql",  # canonicalized to "postgres"
        status="OK",
        statement_count=3,
        edge_count=12,
        elapsed_ms=4.2567,
        parser_version=PARSER_VERSION,
        occurred_at=BASE_TIME,
    )
    assert isinstance(event, OptInUsageEvent)
    dumped = event.model_dump()
    assert set(dumped.keys()) == ALLOWED_USAGE_EVENT_FIELDS
    assert dumped["contractVersion"] == INTEROP_CONTRACT_VERSION
    assert dumped["dialect"] == "postgres"
    assert dumped["statementCount"] == 3
    assert dumped["edgeCount"] == 12
    assert dumped["elapsedMs"] == 4.257
    assert dumped["parserVersion"] == PARSER_VERSION
    assert dumped["occurredAt"] == "2026-12-01T12:00:00Z"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"sql": "SELECT a FROM secret_table"},
        {"tableName": "prod.customers"},
        {"columnName": "ssn"},
        {"tenantSecret": "top-secret-token"},
        {"extra_fields": {"rawSql": "SELECT 1"}},
        {"dialect": "SELECT * FROM prod.users"},
        {"dialect": "prod.schema.users"},
        {"status": "OK; DROP TABLE users"},
        {"event_type": "parse.completed -- SELECT 1"},
        {"parser_version": "1.0.0-SELECT-secret"},
        {"statement_count": True},
        {"edge_count": -1},
        {"elapsed_ms": float("nan")},
        {"elapsed_ms": -0.5},
    ],
)
def test_telemetry_rejects_raw_sql_identifiers_secrets_and_extra_fields_fail_closed(kwargs: dict[str, Any]) -> None:
    with pytest.raises(TelemetrySanitizationError) as exc_info:
        build_sanitized_usage_event(telemetry_opt_in=True, occurred_at=BASE_TIME, **kwargs)

    # Error message itself must be sanitized and never echo raw SQL/secrets/identifiers (C6).
    msg = str(exc_info.value)
    for forbidden in ("secret_table", "prod.customers", "top-secret-token", "DROP TABLE", "prod.users"):
        assert forbidden not in msg


def test_validate_usage_event_payload_enforces_strict_schema_and_forbids_extras() -> None:
    valid_payload = {
        "contractVersion": INTEROP_CONTRACT_VERSION,
        "eventType": "parse.completed",
        "dialect": "postgres",
        "status": "OK",
        "statementCount": 1,
        "edgeCount": 2,
        "elapsedMs": 1.25,
        "parserVersion": PARSER_VERSION,
        "occurredAt": "2026-12-01T12:00:00Z",
    }
    validated = validate_usage_event_payload(valid_payload)
    assert validated.dialect == "postgres"

    # Extra property rejected fail-closed.
    with_extra = dict(valid_payload, rawSql="SELECT id FROM tbl")
    with pytest.raises(TelemetrySanitizationError):
        validate_usage_event_payload(with_extra)

    # Missing required field rejected fail-closed.
    missing_field = dict(valid_payload)
    missing_field.pop("edgeCount")
    with pytest.raises(TelemetrySanitizationError):
        validate_usage_event_payload(missing_field)

    # Non-canonical dialect alias rejected by raw payload validator.
    non_canonical = dict(valid_payload, dialect="postgresql")
    with pytest.raises(TelemetrySanitizationError):
        validate_usage_event_payload(non_canonical)
