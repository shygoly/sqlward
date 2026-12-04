"""M7 MetadataProvider v1 acceptance tests.

Covers: provenance/completeness/freshness/digest contract, partial/absent/stale/
unavailable context => NEED_CONTEXT for protected checks, cross-tenant cache
isolation, forged/unauthorized snapshot rejection, column-order/case preserving
digest, offline legacy parity, bounded provider timeout, hard cache cap and
eviction without stale reuse, revision invalidation, and identifier-free reasons.

All fixtures are synthetic; no SQL is executed and no network call is made.
"""

from __future__ import annotations

import inspect
import json
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from lineage_agent import (
    BINDING_REPORT_VERSION,
    METADATA_PROVIDER_VERSION,
    AuthorizedCatalogAdapter,
    BindingReportRequest,
    CatalogPayload,
    CatalogTableSchema,
    DialectContext,
    ExecutionLimits,
    FunctionMetadata,
    MetadataProvider,
    MetadataProviderError,
    MetadataRequest,
    ParseColumnRequest,
    SensitivityLabel,
    StaticMetadataRequest,
    TableMetadata,
    ViewMetadata,
    build_binding_report,
    compute_payload_digest,
    parse_column_lineage,
    resolve_static_metadata,
    seal_catalog_payload,
)
from lineage_agent import metadata as metadata_module
from lineage_agent.parser import schema_fingerprint

ENGINE_ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
TENANT = "tenant-a"
TARGET = "warehouse"
VERSION = "snapshot-1"
SECRET_SENTINELS = ("tenant-a", "tenant-b", "warehouse", "ods.t", "customer_id")


# --------------------------------------------------------------------------------------
# Fixtures and helpers
# --------------------------------------------------------------------------------------


def table(name: str = "ods.t", columns: tuple[str, ...] = ("id", "customer_id")) -> TableMetadata:
    return TableMetadata(name=name, columns=columns)


def make_payload(
    *,
    tenant: str = TENANT,
    target: str = TARGET,
    version: str = VERSION,
    tables: tuple[TableMetadata, ...] | None = None,
    completeness: str = "complete",
    generated_at: datetime = NOW,
    revision: str = "rev-1",
    dialect_context=None,
    sensitivity: tuple[SensitivityLabel, ...] = (),
    functions: tuple[FunctionMetadata, ...] = (),
    views: tuple[ViewMetadata, ...] = (),
    digest: str | None = "auto",
) -> CatalogPayload:
    payload = CatalogPayload(
        tenant=tenant,
        target=target,
        version=version,
        sourceSystem="datagovernance",
        revision=revision,
        generatedAt=generated_at,
        tables=(table(),) if tables is None else tables,
        completeness=completeness,  # type: ignore[arg-type]
        dialectContext=dialect_context,
        sensitivity=sensitivity,
        functions=functions,
        views=views,
    )
    if digest == "auto":
        return seal_catalog_payload(payload)
    if digest is None:
        return payload
    return payload.model_copy(update={"digest": digest})


class FakeDataGovernanceAdapter(AuthorizedCatalogAdapter):
    """In-memory fake of an authorized DataGovernance metadata source."""

    authorized = True

    def __init__(self, payloads: dict[tuple[str, str, str], CatalogPayload] | None = None) -> None:
        self.payloads = dict(payloads or {})
        self.fetch_calls = 0
        self.delay_seconds = 0.0
        self.failure: Exception | None = None

    def fetch(self, scope):
        self.fetch_calls += 1
        if self.delay_seconds:
            time.sleep(self.delay_seconds)
        if self.failure is not None:
            raise self.failure
        payload = self.payloads.get((scope.tenant, scope.target, scope.version))
        if payload is None:
            raise MetadataProviderError(
                "METADATA_ABSENT", "no metadata context is available for the requested scope"
            )
        return payload


def single_provider(payload: CatalogPayload | None = None, *, clock=None, **kwargs) -> tuple[MetadataProvider, FakeDataGovernanceAdapter]:
    adapter = FakeDataGovernanceAdapter()
    if payload is not None:
        adapter.payloads[(payload.tenant, payload.target, payload.version)] = payload
    provider = MetadataProvider(adapter, clock=clock or (lambda: NOW), **kwargs)
    return provider, adapter


def request(**overrides) -> MetadataRequest:
    values = {"tenant": TENANT, "target": TARGET, "version": VERSION}
    values.update(overrides)
    return MetadataRequest(**values)


def assert_sanitized(resolution) -> None:
    assert resolution.reason is not None
    for sentinel in SECRET_SENTINELS:
        assert sentinel not in resolution.reason.lower()


# --------------------------------------------------------------------------------------
# Contract envelope, provenance and digest
# --------------------------------------------------------------------------------------


def test_complete_fresh_authorized_snapshot_resolves_with_provenance_and_digest() -> None:
    payload = make_payload()
    provider, adapter = single_provider(payload)
    try:
        resolution = provider.resolve(request())
    finally:
        provider.close()

    assert resolution.contractVersion == METADATA_PROVIDER_VERSION == "metadata-provider/v1"
    assert resolution.status == "RESOLVED"
    assert resolution.usableForProtectedChecks is True
    assert resolution.reasonCode is None and resolution.reason is None
    assert resolution.authoritative is True
    assert resolution.cache == "miss"
    assert adapter.fetch_calls == 1

    snapshot = resolution.snapshot
    assert snapshot is not None
    assert (snapshot.tenant, snapshot.target, snapshot.version) == (TENANT, TARGET, VERSION)
    assert snapshot.provenance.sourceSystem == "datagovernance"
    assert snapshot.provenance.revision == "rev-1"
    assert snapshot.provenance.generatedAt == NOW
    assert snapshot.completeness == "complete"
    assert snapshot.freshness.state == "fresh"
    assert snapshot.freshness.ageSeconds == 0.0
    assert snapshot.catalogDigest == schema_fingerprint({"ods.t": ["id", "customer_id"]})
    assert snapshot.snapshotDigest == compute_payload_digest(payload)


def test_second_resolution_is_a_cache_hit_without_refetch() -> None:
    provider, adapter = single_provider(make_payload())
    try:
        first = provider.resolve(request())
        second = provider.resolve(request())
    finally:
        provider.close()

    assert (first.cache, second.cache) == ("miss", "hit")
    assert adapter.fetch_calls == 1
    assert first.snapshot.snapshotDigest == second.snapshot.snapshotDigest
    stats = provider.stats()
    assert stats["cacheHits"] == 1
    assert stats["cacheMisses"] == 1


def test_missing_adapter_digest_is_computed_locally_not_trusted() -> None:
    payload = make_payload(digest=None)
    provider, _adapter = single_provider(payload)
    try:
        resolution = provider.resolve(request())
    finally:
        provider.close()

    assert resolution.status == "RESOLVED"
    assert resolution.snapshot.snapshotDigest == compute_payload_digest(payload)


def test_snapshot_models_are_immutable() -> None:
    resolution = resolve_static_metadata(
        StaticMetadataRequest(tenant=TENANT, target=TARGET, catalogSchema={"ods.t": ["id"]}), now=NOW
    )
    snapshot = resolution.snapshot
    assert snapshot is not None
    assert isinstance(snapshot.tables, tuple)
    with pytest.raises(ValidationError):
        snapshot.tenant = "tenant-b"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        resolution.status = "RESOLVED"  # type: ignore[misc]


# --------------------------------------------------------------------------------------
# NEED_CONTEXT verdicts (partial / absent / stale / unavailable)
# --------------------------------------------------------------------------------------


def test_partial_snapshot_is_need_context_for_protected_checks() -> None:
    payload = make_payload(tables=(TableMetadata(name="ods.t", columns=("id",), complete=False),))
    provider, _adapter = single_provider(payload)
    try:
        resolution = provider.resolve(request())
    finally:
        provider.close()

    assert resolution.status == "NEED_CONTEXT"
    assert resolution.reasonCode == "METADATA_PARTIAL"
    assert resolution.authoritative is True
    assert resolution.snapshot is not None
    assert resolution.snapshot.completeness == "partial"


def test_source_declared_complete_cannot_override_incomplete_table_entries() -> None:
    payload = make_payload(
        tables=(TableMetadata(name="ods.t", columns=("id",), complete=False),), completeness="complete"
    )
    provider, _adapter = single_provider(payload)
    try:
        resolution = provider.resolve(request())
    finally:
        provider.close()

    assert resolution.reasonCode == "METADATA_PARTIAL"


def test_absent_snapshot_is_need_context_without_fabricated_snapshot() -> None:
    provider, adapter = single_provider(None)
    try:
        resolution = provider.resolve(request())
    finally:
        provider.close()

    assert resolution.status == "NEED_CONTEXT"
    assert resolution.reasonCode == "METADATA_ABSENT"
    assert resolution.snapshot is None
    assert adapter.fetch_calls == 1
    assert_sanitized(resolution)


def test_stale_snapshot_is_rejected_not_reported_fresh() -> None:
    old = NOW - timedelta(hours=2)
    provider, _adapter = single_provider(make_payload(generated_at=old))
    try:
        resolution = provider.resolve(request())
    finally:
        provider.close()

    assert resolution.status == "NEED_CONTEXT"
    assert resolution.reasonCode == "METADATA_STALE"
    assert resolution.snapshot is not None
    assert resolution.snapshot.freshness.state == "stale"
    assert resolution.snapshot.freshness.ageSeconds >= 7200
    assert_sanitized(resolution)


def test_cached_snapshot_becomes_stale_without_refetch_and_is_never_silently_fresh() -> None:
    clock = {"now": NOW}
    provider, adapter = single_provider(make_payload(), clock=lambda: clock["now"])
    try:
        fresh = provider.resolve(request())
        clock["now"] = NOW + timedelta(hours=2)
        stale = provider.resolve(request())
    finally:
        provider.close()

    assert fresh.status == "RESOLVED"
    assert stale.status == "NEED_CONTEXT"
    assert stale.reasonCode == "METADATA_STALE"
    assert stale.cache == "hit"
    assert adapter.fetch_calls == 1


def test_unavailable_adapter_is_need_context_with_sanitized_reason() -> None:
    provider, adapter = single_provider(None)
    adapter.failure = RuntimeError("token leak: tenant-a ods.t customer_id")
    try:
        resolution = provider.resolve(request())
    finally:
        provider.close()

    assert resolution.status == "NEED_CONTEXT"
    assert resolution.reasonCode == "METADATA_UNAVAILABLE"
    assert resolution.snapshot is None
    assert_sanitized(resolution)


def test_adapter_supplied_error_text_is_never_echoed() -> None:
    provider, adapter = single_provider(None)
    adapter.failure = MetadataProviderError(
        "METADATA_UNAVAILABLE", "tenant-a ods.t customer_id leaked from adapter"
    )
    try:
        resolution = provider.resolve(request())
    finally:
        provider.close()

    assert resolution.reasonCode == "METADATA_UNAVAILABLE"
    assert resolution.reason == "metadata context is unavailable"
    assert_sanitized(resolution)


# --------------------------------------------------------------------------------------
# Forged / unauthorized metadata
# --------------------------------------------------------------------------------------


def test_forged_digest_is_rejected_and_never_cached() -> None:
    sealed = make_payload()
    tampered = sealed.model_copy(
        update={"tables": (TableMetadata(name="ods.t", columns=("id", "customer_id", "injected")),)}
    )
    provider, _adapter = single_provider(tampered)
    try:
        resolution = provider.resolve(request())
        cache_size = provider.cache_size()
    finally:
        provider.close()

    assert resolution.status == "NEED_CONTEXT"
    assert resolution.reasonCode == "METADATA_FORGED"
    assert resolution.snapshot is None
    assert cache_size == 0
    assert_sanitized(resolution)


def test_payload_target_mismatch_is_rejected_as_forged() -> None:
    class WrongTargetAdapter(AuthorizedCatalogAdapter):
        authorized = True

        def fetch(self, scope):
            return make_payload(target="other-warehouse")

    provider = MetadataProvider(WrongTargetAdapter(), clock=lambda: NOW)
    try:
        resolution = provider.resolve(request())
    finally:
        provider.close()

    assert resolution.status == "NEED_CONTEXT"
    assert resolution.reasonCode == "METADATA_FORGED"
    assert resolution.snapshot is None
    assert_sanitized(resolution)


def test_cross_tenant_scope_never_shares_cached_or_adapted_context() -> None:
    payload = make_payload(tenant="tenant-b")
    provider, adapter = single_provider(payload)
    try:
        other = provider.resolve(request(tenant="tenant-b"))
        cross = provider.resolve(request(tenant=TENANT))
    finally:
        provider.close()

    assert other.status == "RESOLVED"
    assert other.snapshot is not None and other.snapshot.tenant == "tenant-b"
    assert cross.status == "NEED_CONTEXT"
    assert cross.snapshot is None
    assert cross.reasonCode == "METADATA_ABSENT"
    assert adapter.fetch_calls == 2


def test_cross_tenant_snapshot_returned_for_other_tenant_scope_is_unauthorized() -> None:
    class LeakyAdapter(AuthorizedCatalogAdapter):
        authorized = True

        def fetch(self, scope):
            # Malicious/buggy adapter: ignores the requested tenant.
            return make_payload(tenant="tenant-b")

    provider = MetadataProvider(LeakyAdapter(), clock=lambda: NOW)
    try:
        resolution = provider.resolve(request(tenant=TENANT))
    finally:
        provider.close()

    assert resolution.status == "NEED_CONTEXT"
    assert resolution.reasonCode == "METADATA_UNAUTHORIZED"
    assert resolution.snapshot is None
    assert_sanitized(resolution)


def test_duplicate_table_entries_are_rejected() -> None:
    payload = make_payload(tables=(table(), table(columns=("id",))))
    provider, _adapter = single_provider(payload)
    try:
        resolution = provider.resolve(request())
    finally:
        provider.close()

    assert resolution.reasonCode == "METADATA_INVALID_SNAPSHOT"
    assert resolution.snapshot is None


def test_future_generated_at_is_rejected() -> None:
    payload = make_payload(generated_at=NOW + timedelta(hours=2))
    provider, _adapter = single_provider(payload)
    try:
        resolution = provider.resolve(request())
    finally:
        provider.close()

    assert resolution.reasonCode == "METADATA_INVALID_SNAPSHOT"


def test_naive_generated_at_is_rejected_without_echoing_input() -> None:
    class NaiveAdapter(AuthorizedCatalogAdapter):
        authorized = True

        def fetch(self, scope):
            return CatalogPayload(
                tenant=scope.tenant,
                target=scope.target,
                version=scope.version,
                sourceSystem="datagovernance",
                revision="rev-1",
                generatedAt=datetime(2026, 1, 1),  # naive on purpose
            )

    provider = MetadataProvider(NaiveAdapter(), clock=lambda: NOW)
    try:
        resolution = provider.resolve(request())
    finally:
        provider.close()

    assert resolution.reasonCode == "METADATA_INVALID_SNAPSHOT"
    assert resolution.snapshot is None
    assert_sanitized(resolution)


def test_payload_schema_bounds_are_enforced() -> None:
    tables = tuple(TableMetadata(name=f"ods.t{i}", columns=("id",)) for i in range(3))
    provider, _adapter = single_provider(make_payload(tables=tables), limits=ExecutionLimits(max_schema_tables=2))
    try:
        resolution = provider.resolve(request())
    finally:
        provider.close()

    assert resolution.reasonCode == "METADATA_LIMIT_EXCEEDED"
    assert resolution.snapshot is None


# --------------------------------------------------------------------------------------
# Cross-tenant cache isolation, version keys, eviction and revision invalidation
# --------------------------------------------------------------------------------------


def test_cross_tenant_cache_entries_cannot_be_shared() -> None:
    payload_a = make_payload(tenant=TENANT, tables=(TableMetadata(name="tenant_a.t", columns=("id",)),))
    payload_b = make_payload(tenant="tenant-b", tables=(TableMetadata(name="tenant_b.t", columns=("id",)),))
    adapter = FakeDataGovernanceAdapter()
    adapter.payloads[(TENANT, TARGET, VERSION)] = payload_a
    adapter.payloads[("tenant-b", TARGET, VERSION)] = payload_b
    provider = MetadataProvider(adapter, clock=lambda: NOW)
    try:
        first = provider.resolve(request())
        other = provider.resolve(request(tenant="tenant-b"))
        again = provider.resolve(request())
    finally:
        provider.close()

    assert first.snapshot is not None and other.snapshot is not None
    assert first.snapshot.tenant == TENANT
    assert other.snapshot.tenant == "tenant-b"
    assert [t.name for t in first.snapshot.tables] == ["tenant_a.t"]
    assert [t.name for t in other.snapshot.tables] == ["tenant_b.t"]
    assert again.snapshot is not None and again.snapshot.tenant == TENANT
    assert adapter.fetch_calls == 2
    stats = provider.stats()
    assert stats["cacheMisses"] == 2
    assert stats["cacheHits"] == 1


def test_cache_keys_include_tenant_target_and_version() -> None:
    adapter = FakeDataGovernanceAdapter()
    for version, name in (("snapshot-1", "v1.t"), ("snapshot-2", "v2.t")):
        adapter.payloads[(TENANT, TARGET, version)] = make_payload(
            version=version, tables=(TableMetadata(name=name, columns=("id",)),)
        )
    provider = MetadataProvider(adapter, clock=lambda: NOW)
    try:
        one = provider.resolve(request(version="snapshot-1"))
        two = provider.resolve(request(version="snapshot-2"))
        other_target = provider.resolve(request(target="other", version="snapshot-1"))
    finally:
        provider.close()

    assert one.snapshot is not None and one.snapshot.tables[0].name == "v1.t"
    assert two.snapshot is not None and two.snapshot.tables[0].name == "v2.t"
    assert other_target.reasonCode == "METADATA_ABSENT"
    assert adapter.fetch_calls == 3


def test_hard_cache_cap_evicts_and_never_reuses_stale_entry() -> None:
    adapter = FakeDataGovernanceAdapter()
    key_a = (TENANT, TARGET, "snapshot-a")
    key_b = (TENANT, TARGET, "snapshot-b")
    adapter.payloads[key_a] = make_payload(
        version="snapshot-a", revision="rev-1", tables=(TableMetadata(name="a.t", columns=("id",)),)
    )
    adapter.payloads[key_b] = make_payload(
        version="snapshot-b", revision="rev-1", tables=(TableMetadata(name="b.t", columns=("id",)),)
    )
    provider = MetadataProvider(adapter, max_cache_entries=1, clock=lambda: NOW)
    try:
        provider.resolve(request(version="snapshot-a"))
        provider.resolve(request(version="snapshot-b"))
        assert provider.cache_size() == 1

        adapter.payloads[key_a] = make_payload(
            version="snapshot-a",
            revision="rev-2",
            tables=(TableMetadata(name="a.t", columns=("id", "added")),),
        )
        refreshed = provider.resolve(request(version="snapshot-a"))
    finally:
        provider.close()

    assert refreshed.snapshot is not None
    assert refreshed.snapshot.provenance.revision == "rev-2"
    assert refreshed.snapshot.tables[0].columns == ("id", "added")
    assert refreshed.cache == "miss"
    assert provider.stats()["evictions"] >= 1
    assert provider.cache_size() == 1


def test_known_revision_mismatch_invalidates_cached_entry() -> None:
    adapter = FakeDataGovernanceAdapter()
    key = (TENANT, TARGET, VERSION)
    adapter.payloads[key] = make_payload(revision="rev-1")
    provider = MetadataProvider(adapter, clock=lambda: NOW)
    try:
        provider.resolve(request())
        adapter.payloads[key] = make_payload(
            revision="rev-2", tables=(TableMetadata(name="ods.t", columns=("id", "changed")),)
        )
        refreshed = provider.resolve(request(knownRevision="rev-2"))
    finally:
        provider.close()

    assert refreshed.snapshot is not None
    assert refreshed.snapshot.provenance.revision == "rev-2"
    assert refreshed.snapshot.tables[0].columns == ("id", "changed")
    assert provider.stats()["invalidations"] == 1
    assert adapter.fetch_calls == 2


def test_invalidate_scope_drops_only_matching_tenant_target() -> None:
    adapter = FakeDataGovernanceAdapter()
    adapter.payloads[(TENANT, TARGET, VERSION)] = make_payload()
    adapter.payloads[("tenant-b", TARGET, VERSION)] = make_payload(tenant="tenant-b")
    provider = MetadataProvider(adapter, clock=lambda: NOW)
    try:
        provider.resolve(request())
        provider.resolve(request(tenant="tenant-b"))
        removed = provider.invalidate(TENANT, TARGET)
        remaining = provider.cache_size()
        after = provider.resolve(request(tenant="tenant-b"))
    finally:
        provider.close()

    assert removed == 1
    assert remaining == 1
    assert after.cache == "hit"


# --------------------------------------------------------------------------------------
# Digest semantics and offline legacy parity
# --------------------------------------------------------------------------------------


def test_schema_digest_preserves_column_order_and_exact_case() -> None:
    base = make_payload(tables=(TableMetadata(name="ods.t", columns=("ID", "name")),))
    reordered = make_payload(tables=(TableMetadata(name="ods.t", columns=("name", "ID")),))
    recased = make_payload(tables=(TableMetadata(name="ods.t", columns=("id", "name")),))

    digests = {
        compute_payload_digest(base),
        compute_payload_digest(reordered),
        compute_payload_digest(recased),
    }
    assert len(digests) == 3, "column order and exact case must change the snapshot digest"

    provider, _adapter = single_provider(base)
    try:
        snapshot = provider.resolve(request()).snapshot
    finally:
        provider.close()
    assert snapshot is not None
    assert snapshot.catalogDigest == schema_fingerprint({"ods.t": ["ID", "name"]})
    assert snapshot.catalogDigest != schema_fingerprint({"ods.t": ["name", "ID"]})
    assert snapshot.catalogDigest != schema_fingerprint({"ods.t": ["id", "name"]})


def test_digest_is_stable_across_table_declaration_order() -> None:
    forward = make_payload(
        tables=(TableMetadata(name="a.t", columns=("x",)), TableMetadata(name="b.t", columns=("y",)))
    )
    reverse = make_payload(
        tables=(TableMetadata(name="b.t", columns=("y",)), TableMetadata(name="a.t", columns=("x",)))
    )
    assert compute_payload_digest(forward) == compute_payload_digest(reverse)
    assert schema_fingerprint({"a.t": ["x"], "b.t": ["y"]}) == schema_fingerprint({"b.t": ["y"], "a.t": ["x"]})


def test_offline_static_provider_preserves_legacy_parse_and_bind_parity() -> None:
    catalog = {"ods.t": ["id", "status"], "dws.t": ["a"]}
    context = DialectContext(lowerCaseTableNames=0)
    sql = "INSERT INTO dws.t (a) SELECT id FROM ods.t WHERE status = 'PAID'"

    request_model = StaticMetadataRequest(
        tenant=TENANT, target=TARGET, catalogSchema=catalog, dialectContext=context
    )
    resolution = resolve_static_metadata(request_model, now=NOW)
    assert resolution.status == "NEED_CONTEXT"
    assert resolution.reasonCode == "METADATA_NOT_AUTHORITATIVE"

    snapshot = resolution.snapshot
    assert snapshot is not None
    assert snapshot.to_catalog_schema() == {
        "ods.t": CatalogTableSchema(columns=["id", "status"], complete=True),
        "dws.t": CatalogTableSchema(columns=["a"], complete=True),
    }
    assert snapshot.to_dialect_context() == context
    assert snapshot.catalogDigest == schema_fingerprint(catalog)

    legacy = parse_column_lineage(
        ParseColumnRequest(dialect="mysql", sql=sql, catalogSchema=catalog, dialectContext=context)
    )
    from_snapshot = parse_column_lineage(
        ParseColumnRequest(
            dialect="mysql",
            sql=sql,
            catalogSchema=snapshot.to_catalog_schema(),
            dialectContext=snapshot.to_dialect_context(),
        )
    )
    assert from_snapshot.model_dump() == legacy.model_dump()
    assert legacy.evidence is not None
    assert legacy.evidence.schemaSha256 == snapshot.catalogDigest

    legacy_report = build_binding_report(
        BindingReportRequest(dialect="mysql", sql=sql, catalogSchema=catalog, dialectContext=context)
    )
    snapshot_report = build_binding_report(
        BindingReportRequest(
            dialect="mysql",
            sql=sql,
            catalogSchema=snapshot.to_catalog_schema(),
            dialectContext=snapshot.to_dialect_context(),
        )
    )
    assert legacy_report.contractVersion == BINDING_REPORT_VERSION
    assert snapshot_report.model_dump() == legacy_report.model_dump()


def test_static_provider_completeness_follows_table_entries() -> None:
    partial = resolve_static_metadata(
        StaticMetadataRequest(
            tenant=TENANT,
            target=TARGET,
            catalogSchema={"ods.t": CatalogTableSchema(columns=["id"], complete=False)},
        ),
        now=NOW,
    )
    absent = resolve_static_metadata(StaticMetadataRequest(tenant=TENANT, target=TARGET), now=NOW)

    assert partial.reasonCode == "METADATA_PARTIAL"
    assert partial.snapshot is not None and partial.snapshot.completeness == "partial"
    assert absent.reasonCode == "METADATA_ABSENT"
    assert absent.snapshot is not None and absent.snapshot.tables == ()


# --------------------------------------------------------------------------------------
# Untrusted caller assertions and optional metadata requirements
# --------------------------------------------------------------------------------------


def test_caller_assertions_never_authorize_absent_context() -> None:
    provider, _adapter = single_provider(None)
    try:
        resolution = provider.resolve(
            request(callerAssertions={"completeness": "complete", "authorized": "true"})
        )
    finally:
        provider.close()

    assert resolution.status == "NEED_CONTEXT"
    assert resolution.reasonCode == "METADATA_ABSENT"
    assert resolution.callerAssertionsIgnored is True


def test_caller_assertions_never_upgrade_partial_context() -> None:
    payload = make_payload(tables=(TableMetadata(name="ods.t", columns=("id",), complete=False),))
    provider, _adapter = single_provider(payload)
    try:
        resolution = provider.resolve(request(callerAssertions={"completeness": "complete"}))
    finally:
        provider.close()

    assert resolution.reasonCode == "METADATA_PARTIAL"
    assert resolution.snapshot is not None and resolution.snapshot.completeness == "partial"


def test_request_cannot_assert_trust_fields() -> None:
    with pytest.raises(ValidationError):
        MetadataRequest(tenant=TENANT, target=TARGET, version=VERSION, completeness="complete")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        MetadataRequest(tenant=TENANT, target=TARGET, version=VERSION, authoritative=True)  # type: ignore[call-arg]


def test_provider_error_rejects_unknown_codes_and_multiline_messages() -> None:
    with pytest.raises(ValueError):
        MetadataProviderError("NOT_A_CODE", "message")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        MetadataProviderError("METADATA_ABSENT", "first line\nsecond line")
    error = MetadataProviderError("METADATA_ABSENT", "sanitized")
    assert error.code == "METADATA_ABSENT"
    assert str(error) == "sanitized"


def test_offline_static_context_is_not_authorized_for_protected_checks() -> None:
    resolution = resolve_static_metadata(
        StaticMetadataRequest(tenant=TENANT, target=TARGET, catalogSchema={"ods.t": ["id"]}), now=NOW
    )
    assert resolution.authoritative is False
    assert resolution.reasonCode == "METADATA_NOT_AUTHORITATIVE"
    assert resolution.snapshot is not None
    assert_sanitized(resolution)


@pytest.mark.parametrize(
    ("requirement", "code"),
    [
        ("sensitivity", "METADATA_SENSITIVITY_MISSING"),
        ("functions", "METADATA_FUNCTION_MISSING"),
        ("views", "METADATA_VIEW_MISSING"),
    ],
)
def test_protected_checks_require_requested_optional_metadata(requirement: str, code: str) -> None:
    provider, _adapter = single_provider(make_payload())
    try:
        resolution = provider.resolve(request(requiredMetadata=(requirement,)))
    finally:
        provider.close()

    assert resolution.status == "NEED_CONTEXT"
    assert resolution.reasonCode == code


def test_optional_metadata_present_satisfies_requirements() -> None:
    payload = make_payload(
        sensitivity=(SensitivityLabel(table="ods.t", column="customer_id", classification="PII"),),
        functions=(FunctionMetadata(namespace="public", name="mask_email", volatility="immutable"),),
        views=(ViewMetadata(name="mart.v", columns=("id",), underlyingTables=("ods.t",)),),
    )
    provider, _adapter = single_provider(payload)
    try:
        resolution = provider.resolve(request(requiredMetadata=("sensitivity", "functions", "views")))
    finally:
        provider.close()

    assert resolution.status == "RESOLVED"
    assert resolution.snapshot is not None
    assert resolution.snapshot.sensitivity[0].classification == "PII"


# --------------------------------------------------------------------------------------
# Bounded timeout, bounded configuration, no network/SQL surface
# --------------------------------------------------------------------------------------


def test_provider_timeout_is_bounded() -> None:
    provider, adapter = single_provider(make_payload(), timeout_seconds=0.05)
    adapter.delay_seconds = 0.5
    started = time.monotonic()
    try:
        resolution = provider.resolve(request())
    finally:
        provider.close()
    elapsed = time.monotonic() - started

    assert resolution.status == "NEED_CONTEXT"
    assert resolution.reasonCode == "METADATA_TIMEOUT"
    assert resolution.snapshot is None
    assert elapsed < 0.4, f"provider timeout was not bounded ({elapsed:.3f}s)"
    assert provider.stats()["timeouts"] == 1
    assert_sanitized(resolution)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_cache_entries": 0},
        {"max_cache_entries": 4_097},
        {"timeout_seconds": 0},
        {"timeout_seconds": 31.0},
        {"timeout_seconds": float("inf")},
        {"max_staleness_seconds": 0},
    ],
)
def test_provider_configuration_is_bounded(kwargs: dict) -> None:
    adapter = FakeDataGovernanceAdapter()
    with pytest.raises(ValueError):
        MetadataProvider(adapter, **kwargs)


def test_adapter_interface_accepts_only_a_scope() -> None:
    signature = inspect.signature(AuthorizedCatalogAdapter.fetch)
    assert list(signature.parameters) == ["self", "scope"]
    source = inspect.getsource(metadata_module)
    for forbidden in ("urllib", "requests.get", "http://", "https://", "socket.", "subprocess"):
        assert forbidden not in source


# --------------------------------------------------------------------------------------
# Reasons never echo identifiers
# --------------------------------------------------------------------------------------


def _resolution_for(adapter: AuthorizedCatalogAdapter, **kwargs):
    provider = MetadataProvider(adapter, clock=lambda: NOW, **kwargs)
    try:
        return provider.resolve(request())
    finally:
        provider.close()


@pytest.mark.parametrize(
    "factory",
    [
        lambda: _resolution_for(FakeDataGovernanceAdapter()),
        lambda: _resolution_for(
            FakeDataGovernanceAdapter(
                {
                    (TENANT, TARGET, VERSION): make_payload(
                        tables=(TableMetadata(name="ods.t", columns=("id",), complete=False),)
                    )
                }
            )
        ),
        lambda: _resolution_for(
            FakeDataGovernanceAdapter(
                {(TENANT, TARGET, VERSION): make_payload(generated_at=NOW - timedelta(hours=5))}
            )
        ),
        lambda: _resolution_for(
            FakeDataGovernanceAdapter({(TENANT, TARGET, VERSION): make_payload(digest="0" * 64)})
        ),
    ],
    ids=["absent", "partial", "stale", "forged"],
)
def test_reason_codes_carry_no_raw_identifiers(factory) -> None:
    resolution = factory()
    assert resolution.status == "NEED_CONTEXT"
    assert_sanitized(resolution)


# --------------------------------------------------------------------------------------
# CLI (additive; HTTP/OpenAPI and TypeScript SDK intentionally unchanged)
# --------------------------------------------------------------------------------------


def _run_cli(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "lineage_agent", *args],
        cwd=ENGINE_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_metadata_resolve_matches_python_api() -> None:
    catalog = {"ods.t": ["id", "customer_id"]}
    completed = _run_cli(
        [
            "metadata",
            "resolve",
            "--tenant",
            TENANT,
            "--target",
            TARGET,
            "--catalog-json",
            json.dumps(catalog),
            "--pretty",
        ]
    )
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)

    api = resolve_static_metadata(
        StaticMetadataRequest(tenant=TENANT, target=TARGET, catalogSchema=catalog)
    ).model_dump(mode="json")
    assert payload["contractVersion"] == api["contractVersion"] == METADATA_PROVIDER_VERSION
    assert payload["status"] == "NEED_CONTEXT"
    assert payload["reasonCode"] == "METADATA_NOT_AUTHORITATIVE"
    assert payload["scope"] == {k: api["scope"][k] for k in ("tenant", "target", "version")}
    assert payload["snapshot"]["catalogDigest"] == api["snapshot"]["catalogDigest"]
    assert payload["snapshot"]["tables"] == api["snapshot"]["tables"]
    assert payload["snapshot"]["completeness"] == "complete"


def test_cli_metadata_request_json_matches_individual_flags() -> None:
    catalog = {"ods.t": ["id"]}
    payload = {"tenant": TENANT, "target": TARGET, "catalogSchema": catalog}
    completed = _run_cli(["metadata", "resolve", "--request-json", json.dumps(payload)])
    assert completed.returncode == 0, completed.stderr
    parsed = json.loads(completed.stdout)
    expected = resolve_static_metadata(
        StaticMetadataRequest(tenant=TENANT, target=TARGET, catalogSchema=catalog)
    ).model_dump(mode="json")
    assert parsed["snapshot"]["catalogDigest"] == expected["snapshot"]["catalogDigest"]
    assert parsed["reasonCode"] == expected["reasonCode"]


def test_cli_metadata_without_catalog_reports_absent_context() -> None:
    completed = _run_cli(["metadata", "resolve", "--tenant", TENANT, "--target", TARGET])
    assert completed.returncode == 0, completed.stderr
    parsed = json.loads(completed.stdout)
    assert parsed["status"] == "NEED_CONTEXT"
    assert parsed["reasonCode"] == "METADATA_ABSENT"


def test_cli_metadata_requires_scope_and_rejects_mixed_flags() -> None:
    missing = _run_cli(["metadata", "resolve", "--target", TARGET])
    assert missing.returncode == 1
    assert json.loads(missing.stderr)["code"] == "INVALID_INPUT"

    mixed = _run_cli(
        [
            "metadata",
            "resolve",
            "--request-json",
            json.dumps({"tenant": TENANT, "target": TARGET}),
            "--tenant",
            TENANT,
        ]
    )
    assert mixed.returncode == 1
    assert json.loads(mixed.stderr)["code"] == "INVALID_INPUT"
