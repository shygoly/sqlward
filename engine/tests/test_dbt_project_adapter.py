"""Tests for the offline, bounded, deterministic dbt project adapter (dbt-project-analysis/v1).

All fixtures and SQL are synthetic. No dbt executable, Jinja/macro evaluator,
database connection, SQL execution, or network call is ever invoked.
"""

from __future__ import annotations

import copy
import io
import json
import os
import re
import socket
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

import pytest

from lineage_agent import (
    DBT_ADAPTER_VERSION,
    DBT_ANALYSIS_CONTRACT_VERSION,
    DBT_ENGINE_VERSION,
    DBT_IR_VERSION,
    DbtAdapterError,
    DbtBundleLimits,
    DbtProjectAnalysisRequest,
    DbtQuotingPolicy,
    DbtTargetMapping,
    ExecutionLimits,
    ParseColumnRequest,
    analyze_dbt_project,
    describe_dbt_adapter_contract,
    diff_dbt_snapshots,
    impact_dbt_project,
    is_dbt_adapter_enabled,
    parse_column_lineage,
    verify_dbt_evidence,
)
from lineage_agent.mcp_tools import TrustedMcpContext, call_tool, describe_mcp_contract, describe_mcp_tools
from tests.test_m7_mcp_server import McpClient

ENGINE_ROOT = Path(__file__).resolve().parents[1]
GOLDEN_BUNDLE_DIR = ENGINE_ROOT / "tests" / "golden" / "dbt_golden_bundle"
SCHEMA_PATH = ENGINE_ROOT / "contracts" / "dbt-project-analysis.v1.schema.json"
PYTHON = sys.executable


# --------------------------------------------------------------------------------------
# Helpers & Minimal Recursive Draft 2020-12 Schema Validator (zero extra dependencies)
# --------------------------------------------------------------------------------------


def _load_golden_raw() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for name in ("manifest", "catalog", "run_results", "sources"):
        out[name] = json.loads((GOLDEN_BUNDLE_DIR / f"{name}.json").read_text(encoding="utf-8"))
    return out


def _inline_artifacts(raw: dict[str, dict[str, Any]]) -> dict[str, str]:
    return {k: json.dumps(v) for k, v in raw.items()}


def _clean_complete_raw() -> dict[str, dict[str, Any]]:
    raw = _load_golden_raw()
    raw["manifest"].pop("semantic_models", None)
    return raw


def _validate_against_schema(instance: Any, schema_node: dict[str, Any], root_schema: dict[str, Any], path: str = "$") -> None:
    if "$ref" in schema_node:
        ref = schema_node["$ref"]
        assert ref.startswith("#/$defs/"), f"unsupported ref {ref} at {path}"
        target = root_schema["$defs"][ref.split("/", 2)[2]]
        _validate_against_schema(instance, target, root_schema, path)
        return

    if "oneOf" in schema_node:
        errors: list[str] = []
        matched = 0
        for candidate in schema_node["oneOf"]:
            try:
                _validate_against_schema(instance, candidate, root_schema, path)
                matched += 1
            except AssertionError as exc:
                errors.append(str(exc))
        assert matched == 1, f"oneOf matched {matched} variants at {path}: {errors}"
        return

    if "const" in schema_node:
        assert instance == schema_node["const"], f"expected const {schema_node['const']!r} at {path}, got {instance!r}"

    if "enum" in schema_node:
        assert instance in schema_node["enum"], f"value {instance!r} not in enum {schema_node['enum']!r} at {path}"

    if "type" in schema_node:
        allowed = schema_node["type"]
        allowed_types = allowed if isinstance(allowed, list) else [allowed]
        ok_type = False
        for t in allowed_types:
            if t == "null" and instance is None:
                ok_type = True
            elif t == "boolean" and isinstance(instance, bool):
                ok_type = True
            elif t == "integer" and isinstance(instance, int) and not isinstance(instance, bool):
                ok_type = True
            elif t == "number" and isinstance(instance, (int, float)) and not isinstance(instance, bool):
                ok_type = True
            elif t == "string" and isinstance(instance, str):
                ok_type = True
            elif t == "array" and isinstance(instance, list):
                ok_type = True
            elif t == "object" and isinstance(instance, dict):
                ok_type = True
        assert ok_type, f"type mismatch at {path}: expected {allowed_types}, got {type(instance).__name__}"

    if isinstance(instance, str):
        if "minLength" in schema_node:
            assert len(instance) >= schema_node["minLength"], f"minLength failed at {path}"
        if "pattern" in schema_node:
            assert re.match(schema_node["pattern"], instance), f"pattern {schema_node['pattern']} failed at {path}: {instance!r}"

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema_node:
            assert instance >= schema_node["minimum"], f"minimum failed at {path}"

    if isinstance(instance, list) and "items" in schema_node:
        for idx, item in enumerate(instance):
            _validate_against_schema(item, schema_node["items"], root_schema, f"{path}[{idx}]")

    if isinstance(instance, dict):
        props = schema_node.get("properties", {})
        for req_key in schema_node.get("required", []):
            assert req_key in instance, f"missing required key {req_key!r} at {path}"
        addl = schema_node.get("additionalProperties", True)
        for k, v in instance.items():
            if k in props:
                _validate_against_schema(v, props[k], root_schema, f"{path}.{k}")
            elif addl is False:
                raise AssertionError(f"unexpected additional property {k!r} at {path}")
            elif isinstance(addl, dict):
                _validate_against_schema(v, addl, root_schema, f"{path}.{k}")


def _run_cli(*args: str, stdin: str | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged_env = dict(os.environ)
    if env:
        merged_env.update(env)
    return subprocess.run(
        [PYTHON, "-m", "lineage_agent", *args],
        cwd=ENGINE_ROOT,
        input=stdin,
        capture_output=True,
        text=True,
        env=merged_env,
        timeout=60,
    )


# --------------------------------------------------------------------------------------
# 1. Golden Bundle, Contract Schema, Resource Mapping, Ephemeral/Versioned/Quoting
# --------------------------------------------------------------------------------------


def test_golden_bundle_contract_schema_and_namespaces() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$id"] == "urn:lineagekit:contracts:dbt-project-analysis:v1"

    snap = analyze_dbt_project(
        DbtProjectAnalysisRequest(
            project_id="proj_golden_001",
            revision="rev-golden-1",
            target_id="prod_pg",
            dialect="postgres",
            bundle_dir=str(GOLDEN_BUNDLE_DIR),
            completeness_declaration="complete",
        )
    )
    payload = snap.model_dump(mode="json", by_alias=True)
    _validate_against_schema(payload, schema, schema)

    assert snap.contract_version == DBT_ANALYSIS_CONTRACT_VERSION
    assert snap.status == "OK"
    assert snap.unsupported_resource_counts == {"semantic_model": 1}
    assert snap.completeness.overall == "partial"
    assert snap.protected_decision_allowed is False
    assert snap.completeness.catalog_present is True
    assert snap.completeness.catalog_freshness == "SAME_INVOCATION"
    assert snap.completeness.requires_caller_acceptance is False

    by_id = {n.unique_id: n for n in snap.nodes}
    assert by_id["model.golden_analytics.stg_orders"].ephemeral_resolution == "EPHEMERAL_NODE"
    assert by_id["model.golden_analytics.fct_orders"].ephemeral_resolution == "RESOLVED_VIA_CTE"
    assert by_id["model.golden_analytics.fct_orders"].materialization == "incremental"
    assert by_id["model.golden_analytics.mart_revenue.v1"].version == 1
    assert by_id["model.golden_analytics.mart_revenue.v1"].latest_version == 2
    assert by_id["model.golden_analytics.mart_revenue.v1"].relation is not None
    assert by_id["model.golden_analytics.mart_revenue.v1"].relation.qualified_name == 'analytics.dw."MartRevenueV1"'
    assert by_id["model.golden_analytics.mart_revenue.v1"].relation.quoting.identifier is True
    assert by_id["seed.golden_analytics.seed_currency"].resource_type == "seed"
    assert by_id["snapshot.golden_analytics.snap_customer_tier"].resource_type == "snapshot"
    assert by_id["test.golden_analytics.not_null_fct_orders_order_id"].resource_type == "test"
    assert by_id["exposure.golden_analytics.exec_revenue_dashboard"].resource_type == "exposure"

    sm = by_id["semantic_model.golden_analytics.sm_orders"]
    assert sm.resource_type == "UNSUPPORTED_RESOURCE"
    assert sm.original_resource_type == "semantic_model"
    assert sm.supported is False

    # Declared edges reflect manifest depends_on + parent_map only.
    decl_pairs = {(e.from_node, e.to_node) for e in snap.edges.declared}
    assert ("source.golden_analytics.raw.orders", "model.golden_analytics.stg_orders") in decl_pairs
    assert ("model.golden_analytics.stg_orders", "model.golden_analytics.fct_orders") in decl_pairs
    assert ("model.golden_analytics.mart_revenue.v2", "exposure.golden_analytics.exec_revenue_dashboard") in decl_pairs

    # Inferred edges resolve through ephemeral CTE back to raw.orders and join sources.
    fct_inferred = [e for e in snap.edges.inferred if e.to_node == "model.golden_analytics.fct_orders"]
    assert any(
        e.from_node == "source.golden_analytics.raw.orders"
        and e.from_column == "order_id"
        and e.to_column == "order_id"
        and e.relation == "DIRECT"
        for e in fct_inferred
    )
    assert any(
        e.from_node == "source.golden_analytics.raw.customers"
        and e.from_column == "customer_id"
        and e.relation == "INDIRECT"
        for e in fct_inferred
    )
    assert any(
        e.from_node == "seed.golden_analytics.seed_currency"
        and e.from_column == "currency_code"
        and e.to_column == "currency_code"
        and e.relation == "DIRECT"
        for e in fct_inferred
    )

    # Observed block is observation-only; failed test/snapshot error never creates lineage or blocks complete SQL models.
    assert snap.observed.observation_only is True
    assert snap.observed.run_results["snapshot.golden_analytics.snap_customer_tier"].status == "error"
    assert snap.observed.run_results["test.golden_analytics.not_null_fct_orders_order_id"].status == "fail"
    assert snap.observed.source_freshness["source.golden_analytics.raw.customers"].status == "warn"
    scopes = {s.scope_id: s for s in snap.completeness.scopes}
    assert scopes["model.golden_analytics.fct_orders"].level == "complete"
    assert scopes["snapshot.golden_analytics.snap_customer_tier"].level == "complete"
    assert scopes["semantic_model.golden_analytics.sm_orders"].level == "unknown"


def test_clean_complete_bundle_allows_protected_and_supports_v10_manifest() -> None:
    raw = _clean_complete_raw()
    raw["manifest"]["metadata"]["dbt_schema_version"] = "https://schemas.getdbt.com/dbt/manifest/v10.json"
    snap = analyze_dbt_project(
        DbtProjectAnalysisRequest(
            project_id="proj_golden_001",
            revision="rev-clean-1",
            target_id="prod_pg",
            dialect="postgres",
            artifacts=_inline_artifacts(raw),
            completeness_declaration="complete",
            protected=True,
        )
    )
    assert snap.status == "OK"
    assert snap.completeness.overall == "complete"
    assert snap.protected_decision_allowed is True
    assert snap.unsupported_resource_counts == {}


# --------------------------------------------------------------------------------------
# 2. Dialect Fidelity (Oracle 3-part, T-SQL 3-part, Postgres Quoted Mixed Case)
# --------------------------------------------------------------------------------------


def test_oracle_and_tsql_and_quoted_postgres_relation_resolution() -> None:
    # Oracle: uppercase DB.RAW.ORDERS referenced in compiled_code must resolve back to source unique_id!
    oracle_manifest = {
        "metadata": {
            "dbt_schema_version": "https://schemas.getdbt.com/dbt/manifest/v11.json",
            "invocation_id": "inv-ora-1",
            "generated_at": "2026-01-15T12:00:00Z",
            "project_id": "proj_ora",
            "adapter_type": "oracle",
        },
        "args": {"target": "prod_ora"},
        "sources": {
            "source.proj_ora.raw.orders": {
                "unique_id": "source.proj_ora.raw.orders",
                "resource_type": "source",
                "name": "orders",
                "identifier": "ORDERS",
                "database": "CORPDB",
                "schema": "RAW",
                "depends_on": {"nodes": []},
            }
        },
        "nodes": {
            "model.proj_ora.mart_orders": {
                "unique_id": "model.proj_ora.mart_orders",
                "resource_type": "model",
                "name": "MART_ORDERS",
                "alias": "MART_ORDERS",
                "database": "CORPDB",
                "schema": "DW",
                "config": {"materialized": "table"},
                "depends_on": {"nodes": ["source.proj_ora.raw.orders"]},
                "compiled_code": "SELECT ID, AMT FROM CORPDB.RAW.ORDERS",
            }
        },
    }
    oracle_catalog = {
        "metadata": {
            "dbt_schema_version": "https://schemas.getdbt.com/dbt/catalog/v1.json",
            "invocation_id": "inv-ora-1",
            "generated_at": "2026-01-15T12:00:00Z",
            "project_id": "proj_ora",
            "target_name": "prod_ora",
        },
        "sources": {
            "source.proj_ora.raw.orders": {
                "columns": {
                    "ID": {"name": "ID", "index": 1},
                    "AMT": {"name": "AMT", "index": 2},
                }
            }
        },
        "nodes": {
            "model.proj_ora.mart_orders": {
                "columns": {
                    "ID": {"name": "ID", "index": 1},
                    "AMT": {"name": "AMT", "index": 2},
                }
            }
        },
    }
    ora_snap = analyze_dbt_project(
        DbtProjectAnalysisRequest(
            project_id="proj_ora",
            revision="rev-1",
            target_id="prod_ora",
            dialect="oracle",
            artifacts={"manifest": json.dumps(oracle_manifest), "catalog": json.dumps(oracle_catalog)},
            completeness_declaration="complete",
        )
    )
    assert ora_snap.status == "OK"
    assert ora_snap.completeness.overall == "complete"
    assert any(
        e.from_node == "source.proj_ora.raw.orders" and e.to_node == "model.proj_ora.mart_orders"
        for e in ora_snap.edges.inferred
    )

    # T-SQL: native 3-part DB.dbo.Orders with quoted identifier.
    tsql_manifest = {
        "metadata": {
            "dbt_schema_version": "https://schemas.getdbt.com/dbt/manifest/v11.json",
            "invocation_id": "inv-tsql-1",
            "generated_at": "2026-01-15T12:00:00Z",
            "project_id": "proj_tsql",
            "adapter_type": "sqlserver",
        },
        "args": {"target": "prod_tsql"},
        "sources": {
            "source.proj_tsql.dbo.orders": {
                "unique_id": "source.proj_tsql.dbo.orders",
                "resource_type": "source",
                "name": "orders",
                "identifier": "Orders",
                "database": "SalesDb",
                "schema": "dbo",
                "depends_on": {"nodes": []},
            }
        },
        "nodes": {
            "model.proj_tsql.mart_orders": {
                "unique_id": "model.proj_tsql.mart_orders",
                "resource_type": "model",
                "name": "mart_orders",
                "alias": "mart_orders",
                "database": "SalesDb",
                "schema": "dw",
                "config": {"materialized": "view"},
                "depends_on": {"nodes": ["source.proj_tsql.dbo.orders"]},
                "compiled_code": "SELECT order_id FROM SalesDb.dbo.Orders",
            }
        },
    }
    tsql_catalog = {
        "metadata": {
            "dbt_schema_version": "https://schemas.getdbt.com/dbt/catalog/v1.json",
            "invocation_id": "inv-tsql-1",
            "generated_at": "2026-01-15T12:00:00Z",
            "project_id": "proj_tsql",
            "target_name": "prod_tsql",
        },
        "sources": {
            "source.proj_tsql.dbo.orders": {
                "columns": {"order_id": {"name": "order_id", "index": 1}}
            }
        },
        "nodes": {
            "model.proj_tsql.mart_orders": {
                "columns": {"order_id": {"name": "order_id", "index": 1}}
            }
        },
    }
    tsql_snap = analyze_dbt_project(
        DbtProjectAnalysisRequest(
            project_id="proj_tsql",
            revision="rev-1",
            target_id="prod_tsql",
            dialect="tsql",
            artifacts={"manifest": json.dumps(tsql_manifest), "catalog": json.dumps(tsql_catalog)},
            completeness_declaration="complete",
        )
    )
    assert tsql_snap.status == "OK"
    assert any(
        e.from_node == "source.proj_tsql.dbo.orders" and e.to_node == "model.proj_tsql.mart_orders"
        for e in tsql_snap.edges.inferred
    )


# --------------------------------------------------------------------------------------
# 3. Missing Optional Artifacts, Stale Catalog, Unresolved Ephemeral/Jinja/Cross-DB
# --------------------------------------------------------------------------------------


def test_optional_artifacts_absent_and_stale_catalog_protected_gates() -> None:
    raw = _clean_complete_raw()
    manifest_only = {"manifest": json.dumps(raw["manifest"])}
    snap_no_cat = analyze_dbt_project(
        DbtProjectAnalysisRequest(
            project_id="proj_golden_001",
            revision="rev-nocat",
            target_id="prod_pg",
            dialect="postgres",
            artifacts=manifest_only,
            completeness_declaration="complete",
            protected=True,
        )
    )
    assert snap_no_cat.completeness.catalog_present is False
    assert snap_no_cat.completeness.overall == "unknown"
    assert snap_no_cat.protected_decision_allowed is False
    assert snap_no_cat.status == "INCONCLUSIVE"
    assert {"CATALOG_ABSENT", "RUN_RESULTS_ABSENT", "SOURCES_ABSENT"} <= set(snap_no_cat.completeness.capability_gaps)

    # Different invocation (fresh timestamp) blocks protected=True until caller accepts.
    diff_inv_raw = _clean_complete_raw()
    diff_inv_raw["catalog"]["metadata"]["invocation_id"] = "inv-other-8888"
    diff_inv_blocked = analyze_dbt_project(
        DbtProjectAnalysisRequest(
            project_id="proj_golden_001",
            revision="rev-diff-inv",
            target_id="prod_pg",
            dialect="postgres",
            artifacts=_inline_artifacts(diff_inv_raw),
            completeness_declaration="complete",
            protected=True,
            accept_stale_catalog=False,
        )
    )
    assert diff_inv_blocked.status == "INCONCLUSIVE"
    assert diff_inv_blocked.completeness.catalog_freshness == "DIFFERENT_INVOCATION"
    assert diff_inv_blocked.completeness.requires_caller_acceptance is True
    assert diff_inv_blocked.protected_decision_allowed is False
    assert any(d.code == "PROTECTED_DECISION_BLOCKED_STALE_ARTIFACT" for d in diff_inv_blocked.diagnostics)

    diff_inv_accepted = analyze_dbt_project(
        DbtProjectAnalysisRequest(
            project_id="proj_golden_001",
            revision="rev-diff-inv-ok",
            target_id="prod_pg",
            dialect="postgres",
            artifacts=_inline_artifacts(diff_inv_raw),
            completeness_declaration="complete",
            protected=True,
            accept_stale_catalog=True,
        )
    )
    assert diff_inv_accepted.completeness.catalog_freshness == "DIFFERENT_INVOCATION"
    assert diff_inv_accepted.status == "OK"
    assert diff_inv_accepted.protected_decision_allowed is True

    # Stale catalog timestamp always prevents protected_decision_allowed even if caller accepts.
    stale_raw = _clean_complete_raw()
    stale_raw["catalog"]["metadata"]["invocation_id"] = "inv-old-9999"
    stale_raw["catalog"]["metadata"]["generated_at"] = "2026-01-01T00:00:00Z"
    stale_accepted = analyze_dbt_project(
        DbtProjectAnalysisRequest(
            project_id="proj_golden_001",
            revision="rev-stale-ok",
            target_id="prod_pg",
            dialect="postgres",
            artifacts=_inline_artifacts(stale_raw),
            completeness_declaration="complete",
            protected=True,
            accept_stale_catalog=True,
        )
    )
    assert stale_accepted.completeness.catalog_freshness == "STALE"
    assert stale_accepted.completeness.overall in {"partial", "inconclusive"}
    assert stale_accepted.protected_decision_allowed is False


def test_unresolved_ephemeral_missing_compiled_jinja_and_cross_db_collision_fail_closed() -> None:
    raw = _clean_complete_raw()
    # 1) Ephemeral parent declared in depends_on, missing CTE in compiled_code -> INCONCLUSIVE.
    raw["manifest"]["nodes"]["model.golden_analytics.fct_orders"]["compiled_code"] = (
        "SELECT order_id, customer_id, amount_cents, 'US' AS country_code, 'USD' AS currency_code "
        "FROM analytics.raw.orders"
    )
    # 2) Model with missing compiled_code (only raw_code).
    raw["manifest"]["nodes"]["model.golden_analytics.mart_revenue.v1"].pop("compiled_code", None)
    raw["manifest"]["nodes"]["model.golden_analytics.mart_revenue.v1"]["raw_code"] = "SELECT * FROM {{ ref('fct_orders') }}"
    # 3) Model with unresolved Jinja in compiled_code.
    raw["manifest"]["nodes"]["model.golden_analytics.mart_revenue.v2"]["compiled_code"] = (
        "SELECT country_code FROM {{ ref('fct_orders') }}"
    )
    snap = analyze_dbt_project(
        DbtProjectAnalysisRequest(
            project_id="proj_golden_001",
            revision="rev-uncertain",
            target_id="prod_pg",
            dialect="postgres",
            artifacts=_inline_artifacts(raw),
            completeness_declaration="complete",
        )
    )
    assert snap.status == "INCONCLUSIVE"
    assert snap.completeness.overall == "inconclusive"
    by_id = {n.unique_id: n for n in snap.nodes}
    assert by_id["model.golden_analytics.fct_orders"].ephemeral_resolution == "INCONCLUSIVE"
    codes = {d.code for d in snap.diagnostics}
    assert {"EPHEMERAL_CTE_UNRESOLVED", "COMPILED_CODE_MISSING", "UNRESOLVED_JINJA_IN_COMPILED_CODE"} <= codes
    unknown_edges = [e for e in snap.edges.inferred if e.relation == "UNKNOWN"]
    assert len(unknown_edges) == 3

    # Unsupported dialect must stay inconclusive, never guess.
    raw_unsup = _clean_complete_raw()
    raw_unsup["manifest"]["metadata"].pop("adapter_type", None)
    unsup_snap = analyze_dbt_project(
        DbtProjectAnalysisRequest(
            project_id="proj_golden_001",
            revision="rev-unsup-dialect",
            target_id="prod_pg",
            dialect="unknown_sql_xyz",
            artifacts=_inline_artifacts(raw_unsup),
            completeness_declaration="complete",
        )
    )
    assert unsup_snap.status == "INCONCLUSIVE"
    assert "DIALECT_UNSUPPORTED" in unsup_snap.completeness.capability_gaps

    # Cross-database two-part collision (db1.raw.orders vs db2.raw.orders) fails closed on non-tsql.
    coll_manifest = {
        "metadata": {
            "dbt_schema_version": "https://schemas.getdbt.com/dbt/manifest/v11.json",
            "invocation_id": "inv-c-1",
            "generated_at": "2026-01-15T12:00:00Z",
            "project_id": "proj_c",
            "adapter_type": "postgres",
        },
        "args": {"target": "prod"},
        "sources": {
            "source.proj_c.db1_raw.orders": {
                "unique_id": "source.proj_c.db1_raw.orders",
                "resource_type": "source",
                "name": "orders",
                "identifier": "orders",
                "database": "db1",
                "schema": "raw",
                "depends_on": {"nodes": []},
            },
            "source.proj_c.db2_raw.orders": {
                "unique_id": "source.proj_c.db2_raw.orders",
                "resource_type": "source",
                "name": "orders",
                "identifier": "orders",
                "database": "db2",
                "schema": "raw",
                "depends_on": {"nodes": []},
            },
        },
        "nodes": {
            "model.proj_c.m": {
                "unique_id": "model.proj_c.m",
                "resource_type": "model",
                "name": "m",
                "alias": "m",
                "database": "db1",
                "schema": "dw",
                "config": {"materialized": "view"},
                "depends_on": {"nodes": ["source.proj_c.db1_raw.orders"]},
                "compiled_code": "SELECT id FROM db1.raw.orders",
            }
        },
    }
    coll_snap = analyze_dbt_project(
        DbtProjectAnalysisRequest(
            project_id="proj_c",
            revision="rev-1",
            target_id="prod",
            dialect="postgres",
            artifacts={"manifest": json.dumps(coll_manifest)},
        )
    )
    assert coll_snap.status == "INCONCLUSIVE"
    assert any(d.code == "AMBIGUOUS_CROSS_DATABASE_RELATION" for d in coll_snap.diagnostics)


# --------------------------------------------------------------------------------------
# 4. Negative Corpus, Budget Enforcement, Archive/Path/Symlink Escapes, Sanitization
# --------------------------------------------------------------------------------------


def test_negative_corpus_json_schema_mismatch_and_bundle_sandbox(tmp_path: Path) -> None:
    def _req(**kw: Any) -> DbtProjectAnalysisRequest:
        defaults = {
            "project_id": "proj_golden_001",
            "revision": "rev-neg",
            "target_id": "prod_pg",
            "dialect": "postgres",
        }
        defaults.update(kw)
        return DbtProjectAnalysisRequest(**defaults)

    # Malformed JSON
    with pytest.raises(DbtAdapterError) as exc_malformed:
        analyze_dbt_project(_req(artifacts={"manifest": "{bad json"}))
    assert exc_malformed.value.code == "INVALID_JSON"

    # Duplicate JSON keys
    with pytest.raises(DbtAdapterError) as exc_dup:
        analyze_dbt_project(_req(artifacts={"manifest": '{"a": 1, "a": 2}'}))
    assert exc_dup.value.code == "DUPLICATE_JSON_KEY"

    # Non-UTF-8 bytes
    with pytest.raises(DbtAdapterError) as exc_utf8:
        analyze_dbt_project(_req(artifacts={"manifest": b"\xff\xfe\xfd"}))
    assert exc_utf8.value.code == "INVALID_UTF8"

    # Missing dbt_schema_version
    with pytest.raises(DbtAdapterError) as exc_missing_ver:
        analyze_dbt_project(_req(artifacts={"manifest": json.dumps({"metadata": {}})}))
    assert exc_missing_ver.value.code == "MISSING_ARTIFACT_SCHEMA_VERSION"

    # Unsupported major schema version
    bad_ver = _clean_complete_raw()
    bad_ver["manifest"]["metadata"]["dbt_schema_version"] = "https://schemas.getdbt.com/dbt/manifest/v99.json"
    with pytest.raises(DbtAdapterError) as exc_unsup_ver:
        analyze_dbt_project(_req(artifacts=_inline_artifacts(bad_ver)))
    assert exc_unsup_ver.value.code == "UNSUPPORTED_ARTIFACT_VERSION"

    # Missing manifest.json
    with pytest.raises(DbtAdapterError) as exc_no_manifest:
        analyze_dbt_project(_req(artifacts={"catalog": json.dumps(_clean_complete_raw()["catalog"])}))
    assert exc_no_manifest.value.code == "MANIFEST_REQUIRED"

    # Mixed project_id
    mixed_proj = _clean_complete_raw()
    mixed_proj["catalog"]["metadata"]["project_id"] = "other_project"
    with pytest.raises(DbtAdapterError) as exc_mixed_proj:
        analyze_dbt_project(_req(artifacts=_inline_artifacts(mixed_proj)))
    assert exc_mixed_proj.value.code == "MIXED_PROJECT_BUNDLE"

    # Mixed target_id
    mixed_tgt = _clean_complete_raw()
    mixed_tgt["catalog"]["metadata"]["target_name"] = "dev_pg"
    with pytest.raises(DbtAdapterError) as exc_mixed_tgt:
        analyze_dbt_project(_req(artifacts=_inline_artifacts(mixed_tgt)))
    assert exc_mixed_tgt.value.code == "MIXED_TARGET_BUNDLE"

    # Dialect mismatch
    with pytest.raises(DbtAdapterError) as exc_dialect:
        analyze_dbt_project(_req(dialect="oracle", artifacts=_inline_artifacts(_clean_complete_raw())))
    assert exc_dialect.value.code == "DIALECT_MISMATCH"

    # Remote artifact URL rejected
    with pytest.raises(DbtAdapterError) as exc_remote:
        analyze_dbt_project(_req(bundle_dir="https://example.invalid/manifest.json"))
    assert exc_remote.value.code == "REMOTE_ARTIFACT_FORBIDDEN"

    # Traversal and symlink escape inside bundle_dir
    bdir = tmp_path / "bundle"
    bdir.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps(_clean_complete_raw()["manifest"]), encoding="utf-8")

    with pytest.raises(DbtAdapterError) as exc_trav:
        analyze_dbt_project(_req(bundle_dir=str(bdir), artifact_paths={"manifest": "../outside.json"}))
    assert exc_trav.value.code == "UNSAFE_ARTIFACT_PATH"
    assert "outside.json" not in exc_trav.value.message

    sym_manifest = bdir / "manifest.json"
    sym_manifest.symlink_to(outside)
    with pytest.raises(DbtAdapterError) as exc_sym:
        analyze_dbt_project(_req(bundle_dir=str(bdir)))
    assert exc_sym.value.code == "SYMLINK_ESCAPE_FORBIDDEN"
    assert "outside.json" not in exc_sym.value.message

    # Zip-slip archive escape
    zip_slip = tmp_path / "zip_slip.zip"
    with zipfile.ZipFile(zip_slip, "w") as zf:
        zf.writestr("../escape.json", json.dumps(_clean_complete_raw()["manifest"]))
    with pytest.raises(DbtAdapterError) as exc_zslip:
        analyze_dbt_project(_req(bundle_archive=str(zip_slip)))
    assert exc_zslip.value.code == "ARCHIVE_ESCAPE_FORBIDDEN"

    # Tar symlink escape AND valid tar.gz ingestion
    tar_sym = tmp_path / "tar_sym.tar.gz"
    with tarfile.open(tar_sym, "w:gz") as tf:
        info = tarfile.TarInfo("manifest.json")
        info.type = tarfile.SYMTYPE
        info.linkname = "../outside.json"
        tf.addfile(info)
    with pytest.raises(DbtAdapterError) as exc_tsym:
        analyze_dbt_project(_req(bundle_archive=str(tar_sym)))
    assert exc_tsym.value.code == "ARCHIVE_ESCAPE_FORBIDDEN"

    valid_tgz = tmp_path / "valid_bundle.tar.gz"
    with tarfile.open(valid_tgz, "w:gz") as tf:
        for name, content in _inline_artifacts(_clean_complete_raw()).items():
            raw_bytes = content.encode("utf-8")
            ti = tarfile.TarInfo(f"bundle/{name}.json")
            ti.size = len(raw_bytes)
            tf.addfile(ti, io.BytesIO(raw_bytes))
    tgz_snap = analyze_dbt_project(_req(bundle_archive=str(valid_tgz), completeness_declaration="complete"))
    assert tgz_snap.status == "OK"
    assert tgz_snap.completeness.overall == "complete"


def test_resource_budgets_and_diagnostic_sanitization() -> None:
    raw = _clean_complete_raw()
    email_canary = "alice" + chr(64) + "synth.invalid"
    sql_canary = "SELECT secret_ssn_col FROM customer_vault"
    raw["manifest"]["nodes"]["model.golden_analytics.fct_orders"]["description"] = (
        f"{email_canary} {sql_canary}"
    )
    raw["manifest"]["nodes"]["model.golden_analytics.fct_orders"]["meta"] = {
        "owner": email_canary,
        "extra_note": sql_canary,
    }
    raw["manifest"]["extra_top_key"] = {"ignored": True}

    snap = analyze_dbt_project(
        DbtProjectAnalysisRequest(
            project_id="proj_golden_001",
            revision="rev-sanitized",
            target_id="prod_pg",
            dialect="postgres",
            artifacts=_inline_artifacts(raw),
            completeness_declaration="complete",
        )
    )
    serialized = json.dumps(snap.model_dump(mode="json", by_alias=True))
    assert email_canary not in serialized
    assert sql_canary not in serialized
    assert "hidden_pii" not in serialized
    assert "DROP TABLE" not in serialized
    assert snap.ignored_additive_field_count >= 1
    assert any(d.code == "ADDITIVE_FIELDS_IGNORED" for d in snap.diagnostics)

    # JSON depth bomb
    deep: Any = {"x": 1}
    for _ in range(40):
        deep = {"n": deep}
    with pytest.raises(DbtAdapterError) as exc_depth:
        analyze_dbt_project(
            DbtProjectAnalysisRequest(
                project_id="proj_golden_001",
                revision="rev-depth",
                target_id="prod_pg",
                dialect="postgres",
                artifacts={"manifest": json.dumps(deep)},
            ),
            limits=DbtBundleLimits(max_json_depth=10),
        )
    assert exc_depth.value.code == "JSON_DEPTH_LIMIT_EXCEEDED"

    # JSON node count bomb
    wide = {"items": list(range(500))}
    with pytest.raises(DbtAdapterError) as exc_jnodes:
        analyze_dbt_project(
            DbtProjectAnalysisRequest(
                project_id="proj_golden_001",
                revision="rev-jnodes",
                target_id="prod_pg",
                dialect="postgres",
                artifacts={"manifest": json.dumps(wide)},
            ),
            limits=DbtBundleLimits(max_json_nodes=50),
        )
    assert exc_jnodes.value.code == "JSON_NODE_LIMIT_EXCEEDED"

    # File size & total bundle ceilings
    with pytest.raises(DbtAdapterError) as exc_fsize:
        analyze_dbt_project(
            DbtProjectAnalysisRequest(
                project_id="proj_golden_001",
                revision="rev-fsize",
                target_id="prod_pg",
                dialect="postgres",
                artifacts=_inline_artifacts(raw),
            ),
            limits=DbtBundleLimits(max_file_bytes=200, max_total_bundle_bytes=1000),
        )
    assert exc_fsize.value.code == "FILE_SIZE_LIMIT_EXCEEDED"

    # Node limit
    with pytest.raises(DbtAdapterError) as exc_nodes:
        analyze_dbt_project(
            DbtProjectAnalysisRequest(
                project_id="proj_golden_001",
                revision="rev-nodes",
                target_id="prod_pg",
                dialect="postgres",
                artifacts=_inline_artifacts(raw),
            ),
            limits=DbtBundleLimits(max_nodes=2),
        )
    assert exc_nodes.value.code == "NODE_LIMIT_EXCEEDED"

    # SQL byte cap enforced before SQLGlot parsing
    sql_capped = analyze_dbt_project(
        DbtProjectAnalysisRequest(
            project_id="proj_golden_001",
            revision="rev-sqlcap",
            target_id="prod_pg",
            dialect="postgres",
            artifacts=_inline_artifacts(raw),
        ),
        execution_limits=ExecutionLimits(max_sql_bytes=40),
    )
    assert sql_capped.status == "INCONCLUSIVE"
    assert any(d.code == "SQL_TOO_LARGE" for d in sql_capped.diagnostics)


def test_zero_subprocess_network_or_sql_execution_side_effects(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("forbidden subprocess or network call attempted")

    monkeypatch.setattr(subprocess, "Popen", _boom)
    monkeypatch.setattr(subprocess, "run", _boom)
    monkeypatch.setattr(socket, "create_connection", _boom)
    monkeypatch.setattr(socket.socket, "connect", _boom)
    monkeypatch.setattr(urllib.request, "urlopen", _boom)

    raw = _clean_complete_raw()
    snap = analyze_dbt_project(
        DbtProjectAnalysisRequest(
            project_id="proj_golden_001",
            revision="rev-offline",
            target_id="prod_pg",
            dialect="postgres",
            artifacts=_inline_artifacts(raw),
            completeness_declaration="complete",
        )
    )
    assert snap.status == "OK"
    assert verify_dbt_evidence(snap).status == "VERIFIED"
    diff = diff_dbt_snapshots(snap, snap, protected=True)
    assert diff.protected_decision == "PASS"
    impact = impact_dbt_project(snap, node_id="source.golden_analytics.raw.orders", direction="forward")
    assert impact.status == "OK"


# --------------------------------------------------------------------------------------
# 5. Reproducibility, Evidence Verification, Snapshot Diff, Bounded Impact
# --------------------------------------------------------------------------------------


def test_reproducibility_version_bump_unverifiable_diff_and_bounded_impact() -> None:
    req = DbtProjectAnalysisRequest(
        project_id="proj_golden_001",
        revision="rev-replay",
        target_id="prod_pg",
        dialect="postgres",
        bundle_dir=str(GOLDEN_BUNDLE_DIR),
        completeness_declaration="complete",
    )
    snap_a = analyze_dbt_project(req)
    snap_b = analyze_dbt_project(req)
    assert snap_a.model_dump_json(by_alias=True) == snap_b.model_dump_json(by_alias=True)
    assert snap_a.snapshot_id == snap_b.snapshot_id
    assert snap_a.evidence_id == snap_b.evidence_id
    assert verify_dbt_evidence(snap_a).status == "VERIFIED"

    # Tampered snapshot -> REJECTED.
    tampered = snap_a.model_dump(mode="json", by_alias=True)
    tampered["project_id"] = "proj_tampered"
    assert verify_dbt_evidence(tampered).status == "REJECTED"
    with pytest.raises(DbtAdapterError) as exc_tamper:
        diff_dbt_snapshots(tampered, snap_b)
    assert exc_tamper.value.code == "INVALID_SNAPSHOT"

    # Historical adapter/engine/IR version bump -> UNVERIFIABLE (never VERIFIED/PASS).
    historical = snap_a.model_dump(mode="json", by_alias=True)
    historical["adapter_version"] = "0.0.1-historical"
    verif = verify_dbt_evidence(historical)
    assert verif.status == "UNVERIFIABLE"
    assert "ADAPTER_VERSION_MISMATCH" in verif.reason_codes

    # Clean complete base vs modified head diff -> PASS / changed nodes & edges & downstream exposure.
    base_raw = _clean_complete_raw()
    head_raw = _clean_complete_raw()
    head_raw["manifest"]["nodes"]["model.golden_analytics.mart_revenue.v2"]["compiled_code"] = (
        "SELECT country_code, currency_code, SUM(amount_cents) AS total_cents, "
        "COUNT(order_id) AS order_count, MAX(amount_cents) AS max_order_cents "
        "FROM analytics.dw.fct_orders GROUP BY country_code, currency_code"
    )
    head_raw["catalog"]["nodes"]["model.golden_analytics.mart_revenue.v2"]["columns"]["max_order_cents"] = {
        "type": "BIGINT",
        "index": 5,
        "name": "max_order_cents",
    }

    base_snap = analyze_dbt_project(
        DbtProjectAnalysisRequest(
            project_id="proj_golden_001",
            revision="rev-base",
            target_id="prod_pg",
            dialect="postgres",
            artifacts=_inline_artifacts(base_raw),
            completeness_declaration="complete",
        )
    )
    head_snap = analyze_dbt_project(
        DbtProjectAnalysisRequest(
            project_id="proj_golden_001",
            revision="rev-head",
            target_id="prod_pg",
            dialect="postgres",
            artifacts=_inline_artifacts(head_raw),
            completeness_declaration="complete",
        )
    )
    diff_ok = diff_dbt_snapshots(base_snap, head_snap, protected=True)
    assert diff_ok.status == "OK"
    assert diff_ok.protected_decision == "PASS"
    assert any(c.unique_id == "model.golden_analytics.mart_revenue.v2" for c in diff_ok.nodes_changed)
    assert any(e.to_column == "max_order_cents" for e in diff_ok.inferred_edges_added)
    assert "exposure.golden_analytics.exec_revenue_dashboard" in diff_ok.downstream_exposures

    # Protected diff fails closed when either snapshot contains unknown/incomplete scopes.
    golden_snap = analyze_dbt_project(req)
    diff_blocked = diff_dbt_snapshots(golden_snap, head_snap, protected=True)
    assert diff_blocked.protected_decision == "BLOCK"
    assert diff_blocked.status == "INCONCLUSIVE"
    assert len(diff_blocked.unknown_coverage) >= 1

    # Impact forward/backward/both + unknown coverage + hop truncation + cycle safety.
    imp_fwd = impact_dbt_project(
        head_snap,
        node_id="source.golden_analytics.raw.orders",
        column="amount_cents",
        direction="forward",
    )
    assert imp_fwd.status == "OK"
    assert imp_fwd.coverage == "COMPLETE"
    assert any(e.node_id == "exposure.golden_analytics.exec_revenue_dashboard" for e in imp_fwd.declared_impact)
    assert any(e.to_node == "model.golden_analytics.mart_revenue.v2" and e.to_column == "max_order_cents" for e in imp_fwd.inferred_impact)

    imp_trunc = impact_dbt_project(
        head_snap,
        node_id="source.golden_analytics.raw.orders",
        direction="forward",
        limits=DbtBundleLimits(max_traversal_hops=1),
    )
    assert imp_trunc.truncated is True
    assert imp_trunc.coverage == "TRUNCATED"
    assert imp_trunc.status == "INCONCLUSIVE"
    assert any(d.code == "IMPACT_HOP_LIMIT_EXCEEDED" for d in imp_trunc.diagnostics)

    # Golden snapshot has unsupported semantic_model reachable downstream -> unknown_impact explicit.
    imp_unknown = impact_dbt_project(
        golden_snap,
        node_id="source.golden_analytics.raw.orders",
        direction="forward",
    )
    assert imp_unknown.status == "INCONCLUSIVE"
    assert any("semantic_model" in item for item in imp_unknown.unknown_impact)

    # Cycle-safe declared DAG handling.
    cyc_raw = _clean_complete_raw()
    cyc_raw["manifest"]["nodes"]["model.golden_analytics.fct_orders"]["depends_on"]["nodes"].append(
        "model.golden_analytics.mart_revenue.v2"
    )
    cyc_snap = analyze_dbt_project(
        DbtProjectAnalysisRequest(
            project_id="proj_golden_001",
            revision="rev-cycle",
            target_id="prod_pg",
            dialect="postgres",
            artifacts=_inline_artifacts(cyc_raw),
            completeness_declaration="complete",
        )
    )
    assert cyc_snap.status == "INCONCLUSIVE"
    assert cyc_snap.protected_decision_allowed is False
    imp_cyc = impact_dbt_project(cyc_snap, node_id="model.golden_analytics.fct_orders", direction="both")
    assert any(d.code == "CYCLE_ENCOUNTERED" for d in imp_cyc.diagnostics)


# --------------------------------------------------------------------------------------
# 6. CLI / MCP Surface Parity, Governance Consumer, and Adapter-Disabled Behavior
# --------------------------------------------------------------------------------------


def test_cli_mcp_and_python_api_parity_and_governance_consumer(tmp_path: Path) -> None:
    clean_dir = tmp_path / "clean_bundle"
    clean_dir.mkdir()
    for name, payload in _clean_complete_raw().items():
        (clean_dir / f"{name}.json").write_text(json.dumps(payload), encoding="utf-8")

    # Python API
    py_snap = analyze_dbt_project(
        DbtProjectAnalysisRequest(
            project_id="proj_golden_001",
            revision="rev-parity",
            target_id="prod_pg",
            dialect="postgres",
            bundle_dir=str(clean_dir),
            completeness_declaration="complete",
        )
    )
    py_diff = diff_dbt_snapshots(py_snap, py_snap, protected=True)
    py_impact = impact_dbt_project(py_snap, node_id="source.golden_analytics.raw.orders", direction="forward")

    # CLI
    cli_analyze = _run_cli(
        "dbt",
        "analyze",
        "--bundle-dir",
        str(clean_dir),
        "--project-id",
        "proj_golden_001",
        "--revision",
        "rev-parity",
        "--target-id",
        "prod_pg",
        "--dialect",
        "postgres",
        "--completeness-declaration",
        "complete",
    )
    assert cli_analyze.returncode == 0, cli_analyze.stderr
    cli_snap_json = json.loads(cli_analyze.stdout)
    assert cli_snap_json["snapshot_id"] == py_snap.snapshot_id
    assert cli_snap_json["evidence_id"] == py_snap.evidence_id
    assert cli_snap_json["edges"] == py_snap.edges.model_dump(mode="json")

    snap_file = tmp_path / "snap.json"
    snap_file.write_text(cli_analyze.stdout, encoding="utf-8")

    cli_verify = _run_cli("dbt", "verify", "--snapshot", str(snap_file))
    assert cli_verify.returncode == 0
    assert json.loads(cli_verify.stdout)["status"] == "VERIFIED"

    cli_diff = _run_cli("dbt", "diff", "--base", str(snap_file), "--head", str(snap_file), "--protected")
    assert cli_diff.returncode == 0
    assert json.loads(cli_diff.stdout)["diff_digest"] == py_diff.diff_digest

    cli_impact = _run_cli(
        "dbt",
        "impact",
        "--snapshot",
        str(snap_file),
        "--node-id",
        "source.golden_analytics.raw.orders",
    )
    assert cli_impact.returncode == 0
    assert json.loads(cli_impact.stdout)["impact_digest"] == py_impact.impact_digest

    # MCP direct & real stdio JSON-RPC parity
    assert describe_mcp_contract()["referencedContracts"]["dbt"] == DBT_ANALYSIS_CONTRACT_VERSION
    tool_names = {t["name"] for t in describe_mcp_tools()}
    assert {"analyze_dbt_project", "diff_dbt_snapshots", "impact_dbt_project"} <= tool_names

    ctx = TrustedMcpContext(tenant="tenant-a", limits=ExecutionLimits.for_profile("private"))
    mcp_analyze = call_tool(
        "analyze_dbt_project",
        {
            "project_id": "proj_golden_001",
            "revision": "rev-parity",
            "target_id": "prod_pg",
            "dialect": "postgres",
            "bundle_dir": str(clean_dir),
            "completeness_declaration": "complete",
        },
        ctx,
    )
    assert mcp_analyze["action"] == "CONTINUE"
    assert mcp_analyze["result"]["snapshot_id"] == py_snap.snapshot_id
    assert mcp_analyze["result"]["evidence_id"] == py_snap.evidence_id
    assert mcp_analyze["result"]["edges"] == cli_snap_json["edges"]

    # Governance consumer submits published synthetic golden bundle offline with zero coupling.
    with McpClient("--tenant", "tenant-a", "--principal-id", "gov-consumer") as client:
        gov_res = client.tool_payload(
            "analyze_dbt_project",
            {
                "project_id": "proj_golden_001",
                "revision": "rev-gov",
                "target_id": "prod_pg",
                "dialect": "postgres",
                "bundle_dir": str(GOLDEN_BUNDLE_DIR),
                "completeness_declaration": "complete",
            },
        )
        assert gov_res["result"]["contract_version"] == DBT_ANALYSIS_CONTRACT_VERSION
        assert gov_res["result"]["completeness"]["overall"] == "partial"
        assert gov_res["action"] == "CONTINUE"

        diff_res = client.tool_payload(
            "diff_dbt_snapshots",
            {
                "base_snapshot": cli_snap_json,
                "head_snapshot": cli_snap_json,
                "protected": True,
            },
        )
        assert diff_res["result"]["diff_digest"] == py_diff.diff_digest

        imp_res = client.tool_payload(
            "impact_dbt_project",
            {
                "snapshot": cli_snap_json,
                "node_id": "source.golden_analytics.raw.orders",
            },
        )
        assert imp_res["result"]["impact_digest"] == py_impact.impact_digest


def test_adapter_disabled_fails_closed_for_dbt_without_affecting_non_dbt(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = _clean_complete_raw()
    snap = analyze_dbt_project(
        DbtProjectAnalysisRequest(
            project_id="proj_golden_001",
            revision="rev-enabled",
            target_id="prod_pg",
            dialect="postgres",
            artifacts=_inline_artifacts(raw),
            completeness_declaration="complete",
        )
    )

    monkeypatch.setenv("LINEAGEKIT_DBT_ADAPTER_ENABLED", "0")
    assert is_dbt_adapter_enabled() is False
    assert describe_dbt_adapter_contract()["enabled"] is False

    with pytest.raises(DbtAdapterError) as exc_an:
        analyze_dbt_project(
            DbtProjectAnalysisRequest(
                project_id="proj_golden_001",
                revision="rev-disabled",
                target_id="prod_pg",
                dialect="postgres",
                artifacts=_inline_artifacts(raw),
            )
        )
    assert exc_an.value.code == "DBT_ADAPTER_DISABLED"

    with pytest.raises(DbtAdapterError) as exc_diff:
        diff_dbt_snapshots(snap, snap)
    assert exc_diff.value.code == "DBT_ADAPTER_DISABLED"

    with pytest.raises(DbtAdapterError) as exc_imp:
        impact_dbt_project(snap, node_id="source.golden_analytics.raw.orders")
    assert exc_imp.value.code == "DBT_ADAPTER_DISABLED"

    with pytest.raises(DbtAdapterError) as exc_ver:
        verify_dbt_evidence(snap)
    assert exc_ver.value.code == "DBT_ADAPTER_DISABLED"

    mcp_disabled = call_tool(
        "analyze_dbt_project",
        {
            "project_id": "proj_golden_001",
            "revision": "rev-disabled",
            "target_id": "prod_pg",
            "dialect": "postgres",
            "bundle_dir": str(GOLDEN_BUNDLE_DIR),
        },
        TrustedMcpContext(tenant="tenant-a"),
    )
    assert mcp_disabled["status"] == "ERROR"
    assert mcp_disabled["action"] == "HALT_AND_ASK"
    assert mcp_disabled["reasonCodes"] == ["DBT_ADAPTER_DISABLED"]

    # Non-dbt SQL parsing, CLI parse, and MCP resolve_sql_lineage are unaffected.
    non_dbt_parse = parse_column_lineage(
        ParseColumnRequest(
            dialect="postgres",
            sql="INSERT INTO dw.t (id) SELECT id FROM raw.s",
            catalogSchema={"raw.s": ["id"], "dw.t": ["id"]},
        )
    )
    assert non_dbt_parse.status == "OK"

    non_dbt_mcp = call_tool(
        "resolve_sql_lineage",
        {
            "dialect": "postgres",
            "sql": "INSERT INTO dw.t (id) SELECT id FROM raw.s",
            "catalogSchema": {"raw.s": ["id"], "dw.t": ["id"]},
        },
        TrustedMcpContext(tenant="tenant-a"),
    )
    assert non_dbt_mcp["status"] == "OK"
    assert non_dbt_mcp["action"] == "CONTINUE"

    cli_disabled = _run_cli(
        "dbt",
        "analyze",
        "--bundle-dir",
        str(GOLDEN_BUNDLE_DIR),
        "--project-id",
        "proj_golden_001",
        "--revision",
        "rev-dis",
        "--target-id",
        "prod_pg",
        "--dialect",
        "postgres",
        env={"LINEAGEKIT_DBT_ADAPTER_ENABLED": "0"},
    )
    assert cli_disabled.returncode == 1
    assert json.loads(cli_disabled.stderr)["code"] == "DBT_ADAPTER_DISABLED"

    cli_non_dbt = _run_cli(
        "parse",
        "--dialect",
        "postgres",
        "--sql",
        "SELECT 1 AS a",
        env={"LINEAGEKIT_DBT_ADAPTER_ENABLED": "0"},
    )
    assert cli_non_dbt.returncode == 0
