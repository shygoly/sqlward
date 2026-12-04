"""TDD remediation regression suite for T1-R (R1–R5).

Written BEFORE remediation fixes to reproduce every review finding deterministically.
"""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lineage_agent import ExecutionLimits, ParseColumnRequest, execute_parse, parse_column_lineage
from lineage_agent.http_app import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVICE_ROOT = Path(__file__).resolve().parents[1]
EXPORTER = REPO_ROOT / "scripts" / "export-lineage-staging.py"


# --------------------------------------------------------------------------------------
# R1 — Dialect-aware identifier semantics
# --------------------------------------------------------------------------------------


def test_r1_postgres_quoted_mixed_case_distinct_from_unquoted() -> None:
    sql = 'INSERT INTO "DWS"."Target" ("UserId", "userid") SELECT "UserId", userid FROM "ODS"."Source"'
    resp = parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=sql))
    assert resp.status == "OK", resp.diagnostics
    stmt = resp.statements[0]
    assert stmt.targetTable == "DWS.Target"
    edges = {(e.sourceTable, e.sourceColumn, e.targetColumn) for e in stmt.edges if e.dependencyType == "DIRECT"}
    assert edges == {
        ("ODS.Source", "UserId", "UserId"),
        ("ODS.Source", "userid", "userid"),
    }


def test_r1_postgres_two_distinct_quoted_columns_differing_only_in_case() -> None:
    sql = 'INSERT INTO dws.t (a, b) SELECT "Amount", "amount" FROM ods.orders'
    resp = parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=sql))
    assert resp.status == "OK", resp.diagnostics
    edges = {(e.sourceColumn, e.targetColumn) for e in resp.statements[0].edges if e.dependencyType == "DIRECT"}
    assert edges == {("Amount", "a"), ("amount", "b")}


def test_r1_postgres_quoted_alias_and_cte_preserve_identity() -> None:
    sql = (
        'WITH "BaseCte" AS (SELECT "ValA", vala FROM "ODS"."Raw") '
        'INSERT INTO dws.out (c1, c2) SELECT "ValA", vala FROM "BaseCte"'
    )
    resp = parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=sql))
    assert resp.status == "OK", resp.diagnostics
    edges = {(e.sourceTable, e.sourceColumn, e.targetColumn) for e in resp.statements[0].edges if e.dependencyType == "DIRECT"}
    assert edges == {
        ("ODS.Raw", "ValA", "c1"),
        ("ODS.Raw", "vala", "c2"),
    }


def test_r1_oracle_quoted_lower_distinct_from_unquoted_upper() -> None:
    sql = 'INSERT INTO DWS.T ("id", "ID") SELECT "id", id FROM ODS.S'
    resp = parse_column_lineage(ParseColumnRequest(dialect="oracle", sql=sql))
    assert resp.status == "OK", resp.diagnostics
    edges = {(e.sourceColumn, e.targetColumn) for e in resp.statements[0].edges if e.dependencyType == "DIRECT"}
    assert len(edges) == 2
    src_cols = {s for s, _ in edges}
    assert src_cols == {"id", "ID"}


def test_r1_tsql_case_collision_returns_inconclusive_without_collation() -> None:
    sql = "INSERT INTO [dws].[t] ([a], [b]) SELECT [Amount], [amount] FROM [ods].[s]"
    resp = parse_column_lineage(ParseColumnRequest(dialect="tsql", sql=sql))
    assert resp.status == "INCONCLUSIVE"
    assert resp.statements == []
    assert any(d.code in {"AMBIGUOUS_IDENTIFIER_CASE", "DIALECT_SETTING_REQUIRED"} for d in resp.diagnostics)


@pytest.mark.parametrize(
    "dialect,sql",
    [
        ("mysql", "INSERT INTO `dws`.`t` (`a`, `b`) SELECT `x`, `y` FROM `ods`.`Orders` JOIN `ods`.`orders` ON `Orders`.`id` = `orders`.`id`"),
        ("doris", "INSERT INTO `dws`.`t` (`a`, `b`) SELECT `x`, `y` FROM `ods`.`Orders` JOIN `ods`.`orders` ON `Orders`.`id` = `orders`.`id`"),
        ("starrocks", "INSERT INTO `dws`.`t` (`a`, `b`) SELECT `x`, `y` FROM `ods`.`Orders` JOIN `ods`.`orders` ON `Orders`.`id` = `orders`.`id`"),
        ("spark", "INSERT INTO dws.t (a, b) SELECT `Amount`, `amount` FROM ods.s"),
        ("hive", "INSERT INTO dws.t (a, b) SELECT `Amount`, `amount` FROM ods.s"),
    ],
)
def test_r1_setting_dependent_dialects_reject_case_collision(dialect: str, sql: str) -> None:
    resp = parse_column_lineage(ParseColumnRequest(dialect=dialect, sql=sql))
    assert resp.status == "INCONCLUSIVE"
    assert resp.statements == []
    assert any(d.code in {"AMBIGUOUS_IDENTIFIER_CASE", "DIALECT_SETTING_REQUIRED"} for d in resp.diagnostics)


def test_r1_catalog_case_collision_returns_inconclusive() -> None:
    resp = parse_column_lineage(
        ParseColumnRequest(
            dialect="mysql",
            sql="INSERT INTO dws.t (a) SELECT * FROM ods.orders",
            catalogSchema={"ods.Orders": ["id"], "ods.orders": ["id"]},
        )
    )
    assert resp.status == "INCONCLUSIVE"
    assert resp.statements == []
    assert any(d.code == "CATALOG_CASE_COLLISION" for d in resp.diagnostics)


def test_r1_postgres_case_sensitive_catalog_preserves_distinct_columns() -> None:
    resp = parse_column_lineage(
        ParseColumnRequest(
            dialect="postgres",
            sql='INSERT INTO dws.t (c1, c2) SELECT * FROM "ODS"."Items"',
            catalogSchema={'ODS."Items"': ['"ItemId"', '"itemid"']},
        )
    )
    assert resp.status == "OK", resp.diagnostics
    edges = {(e.sourceTable, e.sourceColumn, e.targetColumn) for e in resp.statements[0].edges if e.dependencyType == "DIRECT"}
    assert edges == {
        ("ODS.Items", "ItemId", "c1"),
        ("ODS.Items", "itemid", "c2"),
    }


# --------------------------------------------------------------------------------------
# R2 — Reproducible context evidence
# --------------------------------------------------------------------------------------


def test_r2_evidence_distinguishes_default_schema_limits_and_catalog_case_order() -> None:
    sql = "INSERT INTO t (a, b) SELECT x, y FROM s"
    base_limits = ExecutionLimits.for_profile("private")

    r_none = parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=sql, defaultSchema=None), limits=base_limits)
    r_empty = parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=sql, defaultSchema=""), limits=base_limits)
    r_pub = parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=sql, defaultSchema="public"), limits=base_limits)
    r_other = parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=sql, defaultSchema="analytics"), limits=base_limits)
    r_lim2 = parse_column_lineage(
        ParseColumnRequest(dialect="postgres", sql=sql, defaultSchema="public"),
        limits=replace(base_limits, max_edges=1234),
    )

    assert r_none.evidence is not None
    assert r_none.evidence.evidenceVersion == "1.2"
    assert r_none.evidence.defaultSchemaState == "absent"
    assert r_empty.evidence is not None and r_empty.evidence.defaultSchemaState == "empty"
    assert r_pub.evidence is not None and r_pub.evidence.defaultSchemaState == "provided"
    assert r_pub.evidence.defaultSchemaSha256 is not None
    assert "public" not in json.dumps(r_pub.evidence.model_dump())

    assert r_none.evidence.contextSha256 != r_empty.evidence.contextSha256
    assert r_pub.evidence.contextSha256 != r_other.evidence.contextSha256
    assert r_pub.evidence.contextSha256 != r_lim2.evidence.contextSha256
    assert r_pub.evidence.effectiveLimitsSha256 != r_lim2.evidence.effectiveLimitsSha256
    assert r_pub.evidence.identifierPolicy.startswith("postgres:")

    # Catalog absent vs empty vs case vs column order must all differ
    c_absent = parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=sql, catalogSchema=None), limits=base_limits)
    c_empty = parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=sql, catalogSchema={}), limits=base_limits)
    c_ab = parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=sql, catalogSchema={"ods.s": ["a", "b"]}), limits=base_limits)
    c_ba = parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=sql, catalogSchema={"ods.s": ["b", "a"]}), limits=base_limits)
    c_case = parse_column_lineage(ParseColumnRequest(dialect="postgres", sql=sql, catalogSchema={"ods.s": ["A", "b"]}), limits=base_limits)

    assert c_absent.evidence.catalogSchemaState == "absent"
    assert c_empty.evidence.catalogSchemaState == "empty"
    assert c_absent.evidence.contextSha256 != c_empty.evidence.contextSha256
    assert c_ab.evidence.schemaSha256 != c_ba.evidence.schemaSha256
    assert c_ab.evidence.schemaSha256 != c_case.evidence.schemaSha256


# --------------------------------------------------------------------------------------
# R3 — Fail-closed public isolation, worker lifecycle, and privacy
# --------------------------------------------------------------------------------------


def test_r3_public_profile_fails_closed_when_isolate_process_false() -> None:
    bad_public = replace(ExecutionLimits.for_profile("public"), isolate_process=False)
    resp = execute_parse(
        ParseColumnRequest(dialect="postgres", sql="INSERT INTO dws.t (a) SELECT x FROM ods.s"),
        limits=bad_public,
    )
    assert resp.status == "ERROR"
    assert resp.statements == []
    assert resp.diagnostics[0].code == "ISOLATION_UNAVAILABLE"


def test_r3_public_profile_fails_closed_when_rlimits_unenforceable() -> None:
    # On hosts where RLIMIT_AS cannot be lowered (e.g. macOS without verified Linux container cgroup limits),
    # default public profile MUST fail closed rather than silently swallowing setrlimit failure.
    limits = replace(ExecutionLimits.for_profile("public"), max_memory_mb=64)
    resp = execute_parse(
        ParseColumnRequest(dialect="postgres", sql="INSERT INTO dws.t (a) SELECT x FROM ods.s"),
        limits=limits,
    )
    # Either enforced on Linux (OK) or fail-closed on unsupported host (LIMIT_ENFORCEMENT_FAILED)
    if sys.platform == "darwin":
        assert resp.status == "ERROR"
        assert resp.statements == []
        assert resp.diagnostics[0].code == "LIMIT_ENFORCEMENT_FAILED"


def test_r3_worker_spawn_failure_releases_semaphore_and_recovers(monkeypatch: pytest.MonkeyPatch) -> None:
    import multiprocessing

    real_ctx = multiprocessing.get_context("spawn")

    class FailingProcess:
        pid = None

        def __init__(self, *args, **kwargs):
            pass

        def start(self):
            raise OSError("simulated fork/spawn failure")

        def is_alive(self):
            return False

        def join(self, timeout=None):
            pass

    class FakeCtx:
        def Pipe(self, duplex=False):
            return real_ctx.Pipe(duplex=duplex)

        def Process(self, *args, **kwargs):
            return FailingProcess(*args, **kwargs)

    monkeypatch.setattr("lineage_agent.worker.multiprocessing.get_context", lambda _: FakeCtx())
    limits = replace(ExecutionLimits.for_profile("private"), isolate_process=True, max_concurrency=1)
    req = ParseColumnRequest(dialect="postgres", sql="INSERT INTO dws.t (a) SELECT x FROM ods.s")

    failed = execute_parse(req, limits=limits)
    assert failed.status == "ERROR"
    assert failed.statements == []
    assert failed.diagnostics[0].code == "WORKER_SPAWN_FAILED"
    assert failed.evidence is not None

    # Undo monkeypatch and confirm semaphore capacity (max_concurrency=1) was not leaked
    monkeypatch.undo()
    recovered = execute_parse(req, limits=replace(limits, isolate_process=False))
    assert recovered.status == "OK"


def test_r3_malformed_json_with_canary_returns_sanitized_422() -> None:
    canary = "CANARY_BAD_JSON_LITERAL_888"
    client = TestClient(create_app(ExecutionLimits.for_profile("private")))
    resp = client.post(
        "/v1/parse/column",
        content=f'{{"dialect":"postgres","sql":"SELECT \'{canary}\'"',  # truncated JSON
        headers={"Content-Type": "application/json"},
    )
    assert resp.status_code == 422
    assert canary not in resp.text
    body = resp.json()
    assert body["status"] == "ERROR"
    assert body["code"] == "VALIDATION_ERROR"


# --------------------------------------------------------------------------------------
# R4 — OpenAPI 200/413/422/429/500 parity
# --------------------------------------------------------------------------------------


def test_r4_openapi_documents_all_http_statuses_and_matches_committed() -> None:
    app = create_app(ExecutionLimits.for_profile("private"))
    generated = app.openapi()
    generated["info"]["x-contract-version"] = "1.0.0"

    responses = generated["paths"]["/v1/parse/column"]["post"]["responses"]
    for status_code in ("200", "413", "422", "429", "500"):
        assert status_code in responses, f"OpenAPI missing status {status_code}"

    # 422 schema must be our sanitized validation error (not default FastAPI HTTPValidationError with input echo)
    schema_422 = responses["422"]["content"]["application/json"]["schema"]
    assert "SanitizedValidationErrorResponse" in json.dumps(schema_422)

    committed = json.loads((SERVICE_ROOT / "contracts" / "openapi.json").read_text(encoding="utf-8"))
    assert generated == committed


# --------------------------------------------------------------------------------------
# R5 — Safe non-destructive pinned staging export
# --------------------------------------------------------------------------------------


def test_r5_exporter_refuses_existing_dir_and_preserves_sentinel(tmp_path: Path) -> None:
    if not EXPORTER.is_file():
        pytest.skip("export script resides in mother repo only")
    existing = tmp_path / "existing_dir"
    existing.mkdir()
    sentinel = existing / "do_not_delete.txt"
    sentinel.write_text("precious-user-data", encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, str(EXPORTER), "--ref", "HEAD", "--out", str(existing)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode != 0
    assert sentinel.is_file()
    assert sentinel.read_text(encoding="utf-8") == "precious-user-data"


def test_r5_exporter_rejects_unsafe_manifest_out(tmp_path: Path) -> None:
    if not EXPORTER.is_file():
        pytest.skip("export script resides in mother repo only")
    out_dir = tmp_path / "fresh_staging"
    unsafe_manifest = tmp_path / "outside_evidence.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(EXPORTER),
            "--ref",
            "HEAD",
            "--out",
            str(out_dir),
            "--manifest-out",
            str(unsafe_manifest),
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode != 0
    assert not unsafe_manifest.exists()
    assert not out_dir.exists()
