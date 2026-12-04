"""Standalone CLI entrypoint sharing the exact same parsing core as the HTTP API."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from pydantic import ValidationError

from .contracts import build_contract_metadata, build_dialects_response
from .dbt_adapter import (
    DbtAdapterError,
    DbtBundleLimits,
    DbtProjectAnalysisRequest,
    DbtTargetMapping,
    analyze_dbt_project,
    describe_dbt_adapter_contract,
    diff_dbt_snapshots,
    impact_dbt_project,
    verify_dbt_evidence,
)
from .dialects import SUPPORTED_DIALECTS
from .grounding import BindingReportRequest, build_binding_report
from .http_app import create_app
from .limits import ExecutionLimits
from .mcp_server import build_metadata_provider, serve_stdio
from .mcp_tools import TrustedMcpContext
from .metadata import CatalogPayload, MetadataSnapshot, StaticMetadataRequest, resolve_static_metadata
from .models import CatalogSchema, ParseColumnRequest
from .parser import CONTRACT_VERSION, PARSER_VERSION
from .permit import (
    ExecutionPermit,
    FileNonceStore,
    PermitError,
    PermitKeyRegistry,
    PermitParameter,
    PermitSchemaIdentity,
    PermitSession,
    consume_execution_permit,
    issue_execution_permit,
    verify_execution_permit,
)
from .policy import (
    PolicyEvaluationRequest,
    PolicySnapshot,
    TrustedPrincipal,
    evaluate_policy,
)
from .receipt import (
    DecisionReceipt,
    ReceiptError,
    ReceiptKeyRegistry,
    issue_decision_receipt,
    replay_decision_receipt,
    verify_decision_receipt,
)
from .robot_adapter import (
    ImpactQuery,
    RobotArtifactLineageAdapter,
    RobotArtifactLineageConfig,
)
from .worker import execute_parse


def _read_limited(stream: Any, max_bytes: int) -> str:
    """Read at most ``max_bytes`` from a binary stream; reject oversized input before decode."""
    payload = stream.read(max_bytes + 1)
    if len(payload) > max_bytes:
        raise ValueError(f"input exceeds configured limit ({max_bytes} bytes)")
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError as err:
        raise ValueError("input is not valid UTF-8") from err


def _read_stdin_limited(max_bytes: int) -> str:
    buffer = getattr(sys.stdin, "buffer", None)
    if buffer is not None:
        return _read_limited(buffer, max_bytes)
    text = sys.stdin.read(max_bytes + 1)
    if len(text.encode("utf-8")) > max_bytes:
        raise ValueError(f"input exceeds configured limit ({max_bytes} bytes)")
    return text


def _read_file_limited(path: Path, max_bytes: int) -> str:
    with path.open("rb") as stream:
        return _read_limited(stream, max_bytes)


def _ensure_within(text: str, max_bytes: int) -> str:
    if len(text.encode("utf-8")) > max_bytes:
        raise ValueError(f"input exceeds configured limit ({max_bytes} bytes)")
    return text


def _read_json_source(raw: str, max_bytes: int) -> str:
    if raw == "-":
        return _read_stdin_limited(max_bytes)
    if raw.startswith("@"):
        return _read_file_limited(Path(raw[1:]), max_bytes)
    _ensure_within(raw, max_bytes)
    stripped = raw.lstrip()
    if stripped.startswith(("{", "[")):
        return raw
    try:
        path = Path(raw)
        if path.is_file():
            return _read_file_limited(path, max_bytes)
    except OSError:
        return raw
    return raw


def _load_catalog_schema(raw: str | None, max_bytes: int) -> CatalogSchema | None:
    if not raw:
        return None
    text = _read_json_source(raw, max_bytes)
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("catalog schema must be a JSON object mapping table names to column lists")
    return parsed


def _load_request_json(raw: str, max_bytes: int) -> dict[str, Any]:
    text = _read_json_source(raw, max_bytes)
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("request JSON must be a JSON object")
    return parsed


def _load_trusted_json(raw: str, max_bytes: int, label: str) -> dict[str, Any]:
    """Load operator-supplied trusted configuration (policy snapshot / principal)."""
    text = _read_json_source(raw, max_bytes)
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError(f"{label} JSON must be an object")
    return parsed


def _load_sql(args: argparse.Namespace, max_sql_bytes: int) -> str:
    if args.sql is not None:
        if args.sql == "-":
            return _read_stdin_limited(max_sql_bytes)
        return _ensure_within(args.sql, max_sql_bytes)
    if args.file is not None:
        return _read_file_limited(Path(args.file), max_sql_bytes)
    raise ValueError("one of --sql, --file, or --request-json is required")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lineage-agent",
        description="Offline deterministic column-level SQL lineage parser (LineageKit / lineage-agent compatibility CLI).",
    )
    parser.add_argument("--version", action="version", version=f"lineage-agent {PARSER_VERSION} (contract {CONTRACT_VERSION})")

    sub = parser.add_subparsers(dest="command", required=True)

    p_parse = sub.add_parser("parse", help="Parse SQL column-level lineage offline.")
    p_parse.add_argument("--dialect", default=None, help=f"SQL dialect ({', '.join(SUPPORTED_DIALECTS)})")
    sql_group = p_parse.add_mutually_exclusive_group(required=False)
    sql_group.add_argument("--sql", help='SQL text, or "-" to read from stdin.')
    sql_group.add_argument("--file", help="Path to a local SQL file.")
    p_parse.add_argument(
        "--request-json",
        default=None,
        help='Inline JSON, path, @path, or "-" matching HTTP POST /v1/parse/column ParseColumnRequest.',
    )
    p_parse.add_argument("--default-schema", default=None, help="Default schema for unqualified tables.")
    p_parse.add_argument(
        "--catalog-schema",
        default=None,
        help='Inline JSON or path/@path to JSON mapping "schema.table" -> ["col1", ...].',
    )
    p_parse.add_argument("--dialect-context", help="Optional JSON object with identifier settings.")
    p_parse.add_argument("--profile", choices=["private", "public"], default="private", help="Execution safety profile.")
    p_parse.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")
    p_parse.add_argument(
        "--fail-on-inconclusive",
        action="store_true",
        help="Exit with code 2 when status is INCONCLUSIVE (useful for CI gates).",
    )

    sub.add_parser("dialects", help="List supported SQL dialects and identifier policies.")
    sub.add_parser("contract", help="Print versioned CLI/HTTP/SDK contract metadata.")

    p_bind = sub.add_parser("bind", help="Report per-reference schema binding states offline (binding-report/v1).")
    p_bind.add_argument("--dialect", default=None, help=f"SQL dialect ({', '.join(SUPPORTED_DIALECTS)})")
    bind_sql_group = p_bind.add_mutually_exclusive_group(required=False)
    bind_sql_group.add_argument("--sql", help='SQL text, or "-" to read from stdin.')
    bind_sql_group.add_argument("--file", help="Path to a local SQL file.")
    p_bind.add_argument(
        "--request-json",
        default=None,
        help='Inline JSON, path, @path, or "-" matching the binding report request.',
    )
    p_bind.add_argument("--default-schema", default=None, help="Default schema for unqualified tables.")
    p_bind.add_argument(
        "--catalog-schema",
        default=None,
        help='Inline JSON or path/@path to JSON mapping "schema.table" -> ["col1", ...].',
    )
    p_bind.add_argument("--dialect-context", help="Optional JSON object with identifier settings.")
    p_bind.add_argument("--profile", choices=["private", "public"], default="private", help="Execution safety profile.")
    p_bind.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_metadata = sub.add_parser(
        "metadata", help="Resolve tenant/target-scoped metadata context (metadata-provider/v1)."
    )
    metadata_sub = p_metadata.add_subparsers(dest="metadata_command", required=True)
    p_resolve = metadata_sub.add_parser(
        "resolve", help="Resolve offline caller-supplied metadata context (never authorized for protected checks)."
    )
    p_resolve.add_argument(
        "--request-json",
        default=None,
        help='Inline JSON, path, @path, or "-" matching the metadata resolve request.',
    )
    p_resolve.add_argument("--tenant", default=None, help="Trusted tenant identity for the offline scope.")
    p_resolve.add_argument("--target", default=None, help="Catalog/target identity for the offline scope.")
    p_resolve.add_argument("--version", default=None, help="Snapshot version (default: offline-static).")
    p_resolve.add_argument(
        "--catalog-json",
        default=None,
        help='Inline JSON or path/@path to JSON mapping "schema.table" -> ["col1", ...].',
    )
    p_resolve.add_argument("--context-json", default=None, help="Optional JSON object with identifier settings.")
    p_resolve.add_argument("--profile", choices=["private", "public"], default="private", help="Execution safety profile.")
    p_resolve.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_openapi = sub.add_parser("openapi", help="Export the deterministic OpenAPI 3.1 contract JSON.")
    p_openapi.add_argument("--out", default=None, help="Optional file path to write OpenAPI JSON.")

    p_policy = sub.add_parser(
        "policy",
        help="Evaluate a trusted policy snapshot against SQL (policy-decision/v1; never executes SQL).",
    )
    policy_sub = p_policy.add_subparsers(dest="policy_command", required=True)
    p_eval = policy_sub.add_parser(
        "evaluate",
        help="Return ALLOW/DENY/NEED_CONTEXT with versioned reason codes.",
    )
    p_eval.add_argument("--dialect", default=None, help=f"SQL dialect ({', '.join(SUPPORTED_DIALECTS)})")
    policy_sql_group = p_eval.add_mutually_exclusive_group(required=False)
    policy_sql_group.add_argument("--sql", help='SQL text, or "-" to read from stdin.')
    policy_sql_group.add_argument("--file", help="Path to a local SQL file.")
    p_eval.add_argument(
        "--request-json",
        default=None,
        help='Inline JSON, path, @path, or "-" matching the policy evaluation request (untrusted data only).',
    )
    p_eval.add_argument("--default-schema", default=None, help="Default schema used for identity folding.")
    p_eval.add_argument("--dialect-context", help="Optional JSON object with identifier settings.")
    p_eval.add_argument(
        "--policy-json",
        required=True,
        help="Trusted policy snapshot JSON (inline, path, @path, or -) matching PolicySnapshot.",
    )
    p_eval.add_argument(
        "--principal-json",
        default=None,
        help="Trusted principal JSON from the authenticated session; omitted means NEED_CONTEXT.",
    )
    p_eval.add_argument(
        "--profile",
        choices=["private", "public"],
        default="private",
        help="Resource-bound profile only; policy evaluation is offline static analysis.",
    )
    p_eval.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_permit = sub.add_parser(
        "permit",
        help="Issue, verify or consume execution authorization (execution-permit/v1).",
    )
    permit_sub = p_permit.add_subparsers(dest="permit_command", required=True)

    p_permit_issue = permit_sub.add_parser(
        "issue",
        help="Issue a signed single-use permit only for an ALLOW over fresh trusted metadata.",
    )
    _add_receipt_request_arguments(p_permit_issue)
    p_permit_issue.add_argument(
        "--policy-json",
        required=True,
        help="Trusted policy snapshot JSON (inline, path, @path, or -) matching PolicySnapshot.",
    )
    p_permit_issue.add_argument(
        "--principal-json",
        required=True,
        help="Trusted principal JSON from the authenticated session matching TrustedPrincipal.",
    )
    p_permit_issue.add_argument(
        "--metadata-snapshot-json",
        required=True,
        help="Authoritative metadata-provider/v1 snapshot JSON (inline, path, @path, or -).",
    )
    p_permit_issue.add_argument("--tenant", required=True, help="Authorized tenant identity.")
    p_permit_issue.add_argument("--target", required=True, help="Authorized target identity.")
    p_permit_issue.add_argument(
        "--audience",
        action="append",
        required=True,
        help="Authorized executor audience (repeatable or comma-separated).",
    )
    p_permit_issue.add_argument(
        "--session-json",
        required=True,
        help='Execution session JSON matching PermitSession, e.g. {"sessionId":"...","mode":"read-only-transaction"}.',
    )
    p_permit_issue.add_argument(
        "--parameters-json",
        default=None,
        help="Optional typed parameter array JSON, e.g. [{\"name\":\"limit\",\"type\":\"integer\",\"value\":10}].",
    )
    p_permit_issue.add_argument(
        "--keys-json",
        required=True,
        help='Trusted permit key registry JSON {"keys":[{"keyId":"...","secret":"...","state":"active"}]}.',
    )
    p_permit_issue.add_argument("--key-id", required=True, help="Active key id used to sign the permit.")
    p_permit_issue.add_argument(
        "--ttl-seconds",
        type=int,
        default=60,
        help="Permit lifetime in seconds (default 60, maximum 300).",
    )
    p_permit_issue.add_argument("--profile", choices=["private", "public"], default="private", help="Resource-bound profile.")
    p_permit_issue.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_permit_verify = permit_sub.add_parser(
        "verify",
        help="Verify signature, bindings, currency and expiry offline (never consumes the nonce).",
    )
    p_permit_verify.add_argument(
        "--permit-json",
        required=True,
        help='Permit JSON (inline, path, @path, or "-") matching ExecutionPermit.',
    )
    _add_receipt_request_arguments(p_permit_verify)
    p_permit_verify.add_argument(
        "--parameters-json",
        default=None,
        help="Typed parameter array JSON bound by the permit (omit for no parameters).",
    )
    p_permit_verify.add_argument("--keys-json", required=True, help="Trusted permit key registry JSON.")
    p_permit_verify.add_argument("--audience", required=True, help="Trusted verifying executor audience.")
    p_permit_verify.add_argument("--tenant", required=True, help="Authorized tenant identity.")
    p_permit_verify.add_argument("--target", required=True, help="Authorized target identity.")
    p_permit_verify.add_argument(
        "--principal-json",
        required=True,
        help="Trusted principal JSON used as the verifier's current identity.",
    )
    p_permit_verify.add_argument(
        "--session-json",
        required=True,
        help="Executor's current execution session JSON matching PermitSession.",
    )
    p_permit_verify.add_argument(
        "--policy-json",
        required=True,
        help="Executor's current trusted policy snapshot JSON (currency check).",
    )
    p_permit_verify.add_argument(
        "--schema-json",
        required=True,
        help='Executor\'s current schema identity JSON {"version":"...","digest":"<64 hex>"}.',
    )
    p_permit_verify.add_argument(
        "--revoked-nonce",
        action="append",
        default=None,
        help="Revoked permit nonce (repeatable).",
    )
    p_permit_verify.add_argument("--profile", choices=["private", "public"], default="private", help="Resource-bound profile.")
    p_permit_verify.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_permit_consume = permit_sub.add_parser(
        "consume",
        help="Verify a permit and atomically consume its nonce (single use; no SQL execution).",
    )
    p_permit_consume.add_argument(
        "--permit-json",
        required=True,
        help='Permit JSON (inline, path, @path, or "-") matching ExecutionPermit.',
    )
    _add_receipt_request_arguments(p_permit_consume)
    p_permit_consume.add_argument(
        "--parameters-json",
        default=None,
        help="Typed parameter array JSON bound by the permit (omit for no parameters).",
    )
    p_permit_consume.add_argument("--keys-json", required=True, help="Trusted permit key registry JSON.")
    p_permit_consume.add_argument("--audience", required=True, help="Trusted verifying executor audience.")
    p_permit_consume.add_argument("--tenant", required=True, help="Authorized tenant identity.")
    p_permit_consume.add_argument("--target", required=True, help="Authorized target identity.")
    p_permit_consume.add_argument(
        "--principal-json",
        required=True,
        help="Trusted principal JSON used as the verifier's current identity.",
    )
    p_permit_consume.add_argument(
        "--session-json",
        required=True,
        help="Executor's current execution session JSON matching PermitSession.",
    )
    p_permit_consume.add_argument(
        "--policy-json",
        required=True,
        help="Executor's current trusted policy snapshot JSON (currency check).",
    )
    p_permit_consume.add_argument(
        "--schema-json",
        required=True,
        help='Executor\'s current schema identity JSON {"version":"...","digest":"<64 hex>"}.',
    )
    p_permit_consume.add_argument(
        "--nonce-store",
        required=True,
        help="Directory used for atomic cross-process nonce consumption.",
    )
    p_permit_consume.add_argument(
        "--revoked-nonce",
        action="append",
        default=None,
        help="Revoked permit nonce (repeatable).",
    )
    p_permit_consume.add_argument("--profile", choices=["private", "public"], default="private", help="Resource-bound profile.")
    p_permit_consume.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_receipt = sub.add_parser(
        "receipt",
        help="Issue, verify or replay signed decision evidence (decision-receipt/v1).",
    )
    receipt_sub = p_receipt.add_subparsers(dest="receipt_command", required=True)

    p_issue = receipt_sub.add_parser(
        "issue",
        help="Issue a signed receipt from authorized request/policy/principal inputs (never executes SQL).",
    )
    _add_receipt_request_arguments(p_issue)
    p_issue.add_argument(
        "--policy-json",
        required=True,
        help="Trusted policy snapshot JSON (inline, path, @path, or -) matching PolicySnapshot.",
    )
    p_issue.add_argument(
        "--principal-json",
        required=True,
        help="Trusted principal JSON from the authenticated session matching TrustedPrincipal.",
    )
    p_issue.add_argument("--tenant", required=True, help="Authorized tenant identity for the decision.")
    p_issue.add_argument("--target", required=True, help="Authorized target identity for the decision.")
    p_issue.add_argument(
        "--keys-json",
        required=True,
        help='Trusted key registry JSON {"keys":[{"keyId":"...","secret":"...","state":"active"}]}.',
    )
    p_issue.add_argument("--key-id", required=True, help="Key id from the registry used to sign this receipt.")
    p_issue.add_argument("--profile", choices=["private", "public"], default="private", help="Resource-bound profile.")
    p_issue.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_verify = receipt_sub.add_parser(
        "verify",
        help="Verify signature, deterministic digest and tenant binding of a receipt offline.",
    )
    p_verify.add_argument(
        "--receipt-json",
        required=True,
        help='Receipt JSON (inline, path, @path, or "-") matching DecisionReceipt.',
    )
    p_verify.add_argument("--tenant", required=True, help="Authorized tenant identity supplied by the verifier.")
    p_verify.add_argument(
        "--keys-json",
        required=True,
        help='Trusted key registry JSON {"keys":[{"keyId":"...","secret":"...","state":"retired"}]}.',
    )
    p_verify.add_argument("--profile", choices=["private", "public"], default="private", help="Resource-bound profile.")
    p_verify.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_replay = receipt_sub.add_parser(
        "replay",
        help="Replay a receipt from its authorized original request/policy/principal inputs.",
    )
    p_replay.add_argument(
        "--receipt-json",
        required=True,
        help='Receipt JSON (inline, path, @path, or "-") matching DecisionReceipt.',
    )
    _add_receipt_request_arguments(p_replay)
    p_replay.add_argument(
        "--policy-json",
        required=True,
        help="Authorized original policy snapshot JSON (inline, path, @path, or -).",
    )
    p_replay.add_argument(
        "--principal-json",
        required=True,
        help="Authorized original principal JSON (inline, path, @path, or -).",
    )
    p_replay.add_argument("--tenant", required=True, help="Authorized tenant identity for the replay.")
    p_replay.add_argument("--target", required=True, help="Authorized target identity for the replay.")
    p_replay.add_argument(
        "--keys-json",
        required=True,
        help='Trusted key registry JSON {"keys":[{"keyId":"...","secret":"...","state":"active"}]}.',
    )
    p_replay.add_argument("--profile", choices=["private", "public"], default="private", help="Resource-bound profile.")
    p_replay.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_mcp = sub.add_parser(
        "mcp",
        help="Read-only MCP tool surface over stdio (mcp-tools/v1; no SQL execution).",
    )
    mcp_sub = p_mcp.add_subparsers(dest="mcp_command", required=True)
    p_serve = mcp_sub.add_parser(
        "serve",
        help="Serve the versioned read-only MCP tools as newline-delimited JSON-RPC 2.0 over stdio.",
    )
    p_serve.add_argument(
        "--stdio",
        action="store_true",
        help="Use stdio transport (the only supported transport; authenticated remote transport is deferred).",
    )
    p_serve.add_argument("--tenant", default=None, help="Trusted tenant identity for this session.")
    p_serve.add_argument("--principal-id", default=None, help="Trusted principal identity for this session.")
    p_serve.add_argument(
        "--role",
        dest="roles",
        action="append",
        default=None,
        help="Trusted principal role (repeatable, or comma-separated).",
    )
    p_serve.add_argument(
        "--scopes",
        default="lineage:read",
        help='Comma-separated authorized scopes (default: "lineage:read"; empty string denies all tools).',
    )
    p_serve.add_argument("--quota", type=int, default=100, help="Maximum tool calls for the session (default: 100).")
    p_serve.add_argument(
        "--policy-json",
        default=None,
        help="Trusted policy snapshot JSON (inline, path, or @path; not -) matching PolicySnapshot.",
    )
    p_serve.add_argument(
        "--metadata-json",
        default=None,
        help="Trusted metadata CatalogPayload JSON (inline, path, or @path; not -); requires --tenant.",
    )
    p_serve.add_argument(
        "--receipt-keys-json",
        default=None,
        help='Trusted receipt key registry JSON (inline, path, or @path; not -) for receipt verification.',
    )
    p_serve.add_argument(
        "--permit-keys-json",
        default=None,
        help='Trusted permit key registry JSON (inline, path, or @path; not -) enabling permit issuance.',
    )
    p_serve.add_argument(
        "--permit-key-id",
        default=None,
        help="Active key id used to sign permits (required with --permit-keys-json).",
    )
    p_serve.add_argument(
        "--permit-audience",
        default=None,
        help="Authorized executor audience recorded in issued permits (requires --permit-keys-json).",
    )
    p_serve.add_argument(
        "--permit-ttl-seconds",
        type=int,
        default=60,
        help="Issued permit lifetime in seconds (default 60, maximum 300).",
    )
    p_serve.add_argument(
        "--max-request-bytes",
        type=int,
        default=None,
        help="Maximum JSON-RPC line size (default: the execution profile request bound).",
    )
    p_serve.add_argument("--profile", choices=["private", "public"], default="private", help="Resource-bound profile.")

    p_dbt = sub.add_parser(
        "dbt",
        help="Offline dbt artifact bundle lineage, diff, impact, and evidence verification (dbt-project-analysis/v1).",
    )
    dbt_sub = p_dbt.add_subparsers(dest="dbt_command", required=True)

    p_dbt_contract = dbt_sub.add_parser(
        "contract",
        help="Describe supported dbt artifact schema versions, dialects, and hard limits.",
    )
    p_dbt_contract.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_dbt_analyze = dbt_sub.add_parser(
        "analyze",
        help="Analyze a pinned offline dbt artifact bundle (never runs dbt, Jinja, network, or SQL).",
    )
    dbt_src = p_dbt_analyze.add_mutually_exclusive_group(required=False)
    dbt_src.add_argument("--bundle-dir", default=None, help="Local directory containing dbt artifacts.")
    dbt_src.add_argument("--bundle-archive", default=None, help="Local .zip/.tar/.tar.gz dbt artifact archive.")
    p_dbt_analyze.add_argument(
        "--request-json",
        default=None,
        help='Inline JSON, path, @path, or "-" matching DbtProjectAnalysisRequest.',
    )
    p_dbt_analyze.add_argument("--dialect", default=None, help=f"SQL dialect ({', '.join(SUPPORTED_DIALECTS)})")
    p_dbt_analyze.add_argument("--project-id", default=None, help="Expected dbt project identifier or name.")
    p_dbt_analyze.add_argument("--revision", default=None, help="Caller-supplied revision tag.")
    p_dbt_analyze.add_argument("--target-id", default=None, help="Expected dbt target name.")
    p_dbt_analyze.add_argument(
        "--target-mapping-json",
        default=None,
        help="Optional inline JSON or path/@path matching DbtTargetMapping.",
    )
    p_dbt_analyze.add_argument(
        "--artifact-paths-json",
        default=None,
        help="Optional inline JSON or path/@path mapping artifact types to safe relative paths.",
    )
    p_dbt_analyze.add_argument(
        "--completeness-declaration",
        choices=["unknown", "partial", "complete"],
        default="unknown",
        help="Caller completeness assertion for catalog.json.",
    )
    p_dbt_analyze.add_argument(
        "--max-catalog-age-seconds",
        type=int,
        default=3600,
        help="Maximum allowed age difference between manifest and catalog (default: 3600).",
    )
    p_dbt_analyze.add_argument(
        "--protected",
        action="store_true",
        help="Require complete, non-stale evidence before allowing protected decisions.",
    )
    p_dbt_analyze.add_argument(
        "--accept-stale-catalog",
        action="store_true",
        help="Explicitly accept stale or cross-invocation catalog provenance.",
    )
    p_dbt_analyze.add_argument(
        "--fail-on-inconclusive",
        action="store_true",
        help="Return exit code 2 when analysis status is INCONCLUSIVE.",
    )
    p_dbt_analyze.add_argument("--profile", choices=["private", "public"], default="private", help="Resource-bound profile.")
    p_dbt_analyze.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_dbt_diff = dbt_sub.add_parser(
        "diff",
        help="Compare two verified dbt-project-analysis/v1 snapshots.",
    )
    p_dbt_diff.add_argument("--base", required=True, help="Base snapshot JSON (path, @path, inline, or -).")
    p_dbt_diff.add_argument("--head", required=True, help="Head snapshot JSON (path, @path, inline, or -).")
    p_dbt_diff.add_argument(
        "--protected",
        action="store_true",
        help="Fail closed with BLOCK when evidence is incomplete, unknown, or truncated.",
    )
    p_dbt_diff.add_argument(
        "--fail-on-inconclusive",
        action="store_true",
        help="Return exit code 2 when diff status is INCONCLUSIVE.",
    )
    p_dbt_diff.add_argument("--profile", choices=["private", "public"], default="private", help="Resource-bound profile.")
    p_dbt_diff.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_dbt_impact = dbt_sub.add_parser(
        "impact",
        help="Compute bounded cycle-safe impact over a verified dbt-project-analysis/v1 snapshot.",
    )
    p_dbt_impact.add_argument("--snapshot", required=True, help="Snapshot JSON (path, @path, inline, or -).")
    p_dbt_impact.add_argument("--node-id", required=True, help="Target dbt unique_id to inspect.")
    p_dbt_impact.add_argument("--column", default=None, help="Optional column name for inferred column impact.")
    p_dbt_impact.add_argument(
        "--direction",
        choices=["forward", "backward", "both"],
        default="forward",
        help="Traversal direction (default: forward).",
    )
    p_dbt_impact.add_argument(
        "--fail-on-inconclusive",
        action="store_true",
        help="Return exit code 2 when impact status is INCONCLUSIVE.",
    )
    p_dbt_impact.add_argument("--profile", choices=["private", "public"], default="private", help="Resource-bound profile.")
    p_dbt_impact.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_dbt_verify = dbt_sub.add_parser(
        "verify",
        help="Re-verify snapshot digests and version bindings (never promotes version bumps to PASS).",
    )
    p_dbt_verify.add_argument("--snapshot", required=True, help="Snapshot JSON (path, @path, inline, or -).")
    p_dbt_verify.add_argument("--profile", choices=["private", "public"], default="private", help="Resource-bound profile.")
    p_dbt_verify.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_wf = sub.add_parser(
        "workflow",
        help="Offline cross-statement workflow impact, local policy gate, and evidence verification.",
    )
    wf_sub = p_wf.add_subparsers(dest="workflow_command", required=True)
    p_wf_impact = wf_sub.add_parser(
        "impact",
        help="Evaluate transitive base/head graph impact, local gate, and export workflow-evidence/v1.",
    )
    p_wf_impact.add_argument("--request-json", required=True, help="TransitiveImpactRequest JSON (path, @path, inline, or -).")
    p_wf_impact.add_argument("--out-evidence", default=None, help="Optional path to write WorkflowEvidenceBundle JSON.")
    p_wf_impact.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_wf_verify = wf_sub.add_parser(
        "verify-evidence",
        help="Verify and optionally replay a workflow-evidence/v1 bundle offline.",
    )
    p_wf_verify.add_argument("--bundle", required=True, help="WorkflowEvidenceBundle JSON (path, @path, inline, or -).")
    p_wf_verify.add_argument("--replay-request", default=None, help="Optional TransitiveImpactRequest JSON for replay.")
    p_wf_verify.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_sem = sub.add_parser(
        "semantic",
        help="Offline versioned semantic lineage extension over polyglot-sql (semantic-lineage-extension/v1).",
    )
    sem_sub = p_sem.add_subparsers(dest="semantic_command", required=True)
    p_sem_contract = sem_sub.add_parser("contract", help="Describe semantic-lineage-extension/v1 contract.")
    p_sem_contract.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")
    p_sem_analyze = sem_sub.add_parser("analyze", help="Analyze semantic lineage request offline.")
    p_sem_analyze.add_argument("--request-json", required=True, help="SemanticLineageRequest JSON (path, @path, inline, or -).")
    p_sem_analyze.add_argument("--profile", choices=["private", "public"], default="private", help="Resource-bound profile.")
    p_sem_analyze.add_argument("--fail-on-unknown", action="store_true", help="Return exit code 2 when status is UNKNOWN.")
    p_sem_analyze.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")
    p_sem_verify = sem_sub.add_parser("verify", help="Verify a semantic-lineage-extension/v1 artifact offline.")
    p_sem_verify.add_argument("--artifact", required=True, help="SemanticLineageArtifact JSON (path, @path, inline, or -).")
    p_sem_verify.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")
    p_robot = sub.add_parser(
        "robot-lineage",
        help="Optional read-only RobotDataOps artifact lineage projection and bounded impact queries (robot-artifact-lineage/v1).",
    )
    robot_sub = p_robot.add_subparsers(dest="robot_command", required=True)

    p_rval = robot_sub.add_parser(
        "validate",
        help="Validate schema version, authority, SHA-256 digest, and freshness of a RobotDataOps snapshot.",
    )
    p_rval.add_argument(
        "--enable-robot-adapter",
        action="store_true",
        default=False,
        help="Opt-in feature flag enabling the read-only robot artifact lineage adapter.",
    )
    p_rval.add_argument(
        "--snapshot-json",
        required=True,
        help='RobotDataOps GraphSnapshot JSON (inline, path, @path, or "-").',
    )
    p_rval.add_argument(
        "--as-of",
        default=None,
        help="Optional ISO-8601 UTC timestamp for deterministic freshness evaluation.",
    )
    p_rval.add_argument(
        "--expected-min-revision",
        type=int,
        default=None,
        help="Optional minimum watermark revision; older snapshots fail freshness as out_of_order.",
    )
    p_rval.add_argument("--profile", choices=["private", "public"], default="private", help="Resource-bound profile.")
    p_rval.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_rimp = robot_sub.add_parser(
        "impact",
        help="Run a bounded, scope-isolated ancestor/descendant impact query against a RobotDataOps snapshot.",
    )
    p_rimp.add_argument(
        "--enable-robot-adapter",
        action="store_true",
        default=False,
        help="Opt-in feature flag enabling the read-only robot artifact lineage adapter.",
    )
    p_rimp.add_argument(
        "--snapshot-json",
        default=None,
        help='RobotDataOps GraphSnapshot JSON (inline, path, @path, or "-").',
    )
    p_rimp.add_argument(
        "--external-source",
        action="store_true",
        default=False,
        help="Request external RobotDataOps registry (fail-closed BLOCKED when unavailable).",
    )
    p_rimp.add_argument(
        "--query-json",
        default=None,
        help='ImpactQuery JSON (inline, path, @path, or "-").',
    )
    p_rimp.add_argument("--root-ref", action="append", default=None, help="Root artifact node_id (repeatable).")
    p_rimp.add_argument(
        "--direction",
        choices=["ancestors", "descendants"],
        default="descendants",
        help="Traversal direction (default: descendants).",
    )
    p_rimp.add_argument("--project-id", default=None, help="Authorized caller project_id.")
    p_rimp.add_argument(
        "--rights-scope",
        action="append",
        default=None,
        help="Authorized rights scope (repeatable or comma-separated).",
    )
    p_rimp.add_argument(
        "--edge-allowlist",
        default=None,
        help="Optional comma-separated edge relation allowlist.",
    )
    p_rimp.add_argument(
        "--required-relation",
        action="append",
        default=None,
        help="Optional required relation that must be present (repeatable).",
    )
    p_rimp.add_argument("--max-hops", type=int, default=16, help="Maximum traversal hop depth.")
    p_rimp.add_argument("--max-nodes", type=int, default=1000, help="Maximum distinct nodes visited.")
    p_rimp.add_argument("--max-bytes", type=int, default=2 * 1024 * 1024, help="Maximum approximate output bytes.")
    p_rimp.add_argument("--max-time-ms", type=int, default=2000, help="Maximum traversal wall-clock milliseconds.")
    p_rimp.add_argument("--snapshot-id", default=None, help="Expected snapshot_id for snapshot consistency.")
    p_rimp.add_argument(
        "--expected-min-revision",
        type=int,
        default=None,
        help="Optional minimum watermark revision.",
    )
    p_rimp.add_argument("--as-of", default=None, help="Optional ISO-8601 UTC timestamp for freshness evaluation.")
    p_rimp.add_argument("--profile", choices=["private", "public"], default="private", help="Resource-bound profile.")
    p_rimp.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_omop = sub.add_parser(
        "omop",
        help="Offline OMOP CDM 5.4 lineage profile adapter over dbt and semantic-lineage-extension/v1 (omop-lineage-profile/v1).",
    )
    omop_sub = p_omop.add_subparsers(dest="omop_command", required=True)
    p_omop_contract = omop_sub.add_parser("contract", help="Describe omop-lineage-profile/v1 contract.")
    p_omop_contract.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")
    p_omop_analyze = omop_sub.add_parser("analyze", help="Analyze OMOP CDM 5.4 lineage profile offline.")
    p_omop_analyze.add_argument("--request-json", required=True, help="OmopLineageProfileRequest JSON (path, @path, inline, or -).")
    p_omop_analyze.add_argument("--profile", choices=["private", "public"], default="private", help="Resource-bound profile.")
    p_omop_analyze.add_argument("--fail-on-unknown", action="store_true", help="Return exit code 2 when status is UNKNOWN.")
    p_omop_analyze.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")
    p_omop_verify = omop_sub.add_parser("verify", help="Verify an omop-lineage-profile/v1 artifact offline.")
    p_omop_verify.add_argument("--artifact", required=True, help="OmopLineageProfileArtifact JSON (path, @path, inline, or -).")
    p_omop_verify.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_mimp = sub.add_parser(
        "mapping-impact",
        help="Offline MappingRelease and ModelRelease version impact analyzer (mapping-impact-analysis/v1).",
    )
    mimp_sub = p_mimp.add_subparsers(dest="mapping_impact_command", required=True)
    p_mimp_contract = mimp_sub.add_parser("contract", help="Describe mapping-impact-analysis/v1 contract.")
    p_mimp_contract.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")
    p_mimp_analyze = mimp_sub.add_parser("analyze", help="Analyze MappingRelease/ModelRelease impact offline.")
    p_mimp_analyze.add_argument("--request-json", required=True, help="MappingImpactRequest JSON (path, @path, inline, or -).")
    p_mimp_analyze.add_argument("--profile", choices=["private", "public"], default="private", help="Resource-bound profile.")
    p_mimp_analyze.add_argument("--fail-on-unknown", action="store_true", help="Return exit code 2 when status is UNKNOWN.")
    p_mimp_analyze.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")
    p_mimp_verify = mimp_sub.add_parser("verify", help="Verify a mapping-impact-analysis/v1 artifact offline.")
    p_mimp_verify.add_argument("--artifact", required=True, help="MappingImpactArtifact JSON (path, @path, inline, or -).")
    p_mimp_verify.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    return parser


def _add_receipt_request_arguments(parser: argparse.ArgumentParser) -> None:
    """Request flags shared by ``receipt issue`` and ``receipt replay`` (parse contract)."""
    parser.add_argument("--dialect", default=None, help=f"SQL dialect ({', '.join(SUPPORTED_DIALECTS)})")
    sql_group = parser.add_mutually_exclusive_group(required=False)
    sql_group.add_argument("--sql", help='SQL text, or "-" to read from stdin.')
    sql_group.add_argument("--file", help="Path to a local SQL file.")
    parser.add_argument(
        "--request-json",
        default=None,
        help='Inline JSON, path, @path, or "-" matching ParseColumnRequest.',
    )
    parser.add_argument("--default-schema", default=None, help="Default schema for unqualified tables.")
    parser.add_argument(
        "--catalog-schema",
        default=None,
        help='Inline JSON or path/@path to JSON mapping "schema.table" -> ["col1", ...].',
    )
    parser.add_argument("--dialect-context", help="Optional JSON object with identifier settings.")


def _build_parse_request(args: argparse.Namespace, limits: ExecutionLimits) -> ParseColumnRequest:
    if args.request_json is not None:
        if any(
            opt is not None
            for opt in (args.dialect, args.sql, args.file, args.default_schema, args.catalog_schema, args.dialect_context)
        ):
            raise ValueError("--request-json cannot be combined with individual request flags")
        payload = _load_request_json(args.request_json, limits.max_http_body_bytes)
        return ParseColumnRequest.model_validate(payload)

    if not args.dialect:
        raise ValueError("--dialect is required unless --request-json is provided")
    sql = _load_sql(args, limits.max_sql_bytes)
    catalog_schema = _load_catalog_schema(args.catalog_schema, limits.max_http_body_bytes)
    dialect_context = json.loads(args.dialect_context) if args.dialect_context else None
    return ParseColumnRequest(
        dialect=args.dialect,
        sql=sql,
        defaultSchema=args.default_schema,
        catalogSchema=catalog_schema,
        dialectContext=dialect_context,
    )


def _build_bind_request(args: argparse.Namespace, limits: ExecutionLimits) -> BindingReportRequest:
    if args.request_json is not None:
        if any(
            opt is not None
            for opt in (args.dialect, args.sql, args.file, args.default_schema, args.catalog_schema, args.dialect_context)
        ):
            raise ValueError("--request-json cannot be combined with individual request flags")
        payload = _load_request_json(args.request_json, limits.max_http_body_bytes)
        return BindingReportRequest.model_validate(payload)

    if not args.dialect:
        raise ValueError("--dialect is required unless --request-json is provided")
    sql = _load_sql(args, limits.max_sql_bytes)
    catalog_schema = _load_catalog_schema(args.catalog_schema, limits.max_http_body_bytes)
    dialect_context = json.loads(args.dialect_context) if args.dialect_context else None
    return BindingReportRequest(
        dialect=args.dialect,
        sql=sql,
        defaultSchema=args.default_schema,
        catalogSchema=catalog_schema,
        dialectContext=dialect_context,
    )


def _build_static_metadata_request(args: argparse.Namespace, limits: ExecutionLimits) -> StaticMetadataRequest:
    if args.request_json is not None:
        if any(
            opt is not None
            for opt in (args.tenant, args.target, args.version, args.catalog_json, args.context_json)
        ):
            raise ValueError("--request-json cannot be combined with individual request flags")
        payload = _load_request_json(args.request_json, limits.max_http_body_bytes)
        return StaticMetadataRequest.model_validate(payload)

    if not args.tenant or not args.target:
        raise ValueError("--tenant and --target are required unless --request-json is provided")
    catalog_schema = _load_catalog_schema(args.catalog_json, limits.max_http_body_bytes)
    dialect_context = json.loads(args.context_json) if args.context_json else None
    return StaticMetadataRequest(
        tenant=args.tenant,
        target=args.target,
        version=args.version or "offline-static",
        catalogSchema=catalog_schema,
        dialectContext=dialect_context,
    )


def _format_cli_input_error(err: Exception, profile: str) -> dict[str, Any]:
    if isinstance(err, json.JSONDecodeError):
        code = "INVALID_JSON"
        message = "invalid JSON request" if profile == "public" else str(err)
    elif isinstance(err, ValidationError):
        code = "VALIDATION_ERROR"
        message = "request validation failed" if profile == "public" else str(err)
    else:
        code = "INVALID_INPUT"
        message = "invalid parse input" if profile == "public" else str(err)
    return {"status": "ERROR", "code": code, "message": message}


def _format_policy_input_error(err: Exception) -> dict[str, Any]:
    """Policy input errors are always sanitized: a rejected request never echoes SQL."""
    if isinstance(err, json.JSONDecodeError):
        return {"status": "ERROR", "code": "INVALID_JSON", "message": "invalid JSON input"}
    if isinstance(err, ValidationError):
        return {"status": "ERROR", "code": "VALIDATION_ERROR", "message": "request validation failed"}
    return {"status": "ERROR", "code": "INVALID_INPUT", "message": "invalid policy evaluation input"}


def _build_policy_request(args: argparse.Namespace, limits: ExecutionLimits) -> PolicyEvaluationRequest:
    if args.request_json is not None:
        if any(opt is not None for opt in (args.dialect, args.sql, args.file, args.default_schema, args.dialect_context)):
            raise ValueError("--request-json cannot be combined with individual request flags")
        payload = _load_trusted_json(args.request_json, limits.max_http_body_bytes, "request")
        return PolicyEvaluationRequest.model_validate(payload)

    if not args.dialect:
        raise ValueError("--dialect is required unless --request-json is provided")
    sql = _load_sql(args, limits.max_sql_bytes)
    dialect_context = json.loads(args.dialect_context) if args.dialect_context else None
    return PolicyEvaluationRequest(
        dialect=args.dialect,
        sql=sql,
        defaultSchema=args.default_schema,
        dialectContext=dialect_context,
    )


def _load_trusted_inputs(
    args: argparse.Namespace,
) -> tuple[PolicySnapshot, TrustedPrincipal | None]:
    max_bytes = ExecutionLimits.for_profile("private").max_http_body_bytes
    snapshot = PolicySnapshot.model_validate(_load_trusted_json(args.policy_json, max_bytes, "policy"))
    principal = None
    if args.principal_json is not None:
        principal = TrustedPrincipal.model_validate(
            _load_trusted_json(args.principal_json, max_bytes, "principal")
        )
    return snapshot, principal


_POLICY_EXIT_CODES = {"ALLOW": 0, "DENY": 1, "NEED_CONTEXT": 2}


def _load_receipt_keys(args: argparse.Namespace, limits: ExecutionLimits) -> ReceiptKeyRegistry:
    payload = _load_trusted_json(args.keys_json, limits.max_http_body_bytes, "key registry")
    return ReceiptKeyRegistry.model_validate(payload)


def _load_receipt(raw: str, limits: ExecutionLimits) -> DecisionReceipt:
    payload = _load_trusted_json(raw, limits.max_http_body_bytes, "receipt")
    return DecisionReceipt.model_validate(payload)


def _format_receipt_input_error(err: Exception) -> dict[str, Any]:
    """Receipt input errors are always sanitized: rejected input never echoes key material."""
    if isinstance(err, json.JSONDecodeError):
        return {"status": "ERROR", "code": "INVALID_JSON", "message": "invalid JSON input"}
    if isinstance(err, ValidationError):
        return {"status": "ERROR", "code": "VALIDATION_ERROR", "message": "request validation failed"}
    if isinstance(err, ReceiptError):
        return {"status": "ERROR", "code": err.code, "message": err.message}
    return {"status": "ERROR", "code": "INVALID_INPUT", "message": "invalid receipt input"}


def _write_json(payload: Any, pretty: bool) -> None:
    indent = 2 if pretty else None
    sys.stdout.write(json.dumps(payload, indent=indent, sort_keys=True) + "\n")


_RECEIPT_VERIFY_EXIT_CODES = {"VERIFIED": 0, "REJECTED": 1}
_RECEIPT_REPLAY_EXIT_CODES = {"REPLAY_MATCH": 0, "REJECTED": 1, "NOT_REPLAYABLE": 2}


def _run_receipt_command(args: argparse.Namespace) -> int:
    """Dispatch ``receipt issue|verify|replay`` with sanitized diagnostics."""
    limits = ExecutionLimits.for_profile(args.profile)
    try:
        keys = _load_receipt_keys(args, limits)
        if args.receipt_command == "verify":
            receipt = _load_receipt(args.receipt_json, limits)
            verification = verify_decision_receipt(
                receipt, keys=keys, authorized_tenant=args.tenant
            )
            _write_json(verification.model_dump(mode="json"), args.pretty)
            return _RECEIPT_VERIFY_EXIT_CODES[verification.status]

        if args.receipt_command == "issue":
            request = _build_parse_request(args, limits)
            snapshot, principal = _load_trusted_inputs(args)
            if principal is None:
                raise ValueError("--principal-json is required for receipt issuance")
            receipt = issue_decision_receipt(
                request,
                snapshot,
                principal,
                tenant=args.tenant,
                target=args.target,
                keys=keys,
                key_id=args.key_id,
                limits=limits,
            )
            _write_json(receipt.model_dump(mode="json"), args.pretty)
            return 0

        if args.receipt_command == "replay":
            receipt = _load_receipt(args.receipt_json, limits)
            request = _build_parse_request(args, limits)
            snapshot, principal = _load_trusted_inputs(args)
            if principal is None:
                raise ValueError("--principal-json is required for receipt replay")
            replay = replay_decision_receipt(
                receipt,
                keys=keys,
                tenant=args.tenant,
                target=args.target,
                request=request,
                snapshot=snapshot,
                principal=principal,
                limits=limits,
            )
            _write_json(replay.model_dump(mode="json"), args.pretty)
            return _RECEIPT_REPLAY_EXIT_CODES[replay.status]
    except Exception as err:
        sys.stderr.write(json.dumps(_format_receipt_input_error(err), sort_keys=True) + "\n")
        return 1
    return 1


_PERMIT_VERIFY_EXIT_CODES = {"VERIFIED": 0, "REJECTED": 1}
_PERMIT_CONSUMPTION_EXIT_CODES = {"ACCEPTED": 0, "REJECTED": 1}


def _load_permit_keys(args: argparse.Namespace, limits: ExecutionLimits) -> PermitKeyRegistry:
    payload = _load_trusted_json(args.keys_json, limits.max_http_body_bytes, "permit key registry")
    return PermitKeyRegistry.model_validate(payload)


def _load_permit(raw: str, limits: ExecutionLimits) -> ExecutionPermit:
    payload = _load_trusted_json(raw, limits.max_http_body_bytes, "permit")
    return ExecutionPermit.model_validate(payload)


def _load_permit_metadata(raw: str, limits: ExecutionLimits) -> MetadataSnapshot:
    payload = _load_trusted_json(raw, limits.max_http_body_bytes, "metadata snapshot")
    return MetadataSnapshot.model_validate(payload)


def _load_permit_session(raw: str, limits: ExecutionLimits) -> PermitSession:
    payload = _load_trusted_json(raw, limits.max_http_body_bytes, "session")
    return PermitSession.model_validate(payload)


def _load_permit_schema(raw: str, limits: ExecutionLimits) -> PermitSchemaIdentity:
    payload = _load_trusted_json(raw, limits.max_http_body_bytes, "schema identity")
    return PermitSchemaIdentity.model_validate(payload)


def _load_permit_parameters(raw: str | None, limits: ExecutionLimits) -> list[PermitParameter]:
    if raw is None:
        return []
    text = _read_json_source(raw, limits.max_http_body_bytes)
    parsed = json.loads(text)
    if not isinstance(parsed, list):
        raise ValueError("parameters must be a JSON array")
    return [PermitParameter.model_validate(item) for item in parsed]


def _permit_audiences(args: argparse.Namespace) -> list[str]:
    raw = getattr(args, "audience", None)
    entries = raw if isinstance(raw, list) else ([raw] if raw else [])
    values: list[str] = []
    for entry in entries:
        for part in str(entry).split(","):
            stripped = part.strip()
            if stripped and stripped not in values:
                values.append(stripped)
    return values


def _format_permit_input_error(err: Exception) -> dict[str, Any]:
    """Permit input errors are always sanitized: rejected input never echoes SQL or keys."""
    if isinstance(err, json.JSONDecodeError):
        return {"status": "ERROR", "code": "INVALID_JSON", "message": "invalid JSON input"}
    if isinstance(err, ValidationError):
        return {"status": "ERROR", "code": "VALIDATION_ERROR", "message": "request validation failed"}
    if isinstance(err, PermitError):
        return {"status": "ERROR", "code": err.code, "message": err.message}
    return {"status": "ERROR", "code": "INVALID_INPUT", "message": "invalid permit input"}


def _run_permit_command(args: argparse.Namespace) -> int:
    """Dispatch ``permit issue|verify|consume``. Never executes SQL."""
    limits = ExecutionLimits.for_profile(args.profile)
    try:
        keys = _load_permit_keys(args, limits)
        if args.permit_command == "issue":
            request = _build_policy_request(args, limits)
            policy, principal = _load_trusted_inputs(args)
            if principal is None:
                raise ValueError("--principal-json is required for permit issuance")
            metadata = _load_permit_metadata(args.metadata_snapshot_json, limits)
            session = _load_permit_session(args.session_json, limits)
            permit = issue_execution_permit(
                request,
                tenant=args.tenant,
                target=args.target,
                principal=principal,
                policy=policy,
                metadata=metadata,
                session=session,
                audience=_permit_audiences(args),
                keys=keys,
                key_id=args.key_id,
                parameters=_load_permit_parameters(args.parameters_json, limits),
                ttl_seconds=args.ttl_seconds,
                limits=limits,
            )
            _write_json(permit.model_dump(mode="json"), args.pretty)
            return 0

        permit = _load_permit(args.permit_json, limits)
        policy = PolicySnapshot.model_validate(
            _load_trusted_json(args.policy_json, limits.max_http_body_bytes, "policy")
        )
        principal = TrustedPrincipal.model_validate(
            _load_trusted_json(args.principal_json, limits.max_http_body_bytes, "principal")
        )
        schema = _load_permit_schema(args.schema_json, limits)
        session = _load_permit_session(args.session_json, limits)
        parameters = _load_permit_parameters(args.parameters_json, limits)
        request = _build_policy_request(args, limits)
        common: dict[str, Any] = {
            "keys": keys,
            "audience": _permit_audiences(args)[0] if _permit_audiences(args) else "",
            "tenant": args.tenant,
            "principal": principal,
            "target": args.target,
            "sql": request.sql,
            "session": session,
            "policy": policy,
            "schema": schema,
            "parameters": parameters,
            "revoked_permits": args.revoked_nonce or [],
        }

        if args.permit_command == "verify":
            verification = verify_execution_permit(permit, **common)
            _write_json(verification.model_dump(mode="json"), args.pretty)
            return _PERMIT_VERIFY_EXIT_CODES[verification.status]

        consumption = consume_execution_permit(
            permit, nonce_store=FileNonceStore(args.nonce_store), **common
        )
        _write_json(consumption.model_dump(mode="json"), args.pretty)
        return _PERMIT_CONSUMPTION_EXIT_CODES[consumption.status]
    except Exception as err:
        sys.stderr.write(json.dumps(_format_permit_input_error(err), sort_keys=True) + "\n")
        return 1


def _run_mcp_command(args: argparse.Namespace) -> int:
    if not args.stdio:
        sys.stderr.write(
            json.dumps(
                {
                    "status": "ERROR",
                    "code": "TRANSPORT_UNSUPPORTED",
                    "message": "only --stdio is implemented; authenticated remote transport is deferred",
                },
                sort_keys=True,
            )
            + "\n"
        )
        return 1

    limits = ExecutionLimits.for_profile(args.profile)
    max_request_bytes = args.max_request_bytes or limits.max_http_body_bytes
    if args.quota < 0 or not 1 <= max_request_bytes <= limits.max_http_body_bytes:
        sys.stderr.write(
            json.dumps(
                {
                    "status": "ERROR",
                    "code": "INVALID_INPUT",
                    "message": "invalid MCP session configuration",
                },
                sort_keys=True,
            )
            + "\n"
        )
        return 1

    roles: list[str] = []
    for entry in args.roles or []:
        for part in entry.split(","):
            if part.strip() and part.strip() not in roles:
                roles.append(part.strip())
    scopes = tuple(part.strip() for part in (args.scopes or "").split(",") if part.strip())

    provider = None
    policy = None
    keys = None
    permit_keys = None
    metadata_scope = None
    try:
        if any(
            value == "-"
            for value in (
                args.policy_json,
                args.metadata_json,
                args.receipt_keys_json,
                args.permit_keys_json,
            )
        ):
            # stdin is the JSON-RPC transport; trusted configuration cannot share it.
            raise ValueError("trusted configuration cannot be read from stdin in stdio mode")
        if not 1 <= args.permit_ttl_seconds <= 300:
            raise ValueError("permit TTL is out of bounds")
        if args.permit_keys_json is not None:
            permit_keys = PermitKeyRegistry.model_validate(
                _load_trusted_json(args.permit_keys_json, limits.max_http_body_bytes, "permit key registry")
            )
            if not args.permit_audience or not args.permit_key_id:
                raise ValueError("permit audience and key id are required with permit keys")
        elif args.permit_audience is not None or args.permit_key_id is not None:
            raise ValueError("permit audience and key id require permit keys")
        if args.policy_json is not None:
            policy = PolicySnapshot.model_validate(
                _load_trusted_json(args.policy_json, limits.max_http_body_bytes, "policy")
            )
        if args.receipt_keys_json is not None:
            keys = ReceiptKeyRegistry.model_validate(
                _load_trusted_json(args.receipt_keys_json, limits.max_http_body_bytes, "key registry")
            )
        if args.metadata_json is not None:
            payload = CatalogPayload.model_validate(
                _load_trusted_json(args.metadata_json, limits.max_http_body_bytes, "metadata")
            )
            if not args.tenant or payload.tenant != args.tenant:
                raise ValueError("metadata context is not authorized for the trusted tenant")
            provider, metadata_scope = build_metadata_provider(payload, limits=limits)
    except Exception:
        # Never echo configuration content: it can contain tenant/table identifiers or keys.
        sys.stderr.write(
            json.dumps(
                {
                    "status": "ERROR",
                    "code": "INVALID_MCP_CONFIGURATION",
                    "message": "invalid MCP trusted configuration",
                },
                sort_keys=True,
            )
            + "\n"
        )
        return 1

    context = TrustedMcpContext(
        tenant=args.tenant,
        principal_id=args.principal_id,
        roles=tuple(roles),
        scopes=scopes,
        policy=policy,
        receipt_keys=keys,
        metadata_provider=provider,
        metadata_scope=metadata_scope,
        limits=limits,
        permit_keys=permit_keys,
        permit_key_id=args.permit_key_id,
        permit_audience=args.permit_audience,
        permit_ttl_seconds=args.permit_ttl_seconds,
    )
    try:
        return serve_stdio(
            context,
            limits=limits,
            quota=args.quota,
            max_request_bytes=max_request_bytes,
        )
    except BrokenPipeError:
        # The client closed the pipe; a normal stdio session end.
        return 0
    finally:
        if provider is not None:
            provider.close()


def _format_dbt_input_error(err: Exception) -> dict[str, Any]:
    """dbt adapter errors are always sanitized: never echo SQL, paths, emails, or identifiers."""
    if isinstance(err, DbtAdapterError):
        return {"status": "ERROR", "code": err.code, "message": err.message}
    if isinstance(err, json.JSONDecodeError):
        return {"status": "ERROR", "code": "INVALID_JSON", "message": "invalid JSON input"}
    if isinstance(err, ValidationError):
        return {"status": "ERROR", "code": "VALIDATION_ERROR", "message": "request validation failed"}
    return {"status": "ERROR", "code": "INVALID_REQUEST", "message": "invalid dbt adapter request"}


def _build_dbt_analyze_request(args: argparse.Namespace, limits: DbtBundleLimits) -> DbtProjectAnalysisRequest:
    if args.request_json is not None:
        if any(
            opt is not None
            for opt in (
                args.bundle_dir,
                args.bundle_archive,
                args.dialect,
                args.project_id,
                args.revision,
                args.target_id,
                args.target_mapping_json,
                args.artifact_paths_json,
            )
        ) or args.protected or args.accept_stale_catalog or args.completeness_declaration != "unknown" or args.max_catalog_age_seconds != 3600:
            raise ValueError("--request-json cannot be combined with individual request flags")
        payload = _load_request_json(args.request_json, limits.max_file_bytes)
        return DbtProjectAnalysisRequest.model_validate(payload)

    if not args.bundle_dir and not args.bundle_archive:
        raise ValueError("--bundle-dir or --bundle-archive is required unless --request-json is provided")
    if not args.dialect or not args.project_id or not args.revision or not args.target_id:
        raise ValueError("--dialect, --project-id, --revision, and --target-id are required unless --request-json is provided")

    target_mapping = None
    if args.target_mapping_json is not None:
        tm_payload = _load_trusted_json(args.target_mapping_json, limits.max_file_bytes, "target mapping")
        target_mapping = DbtTargetMapping.model_validate(tm_payload)

    artifact_paths = None
    if args.artifact_paths_json is not None:
        ap_payload = _load_trusted_json(args.artifact_paths_json, limits.max_file_bytes, "artifact paths")
        artifact_paths = ap_payload

    return DbtProjectAnalysisRequest(
        bundle_dir=args.bundle_dir,
        bundle_archive=args.bundle_archive,
        artifact_paths=artifact_paths,
        dialect=args.dialect,
        project_id=args.project_id,
        revision=args.revision,
        target_id=args.target_id,
        target_mapping=target_mapping,
        completeness_declaration=args.completeness_declaration,
        max_catalog_age_seconds=args.max_catalog_age_seconds,
        protected=args.protected,
        accept_stale_catalog=args.accept_stale_catalog,
    )


def _run_dbt_command(args: argparse.Namespace) -> int:
    """Dispatch ``dbt {contract,analyze,diff,impact,verify}`` offline with sanitized diagnostics."""
    if args.dbt_command == "contract":
        _write_json(describe_dbt_adapter_contract(), args.pretty)
        return 0

    limits = DbtBundleLimits.for_profile(args.profile)
    exec_limits = ExecutionLimits.for_profile(args.profile)
    try:
        if args.dbt_command == "analyze":
            request = _build_dbt_analyze_request(args, limits)
            snapshot = analyze_dbt_project(request, limits=limits, execution_limits=exec_limits)
            _write_json(snapshot.model_dump(mode="json", by_alias=True), args.pretty)
            if snapshot.status == "ERROR":
                return 1
            if snapshot.status == "INCONCLUSIVE" and args.fail_on_inconclusive:
                return 2
            return 0

        if args.dbt_command == "diff":
            base_payload = _load_request_json(args.base, limits.max_file_bytes)
            head_payload = _load_request_json(args.head, limits.max_file_bytes)
            diff_result = diff_dbt_snapshots(
                base_payload,
                head_payload,
                protected=args.protected,
                limits=limits,
            )
            _write_json(diff_result.model_dump(mode="json", by_alias=True), args.pretty)
            if diff_result.status == "ERROR":
                return 1
            if diff_result.protected_decision == "BLOCK" or (
                diff_result.status == "INCONCLUSIVE" and args.fail_on_inconclusive
            ):
                return 2
            return 0

        if args.dbt_command == "impact":
            snap_payload = _load_request_json(args.snapshot, limits.max_file_bytes)
            impact_result = impact_dbt_project(
                snap_payload,
                node_id=args.node_id,
                column=args.column,
                direction=args.direction,
                limits=limits,
            )
            _write_json(impact_result.model_dump(mode="json", by_alias=True), args.pretty)
            if impact_result.status == "ERROR":
                return 1
            if impact_result.status == "INCONCLUSIVE" and args.fail_on_inconclusive:
                return 2
            return 0

        if args.dbt_command == "verify":
            snap_payload = _load_request_json(args.snapshot, limits.max_file_bytes)
            verification = verify_dbt_evidence(snap_payload)
            _write_json(verification.model_dump(mode="json", by_alias=True), args.pretty)
            if verification.status == "VERIFIED":
                return 0
            if verification.status == "UNVERIFIABLE":
                return 2
            return 1
    except Exception as err:
        sys.stderr.write(json.dumps(_format_dbt_input_error(err), sort_keys=True) + "\n")
        return 1
    return 1


def _run_workflow_command(args: argparse.Namespace) -> int:
    from .workflow.evidence import (
        WorkflowEvidenceBundle,
        export_workflow_evidence,
        verify_workflow_evidence,
    )
    from .workflow.impact import TransitiveImpactRequest, evaluate_transitive_impact

    limits = ExecutionLimits.for_profile("private")
    indent = 2 if getattr(args, "pretty", False) else None
    if args.workflow_command == "impact":
        raw = _read_json_source(args.request_json, limits.max_http_body_bytes)
        req = TransitiveImpactRequest.model_validate_json(raw)
        impact = evaluate_transitive_impact(req)
        bundle = export_workflow_evidence(request=req, impact=impact)
        if args.out_evidence:
            with open(args.out_evidence, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(bundle.model_dump(mode="json"), indent=2, sort_keys=True) + "\n")
        payload = {"impact": impact.model_dump(mode="json"), "evidence": bundle.model_dump(mode="json")}
        sys.stdout.write(json.dumps(payload, indent=indent, sort_keys=True) + "\n")
        return 2 if impact.policyDecision == "BLOCK" else 0
    if args.workflow_command == "verify-evidence":
        raw_bundle = _read_json_source(args.bundle, limits.max_http_body_bytes)
        bundle = WorkflowEvidenceBundle.model_validate_json(raw_bundle)
        replay_req = None
        if args.replay_request:
            raw_req = _read_json_source(args.replay_request, limits.max_http_body_bytes)
            replay_req = TransitiveImpactRequest.model_validate_json(raw_req)
        ver = verify_workflow_evidence(bundle, replay_request=replay_req)
        sys.stdout.write(json.dumps(ver.model_dump(mode="json"), indent=indent, sort_keys=True) + "\n")
        return 0 if ver.verified else 1
    return 1


def _run_semantic_command(args: argparse.Namespace) -> int:
    from .semantic_lineage import (
        SemanticLineageError,
        SemanticLineageRequest,
        analyze_semantic_lineage,
        describe_semantic_lineage_contract,
        verify_semantic_lineage_artifact,
    )

    indent = 2 if getattr(args, "pretty", False) else None
    if args.semantic_command == "contract":
        sys.stdout.write(json.dumps(describe_semantic_lineage_contract(), indent=indent, sort_keys=True) + "\n")
        return 0
    limits = ExecutionLimits.for_profile(getattr(args, "profile", "private"))
    if args.semantic_command == "analyze":
        try:
            raw = _read_json_source(args.request_json, limits.max_http_body_bytes)
            req = SemanticLineageRequest.model_validate_json(raw)
            artifact = analyze_semantic_lineage(req, limits=limits)
        except SemanticLineageError as err:
            err_obj = {
                "error": {"code": err.code, "message": err.message},
                "preserved_release_ref": (
                    err.preserved_release_ref.model_dump(mode="json") if err.preserved_release_ref else None
                ),
            }
            sys.stderr.write(json.dumps(err_obj, sort_keys=True) + "\n")
            return 1
        except Exception:
            sys.stderr.write(
                json.dumps({"error": {"code": "SEMANTIC_INVALID_REQUEST", "message": "invalid semantic request"}}, sort_keys=True)
                + "\n"
            )
            return 1
        sys.stdout.write(json.dumps(artifact.model_dump(mode="json"), indent=indent, sort_keys=True) + "\n")
        if artifact.status == "UNKNOWN" and getattr(args, "fail_on_unknown", False):
            return 2
        return 0
    if args.semantic_command == "verify":
        try:
            raw = _read_json_source(args.artifact, limits.max_http_body_bytes)
            payload = json.loads(raw)
        except Exception:
            sys.stderr.write(
                json.dumps({"error": {"code": "SEMANTIC_INVALID_ARTIFACT", "message": "invalid artifact JSON"}}, sort_keys=True)
                + "\n"
            )
            return 1
        res = verify_semantic_lineage_artifact(payload)
        sys.stdout.write(json.dumps(res.model_dump(mode="json"), indent=indent, sort_keys=True) + "\n")
        return 0 if res.verified else 1
_ROBOT_EXIT_CODES: dict[str, int] = {
    "OK": 0,
    "PARTIAL": 2,
    "UNKNOWN": 2,
    "INCONCLUSIVE": 2,
    "BLOCKED": 1,
}


def _read_raw_source_bytes(raw: str, max_bytes: int) -> bytes:
    """Read bounded raw bytes from stdin, @path, path, or inline string."""
    read_cap = max_bytes + 1
    if raw == "-":
        buffer = getattr(sys.stdin, "buffer", None)
        if buffer is not None:
            return buffer.read(read_cap)
        return sys.stdin.read(read_cap).encode("utf-8")
    if raw.startswith("@"):
        with Path(raw[1:]).open("rb") as stream:
            return stream.read(read_cap)
    stripped = raw.lstrip()
    if stripped.startswith(("{", "[")):
        return raw.encode("utf-8")
    try:
        path = Path(raw)
        if path.is_file():
            with path.open("rb") as stream:
                return stream.read(read_cap)
    except OSError:
        pass
    return raw.encode("utf-8")


def _build_robot_impact_query(args: argparse.Namespace, limits: ExecutionLimits) -> ImpactQuery:
    if args.query_json is not None:
        payload = _load_trusted_json(args.query_json, limits.max_http_body_bytes, "robot impact query")
        return ImpactQuery.model_validate(payload)

    if not args.root_ref:
        raise ValueError("at least one --root-ref is required unless --query-json is provided")
    if not args.project_id:
        raise ValueError("--project-id is required unless --query-json is provided")

    rights_scopes: list[str] = []
    for entry in args.rights_scope or []:
        for part in entry.split(","):
            if part.strip() and part.strip() not in rights_scopes:
                rights_scopes.append(part.strip())

    allowlist: tuple[str, ...] | None = None
    if args.edge_allowlist:
        parsed_allow = tuple(part.strip() for part in args.edge_allowlist.split(",") if part.strip())
        if parsed_allow:
            allowlist = parsed_allow

    return ImpactQuery.model_validate(
        {
            "root_refs": list(args.root_ref),
            "direction": args.direction,
            "edge_allowlist": list(allowlist) if allowlist is not None else None,
            "required_relations": list(args.required_relation or ()),
            "max_hops": args.max_hops,
            "max_nodes": args.max_nodes,
            "max_bytes": args.max_bytes,
            "max_time_ms": args.max_time_ms,
            "snapshot_id": args.snapshot_id,
            "expected_min_revision": args.expected_min_revision,
            "authorized_project_id": args.project_id,
            "allowed_rights_scopes": rights_scopes,
            "as_of": args.as_of,
        }
    )


def _format_robot_input_error(err: Exception) -> dict[str, Any]:
    """Always sanitize robot-lineage CLI errors to avoid leaking foreign IDs or payloads."""
    if isinstance(err, json.JSONDecodeError):
        return {"status": "ERROR", "code": "INVALID_JSON", "message": "invalid JSON input"}
    if isinstance(err, ValidationError):
        return {"status": "ERROR", "code": "VALIDATION_ERROR", "message": "robot-lineage input validation failed"}
    return {"status": "ERROR", "code": "INVALID_INPUT", "message": "invalid robot-lineage CLI input"}


def _run_robot_lineage_command(args: argparse.Namespace) -> int:
    limits = ExecutionLimits.for_profile(args.profile)
    config = RobotArtifactLineageConfig(
        enable_robot_adapter=bool(args.enable_robot_adapter),
        external_source_available=False,
        max_input_bytes=limits.max_http_body_bytes,
    )
    adapter = RobotArtifactLineageAdapter(config=config)

    try:
        if args.robot_command == "validate":
            raw_bytes = _read_raw_source_bytes(args.snapshot_json, config.max_input_bytes)
            result = adapter.validate_snapshot(
                raw_bytes,
                as_of=args.as_of,
                expected_min_revision=args.expected_min_revision,
            )
            _write_json(result.model_dump(mode="json"), args.pretty)
            return _ROBOT_EXIT_CODES[result.status]

        if args.robot_command == "impact":
            query = _build_robot_impact_query(args, limits)
            if args.external_source or args.snapshot_json is None:
                result = adapter.query_external_impact(query)
            else:
                raw_bytes = _read_raw_source_bytes(args.snapshot_json, config.max_input_bytes)
                result = adapter.query_impact(raw_bytes, query)
            _write_json(result.model_dump(mode="json"), args.pretty)
            return _ROBOT_EXIT_CODES[result.status]
    except Exception as err:
        sys.stderr.write(json.dumps(_format_robot_input_error(err), sort_keys=True) + "\n")
        return 1

    return 1


def _run_omop_command(args: argparse.Namespace) -> int:
    from .omop_profile import (
        OmopLineageProfileRequest,
        OmopProfileError,
        analyze_omop_lineage_profile,
        describe_omop_profile_contract,
        verify_omop_lineage_artifact,
    )

    indent = 2 if getattr(args, "pretty", False) else None
    if args.omop_command == "contract":
        sys.stdout.write(json.dumps(describe_omop_profile_contract(), indent=indent, sort_keys=True) + "\n")
        return 0
    limits = ExecutionLimits.for_profile(getattr(args, "profile", "private"))
    if args.omop_command == "analyze":
        try:
            raw = _read_json_source(args.request_json, limits.max_http_body_bytes)
            req = OmopLineageProfileRequest.model_validate_json(raw)
            artifact = analyze_omop_lineage_profile(req, limits=limits)
        except OmopProfileError as err:
            err_obj = {
                "error": {"code": err.code, "message": err.message},
                "preserved_release_ref": (
                    err.preserved_release_ref.model_dump(mode="json") if err.preserved_release_ref else None
                ),
            }
            sys.stderr.write(json.dumps(err_obj, sort_keys=True) + "\n")
            return 1
        except Exception:
            sys.stderr.write(
                json.dumps({"error": {"code": "OMOP_INVALID_REQUEST", "message": "invalid OMOP profile request"}}, sort_keys=True)
                + "\n"
            )
            return 1
        sys.stdout.write(json.dumps(artifact.model_dump(mode="json"), indent=indent, sort_keys=True) + "\n")
        if artifact.status == "UNKNOWN" and getattr(args, "fail_on_unknown", False):
            return 2
        return 0
    if args.omop_command == "verify":
        try:
            raw = _read_json_source(args.artifact, limits.max_http_body_bytes)
            payload = json.loads(raw)
        except Exception:
            sys.stderr.write(
                json.dumps({"error": {"code": "OMOP_INVALID_ARTIFACT", "message": "invalid OMOP artifact JSON"}}, sort_keys=True)
                + "\n"
            )
            return 1
        res = verify_omop_lineage_artifact(payload)
        sys.stdout.write(json.dumps(res.model_dump(mode="json"), indent=indent, sort_keys=True) + "\n")
        return 0 if res.verified else 1
    return 1


def _run_mapping_impact_command(args: argparse.Namespace) -> int:
    from .mapping_impact import (
        MappingImpactError,
        MappingImpactRequest,
        analyze_mapping_impact,
        describe_mapping_impact_contract,
        verify_mapping_impact_artifact,
    )

    indent = 2 if getattr(args, "pretty", False) else None
    if args.mapping_impact_command == "contract":
        sys.stdout.write(json.dumps(describe_mapping_impact_contract(), indent=indent, sort_keys=True) + "\n")
        return 0
    limits = ExecutionLimits.for_profile(getattr(args, "profile", "private"))
    if args.mapping_impact_command == "analyze":
        try:
            raw = _read_json_source(args.request_json, limits.max_http_body_bytes)
            req = MappingImpactRequest.model_validate_json(raw)
            artifact = analyze_mapping_impact(req)
        except MappingImpactError as err:
            err_obj = {
                "error": {"code": err.code, "message": err.message},
                "preserved_release_ref": (
                    err.preserved_release_ref.model_dump(mode="json") if err.preserved_release_ref else None
                ),
            }
            sys.stderr.write(json.dumps(err_obj, sort_keys=True) + "\n")
            return 1
        except Exception:
            sys.stderr.write(
                json.dumps({"error": {"code": "MAPPING_IMPACT_INVALID_REQUEST", "message": "invalid mapping impact request"}}, sort_keys=True)
                + "\n"
            )
            return 1
        sys.stdout.write(json.dumps(artifact.model_dump(mode="json"), indent=indent, sort_keys=True) + "\n")
        if artifact.status == "UNKNOWN" and getattr(args, "fail_on_unknown", False):
            return 2
        return 0
    if args.mapping_impact_command == "verify":
        try:
            raw = _read_json_source(args.artifact, limits.max_http_body_bytes)
            payload = json.loads(raw)
        except Exception:
            sys.stderr.write(
                json.dumps({"error": {"code": "MAPPING_IMPACT_INVALID_ARTIFACT", "message": "invalid mapping impact JSON"}}, sort_keys=True)
                + "\n"
            )
            return 1
        res = verify_mapping_impact_artifact(payload)
        sys.stdout.write(json.dumps(res.model_dump(mode="json"), indent=indent, sort_keys=True) + "\n")
        return 0 if res.verified else 1
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "dialects":
        print(json.dumps(build_dialects_response().model_dump(), indent=2, sort_keys=True))
        return 0

    if args.command == "contract":
        print(json.dumps(build_contract_metadata().model_dump(), indent=2, sort_keys=True))
        return 0

    if args.command == "openapi":
        schema = create_app(ExecutionLimits.for_profile("private")).openapi()
        schema["info"]["x-contract-version"] = CONTRACT_VERSION
        rendered = json.dumps(schema, indent=2, sort_keys=True) + "\n"
        if args.out:
            Path(args.out).write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 0

    if args.command == "policy":
        if args.policy_command != "evaluate":
            return 1
        limits = ExecutionLimits.for_profile(args.profile)
        try:
            request = _build_policy_request(args, limits)
            snapshot, principal = _load_trusted_inputs(args)
        except Exception as err:
            sys.stderr.write(json.dumps(_format_policy_input_error(err), sort_keys=True) + "\n")
            return 1

        report = evaluate_policy(request, snapshot, principal=principal, limits=limits)
        indent = 2 if args.pretty else None
        sys.stdout.write(json.dumps(report.model_dump(), indent=indent, sort_keys=True) + "\n")
        return _POLICY_EXIT_CODES[report.decision]

    if args.command == "receipt":
        return _run_receipt_command(args)

    if args.command == "permit":
        return _run_permit_command(args)

    if args.command == "mcp":
        return _run_mcp_command(args)

    if args.command == "dbt":
        return _run_dbt_command(args)

    if args.command == "workflow":
        return _run_workflow_command(args)

    if args.command == "semantic":
        return _run_semantic_command(args)
    if args.command == "robot-lineage":
        return _run_robot_lineage_command(args)

    if args.command == "omop":
        return _run_omop_command(args)

    if args.command == "mapping-impact":
        return _run_mapping_impact_command(args)

    if args.command == "bind":
        limits = ExecutionLimits.for_profile(args.profile)
        try:
            request = _build_bind_request(args, limits)
        except Exception as err:
            err_payload = _format_cli_input_error(err, args.profile)
            sys.stderr.write(json.dumps(err_payload, sort_keys=True) + "\n")
            return 1

        report = build_binding_report(request, limits=limits)
        indent = 2 if args.pretty else None
        sys.stdout.write(json.dumps(report.model_dump(), indent=indent, sort_keys=True) + "\n")
        return 1 if report.status == "ERROR" else 0

    if args.command == "metadata":
        limits = ExecutionLimits.for_profile(args.profile)
        try:
            request = _build_static_metadata_request(args, limits)
        except Exception as err:
            err_payload = _format_cli_input_error(err, args.profile)
            sys.stderr.write(json.dumps(err_payload, sort_keys=True) + "\n")
            return 1

        resolution = resolve_static_metadata(request, limits=limits)
        indent = 2 if args.pretty else None
        sys.stdout.write(json.dumps(resolution.model_dump(mode="json"), indent=indent, sort_keys=True) + "\n")
        return 0

    if args.command == "parse":
        limits = ExecutionLimits.for_profile(args.profile)
        try:
            request = _build_parse_request(args, limits)
        except Exception as err:
            err_payload = _format_cli_input_error(err, args.profile)
            sys.stderr.write(json.dumps(err_payload, sort_keys=True) + "\n")
            return 1

        response = execute_parse(request, limits=limits)
        indent = 2 if args.pretty else None
        sys.stdout.write(json.dumps(response.model_dump(), indent=indent, sort_keys=True) + "\n")
        if response.status == "ERROR":
            return 1
        if response.status == "INCONCLUSIVE" and args.fail_on_inconclusive:
            return 2
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
