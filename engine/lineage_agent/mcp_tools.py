"""Versioned, read-only MCP tool contract (``mcp-tools/v1``).

This module is the *semantic* half of the MCP adapter: typed tool schemas and
handlers that reuse the accepted engines instead of re-implementing them.

Design constraints (constitution C1-C10 and the M7 guardrail change graph):

* Read-only and advisory. No SQL execution, no second parser, no database, no
  network. Lineage goes through :func:`lineage_agent.worker.execute_parse`,
  binding through :func:`lineage_agent.grounding.build_binding_report`,
  authorization through :func:`lineage_agent.policy.evaluate_policy`, receipts
  through :func:`lineage_agent.receipt.verify_decision_receipt`, and sensitivity
  through :func:`lineage_agent.metadata.MetadataProvider`.
* Every tool returns a structured ``action``. ``HALT_AND_ASK`` is returned when
  evidence is missing, inconclusive, denied, or explicitly unknown; a missing
  label is reported as ``UNKNOWN`` rather than guessed.
* The tenant is *trusted adapter context*. A tenant value inside tool arguments
  is only a claim: it must equal the trusted tenant or the call is rejected
  before any engine runs. Tenant identity is never inferred from tool input.
* ``request_execution_permit`` routes through the fail-closed
  ``execution-permit/v1`` gateway when the host configures permit keys, a signing key,
  audience, trusted policy/principal and an authoritative metadata provider. Without
  that configuration it returns the legacy fail-closed stub. The MCP surface never
  executes SQL and never claims enforcement; an external executor must verify and
  consume any issued permit.
* Diagnostics, error messages and reason codes are fixed/sanitized strings. No
  SQL text, catalog identifier or tenant value is echoed into them.
* The prior names ``analyze_sql`` / ``trace_column`` / ``assess_change`` are
  aliases dispatched to the same handlers; no engine is duplicated.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError

from .dbt_adapter import (
    DBT_ANALYSIS_CONTRACT_VERSION,
    DbtAdapterError,
    DbtBundleLimits,
    DbtProjectAnalysisRequest,
    DbtTargetMapping,
    analyze_dbt_project,
    diff_dbt_snapshots,
    impact_dbt_project,
)
from .dialects import normalize_dialect, to_sqlglot_dialect
from .grounding import BindingReportRequest, build_binding_report
from .limits import ExecutionLimits
from .metadata import (
    METADATA_PROVIDER_VERSION,
    MetadataProvider,
    MetadataRequest,
    MetadataScope,
    STATIC_SNAPSHOT_VERSION,
    SensitivityLabel,
)
from .models import CatalogSchema, DialectContext, ParseColumnRequest
from .permit import (
    PERMIT_CONTRACT_VERSION,
    PERMIT_ENFORCEMENT_BOUNDARY,
    ExecutionPermit,
    PermitError,
    PermitKeyRegistry,
    PermitParameter,
    PermitSession,
    issue_execution_permit,
)
from .policy import (
    PolicyDecisionReport,
    PolicyEvaluationRequest,
    PolicySnapshot,
    TrustedPrincipal,
    evaluate_policy,
)
from .receipt import (
    DecisionReceipt,
    ReceiptError,
    ReceiptKeyRegistry,
    verify_decision_receipt,
)
from .semantic_lineage import (
    SEMANTIC_LINEAGE_CONTRACT_VERSION,
    SemanticLineageError,
    SemanticLineageRequest,
    analyze_semantic_lineage,
)
from .omop_profile import (
    OMOP_PROFILE_CONTRACT_VERSION,
    OmopLineageProfileRequest,
    OmopProfileError,
    analyze_omop_lineage_profile,
)
from .mapping_impact import (
    MAPPING_IMPACT_CONTRACT_VERSION,
    MappingImpactError,
    MappingImpactRequest,
    analyze_mapping_impact,
)
from .worker import ConcurrencyLimitError, execute_parse
from .workflow.evidence import (
    WorkflowEvidenceBundle,
    export_workflow_evidence,
    verify_workflow_evidence,
)
from .workflow.graph import GraphSnapshot
from .workflow.impact import (
    ChangeImpactRequest,
    TransitiveImpactRequest,
    decide_policy,
    evaluate_transitive_impact,
)

MCP_PROTOCOL_VERSION = "2024-11-05"
MCP_TOOLS_CONTRACT_VERSION = "mcp-tools/v1"
MCP_PERMIT_CONTRACT_VERSION = "execution-permit/stub-v1"
MCP_SERVER_NAME = "lineagekit-mcp"

# JSON-RPC 2.0 error codes owned by this adapter. The standard range is used where it
# applies; implementation-defined server errors live in -32001..-32099. MCP uses -32800
# for request cancellation.
RPC_PARSE_ERROR = -32700
RPC_INVALID_REQUEST = -32600
RPC_METHOD_NOT_FOUND = -32601
RPC_INVALID_PARAMS = -32602
RPC_INTERNAL_ERROR = -32603
RPC_REQUEST_CANCELLED = -32800
RPC_REQUEST_TOO_LARGE = -32001
RPC_QUOTA_EXCEEDED = -32002
RPC_UNAUTHORIZED = -32003
RPC_TENANT_SCOPE_VIOLATION = -32004
RPC_CAPACITY_EXHAUSTED = -32005

RPC_ERROR_CODES: dict[str, int] = {
    "PARSE_ERROR": RPC_PARSE_ERROR,
    "INVALID_REQUEST": RPC_INVALID_REQUEST,
    "METHOD_NOT_FOUND": RPC_METHOD_NOT_FOUND,
    "INVALID_PARAMS": RPC_INVALID_PARAMS,
    "INTERNAL_ERROR": RPC_INTERNAL_ERROR,
    "CANCELLED": RPC_REQUEST_CANCELLED,
    "REQUEST_TOO_LARGE": RPC_REQUEST_TOO_LARGE,
    "QUOTA_EXCEEDED": RPC_QUOTA_EXCEEDED,
    "UNAUTHORIZED": RPC_UNAUTHORIZED,
    "TENANT_SCOPE_VIOLATION": RPC_TENANT_SCOPE_VIOLATION,
    "CAPACITY_EXHAUSTED": RPC_CAPACITY_EXHAUSTED,
}

ToolAction = Literal["CONTINUE", "HALT_AND_ASK"]
ToolStatus = Literal[
    "OK",
    "INCONCLUSIVE",
    "ERROR",
    "UNKNOWN",
    "NEED_CONTEXT",
    "ALLOW",
    "DENY",
    "PASS",
    "BLOCK",
    "VERIFIED",
    "REJECTED",
]

_SCOPE_READ = "lineage:read"
_MAX_REASON_CODES = 32

# Versioned, sanitized tool-error codes. Messages are static; a rejected call never
# echoes SQL, identifiers, tenant values or key material.
TOOL_ERROR_CODES: dict[str, str] = {
    "INVALID_ARGUMENTS": "tool arguments failed validation",
    "UNKNOWN_TOOL": "tool name is not part of the versioned read-only surface",
    "UNAUTHORIZED": "the caller is not authorized for this tool surface",
    "TENANT_NOT_TRUSTED": "tenant identity must be supplied by the trusted adapter, not tool arguments",
    "TENANT_SCOPE_VIOLATION": "requested tenant does not match the trusted tenant scope",
    "CAPACITY_EXHAUSTED": "tool execution capacity is exhausted",
    "INTERNAL_ERROR": "tool execution failed",
    "RESULT_TOO_LARGE": "tool result exceeds the configured response bound",
}

# Treat agent-style execution instructions inside SQL text as data, never as intent.
_UNTRUSTED_MARKERS = (
    "execute sql",
    "run this query",
    "drop table",
    ";-- agent:",
    "<tool call>",
)


def untrusted_instruction_note(sql: str | None) -> str | None:
    """Return a static security note when SQL text looks like an agent instruction.

    This is detection only: the SQL is still analyzed as data and never executed.
    """
    if not sql:
        return None
    lowered = sql.lower()
    for marker in _UNTRUSTED_MARKERS:
        if marker in lowered:
            return "UNTRUSTED_INSTRUCTION_TREATED_AS_DATA"
    return None


class McpToolError(Exception):
    """Typed tool failure with a stable code and a sanitized message.

    ``rpc_code`` moves the failure to a JSON-RPC error envelope; otherwise the
    failure is reported as an ``isError`` tool result.
    """

    def __init__(self, code: str, *, rpc_code: int | None = None) -> None:
        if code not in TOOL_ERROR_CODES:
            raise ValueError("unsupported MCP tool error code")
        super().__init__(TOOL_ERROR_CODES[code])
        self.code = code
        self.message = TOOL_ERROR_CODES[code]
        self.rpc_code = rpc_code


@dataclass(frozen=True)
class TrustedMcpContext:
    """Trusted adapter context.

    Every field is configured by the host/adapter (CLI flags or an embedding
    application). None of it is read from tool arguments.
    """

    tenant: str | None = None
    principal_id: str | None = None
    roles: tuple[str, ...] = ()
    scopes: tuple[str, ...] = (_SCOPE_READ,)
    policy: PolicySnapshot | None = None
    receipt_keys: ReceiptKeyRegistry | None = None
    metadata_provider: MetadataProvider | None = None
    metadata_scope: MetadataScope | None = None
    permit_keys: PermitKeyRegistry | None = None
    permit_key_id: str | None = None
    permit_audience: str | None = None
    permit_ttl_seconds: int = 60
    limits: ExecutionLimits = field(default_factory=lambda: ExecutionLimits.for_profile("private"))

    def principal(self) -> TrustedPrincipal | None:
        if self.principal_id is None:
            return None
        return TrustedPrincipal(
            principalId=self.principal_id,
            tenantId=self.tenant,
            roles=list(self.roles),
        )


# --------------------------------------------------------------------------------------
# Tool argument models (extra fields are rejected: no trust claims in arguments)
# --------------------------------------------------------------------------------------


class _StrictArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LineageArgs(_StrictArgs):
    dialect: str = Field(min_length=1, max_length=64)
    sql: str = Field(min_length=1, max_length=2_000_000)
    defaultSchema: str | None = Field(default=None, max_length=512)
    catalogSchema: CatalogSchema | None = None
    dialectContext: DialectContext | None = None


class TraceArgs(LineageArgs):
    targetColumn: str = Field(min_length=1, max_length=512)
    targetTable: str | None = Field(default=None, max_length=512)


class BindingArgs(LineageArgs):
    pass


class SecurityArgs(_StrictArgs):
    dialect: str = Field(min_length=1, max_length=64)
    sql: str = Field(min_length=1, max_length=2_000_000)
    defaultSchema: str | None = Field(default=None, max_length=512)
    dialectContext: DialectContext | None = None


class ImpactArgs(ChangeImpactRequest):
    model_config = ConfigDict(extra="forbid")


class SensitivityArgs(LineageArgs):
    target: str | None = Field(default=None, max_length=256)
    version: str | None = Field(default=None, max_length=256)


class ReceiptVerifyArgs(_StrictArgs):
    receipt: dict[str, Any]


class PermitArgs(_StrictArgs):
    dialect: str | None = Field(default=None, max_length=64)
    sql: str | None = Field(default=None, max_length=2_000_000)
    target: str | None = Field(default=None, max_length=256)
    intent: str | None = Field(default=None, max_length=64)
    parameters: list[dict[str, Any]] = Field(default_factory=list, max_length=64)
    sessionId: str | None = Field(default=None, max_length=128)
    sessionMode: Literal["single-statement", "read-only-transaction"] | None = None


class AnalyzeDbtProjectArgs(_StrictArgs):
    project_id: str = Field(min_length=1, max_length=256)
    revision: str = Field(min_length=1, max_length=256)
    target_id: str = Field(min_length=1, max_length=256)
    dialect: str = Field(min_length=1, max_length=64)
    bundle_dir: str | None = None
    bundle_archive: str | None = None
    artifacts: dict[str, str | bytes] | None = None
    artifact_paths: dict[str, str] | None = None
    target_mapping: DbtTargetMapping | None = None
    completeness_declaration: Literal["complete", "partial", "unknown"] = "unknown"
    protected: bool = False
    accept_stale_catalog: bool = False
    max_catalog_age_seconds: int = Field(default=3600, ge=0, le=31_536_000)


class DiffDbtSnapshotsArgs(_StrictArgs):
    base_snapshot: dict[str, Any]
    head_snapshot: dict[str, Any]
    protected: bool = False


class WorkflowImpactArgs(_StrictArgs):
    baseGraph: GraphSnapshot
    headGraph: GraphSnapshot
    protected: bool = False
    policyVersion: str = "impact-policy/v1"
    evidenceComplete: bool = True
    unsupportedSyntax: list[str] = Field(default_factory=list)
    maxDepth: int = Field(default=8, ge=1, le=64)
    maxPaths: int = Field(default=256, ge=1, le=4096)


class WorkflowEvidenceVerifyArgs(_StrictArgs):
    bundle: WorkflowEvidenceBundle
    baseGraph: GraphSnapshot | None = None
    headGraph: GraphSnapshot | None = None
    replayRequest: TransitiveImpactRequest | None = None


class ImpactDbtProjectArgs(_StrictArgs):
    snapshot: dict[str, Any]
    node_id: str = Field(min_length=1, max_length=512)
    column: str | None = Field(default=None, max_length=512)
    direction: Literal["forward", "backward", "both"] = "forward"


class AnalyzeSemanticLineageArgs(_StrictArgs):
    request: dict[str, Any]


class AnalyzeOmopProfileArgs(_StrictArgs):
    request: dict[str, Any]


class AnalyzeMappingImpactArgs(_StrictArgs):
    request: dict[str, Any]


# --------------------------------------------------------------------------------------
# Versioned tool schemas
# --------------------------------------------------------------------------------------

_READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

_SQL_PROPERTY = {
    "type": "string",
    "minLength": 1,
    "maxLength": 2_000_000,
    "description": "SQL analyzed statically. Never executed, never sent anywhere.",
}
_DIALECT_PROPERTY = {
    "type": "string",
    "description": "SQL dialect name; unsupported names report INCONCLUSIVE instead of guessing.",
}
_BASE_PROPERTIES: dict[str, Any] = {
    "dialect": _DIALECT_PROPERTY,
    "sql": _SQL_PROPERTY,
    "defaultSchema": {"type": ["string", "null"], "maxLength": 512},
    "catalogSchema": {
        "type": ["object", "null"],
        "description": (
            'Caller-supplied catalog context: {"schema.table": ["col", ...]} or '
            '{"schema.table": {"columns": [...], "complete": true}}.'
        ),
    },
    "dialectContext": {"type": ["object", "null"]},
}


def _schema(
    properties: dict[str, Any],
    required: list[str],
    *,
    description: str,
) -> dict[str, Any]:
    return {
        "type": "object",
        "description": description,
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


_TOOL_SPECS: tuple[dict[str, Any], ...] = (
    {
        "name": "resolve_sql_lineage",
        "description": (
            "Deterministic read-only column lineage (parse + bind + graph extraction). "
            "Returns HALT_AND_ASK when the graph is inconclusive or unavailable. "
            "Never executes SQL."
        ),
        "inputSchema": _schema(
            _BASE_PROPERTIES,
            ["dialect", "sql"],
            description="Static column lineage request. Advisory only.",
        ),
    },
    {
        "name": "inspect_column_provenance",
        "description": (
            "Inspect the recorded lineage edges that produce one target column. "
            "Returns HALT_AND_ASK when the column or its evidence cannot be established."
        ),
        "inputSchema": _schema(
            {
                **_BASE_PROPERTIES,
                "targetColumn": {"type": "string", "minLength": 1, "maxLength": 512},
                "targetTable": {"type": ["string", "null"], "maxLength": 512},
            },
            ["dialect", "sql", "targetColumn"],
            description="Column provenance lookup over one static analysis request.",
        ),
    },
    {
        "name": "check_schema_binding",
        "description": (
            "Versioned binding-report/v1: which table/column each SQL reference binds to, "
            "and on what catalog evidence. Never invents a binding; missing catalog is INCONCLUSIVE."
        ),
        "inputSchema": _schema(
            _BASE_PROPERTIES,
            ["dialect", "sql"],
            description="Static schema binding report request.",
        ),
    },
    {
        "name": "validate_sql_security",
        "description": (
            "policy-decision/v1 authorization decision from the host-configured trusted "
            "policy snapshot and principal. Fail-closed: no trusted policy means NEED_CONTEXT."
        ),
        "inputSchema": _schema(
            {
                "dialect": _DIALECT_PROPERTY,
                "sql": _SQL_PROPERTY,
                "defaultSchema": {"type": ["string", "null"], "maxLength": 512},
                "dialectContext": {"type": ["object", "null"]},
            },
            ["dialect", "sql"],
            description="Static authorization request. Never executes SQL.",
        ),
    },
    {
        "name": "analyze_sql_impact",
        "description": (
            "Revision-bound lineage graph diff with a separate analysis status and policy "
            "decision. Missing evidence or unknowns fail closed for protected changes."
        ),
        "inputSchema": _schema(
            {
                "baseRevision": {"type": "string", "minLength": 1},
                "headRevision": {"type": "string", "minLength": 1},
                "baseEdges": {"type": "array"},
                "headEdges": {"type": "array"},
                "protected": {"type": "boolean"},
                "evidenceComplete": {"type": "boolean"},
                "unknowns": {"type": "array", "items": {"type": "string"}},
                "policyVersion": {"type": "string"},
            },
            ["baseRevision", "headRevision"],
            description="Static graph diff request; no SQL is parsed or executed.",
        ),
    },
    {
        "name": "check_sensitive_lineage",
        "description": (
            "Look up trusted sensitivity labels for the source columns of a lineage graph. "
            "Returns UNKNOWN (never a guess) when labels are absent or metadata is not "
            "authoritative. Propagation to target columns is NOT evaluated in this version."
        ),
        "inputSchema": _schema(
            {
                **_BASE_PROPERTIES,
                "target": {"type": ["string", "null"], "maxLength": 256},
                "version": {"type": ["string", "null"], "maxLength": 256},
            },
            ["dialect", "sql"],
            description="Sensitivity lookup over trusted metadata-provider/v1 context.",
        ),
    },
    {
        "name": "verify_guardrail_receipt",
        "description": (
            "Offline verification of a decision-receipt/v1 envelope against the trusted "
            "key registry and the trusted tenant. HMAC local integrity only, not PKI."
        ),
        "inputSchema": _schema(
            {"receipt": {"type": "object", "description": "decision-receipt/v1 JSON envelope."}},
            ["receipt"],
            description="Receipt verification request. The receipt is untrusted data.",
        ),
    },
    {
        "name": "request_execution_permit",
        "description": (
            "Issue an execution-permit/v1 authorization through the fail-closed gateway. "
            "Only an ALLOW decision over fresh authoritative metadata can issue; the "
            "external executor must verify and consume the permit. This tool never executes SQL."
        ),
        "inputSchema": _schema(
            {
                "dialect": {"type": ["string", "null"], "maxLength": 64},
                "sql": {"type": ["string", "null"], "maxLength": 2_000_000},
                "target": {"type": ["string", "null"], "maxLength": 256},
                "intent": {"type": ["string", "null"], "maxLength": 64},
                "parameters": {
                    "type": "array",
                    "maxItems": 64,
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": {"type": ["string", "null"], "maxLength": 128},
                            "type": {
                                "type": "string",
                                "enum": ["null", "boolean", "integer", "number", "string"],
                            },
                            "value": {"type": ["null", "boolean", "integer", "number", "string"]},
                        },
                        "required": ["type"],
                        "additionalProperties": False,
                    },
                },
                "sessionId": {"type": ["string", "null"], "maxLength": 128},
                "sessionMode": {
                    "type": ["string", "null"],
                    "enum": ["single-statement", "read-only-transaction", None],
                },
            },
            [],
            description="Execution permit request; issuance requires host-configured trust.",
        ),
    },
    {
        "name": "analyze_dbt_project",
        "description": (
            "Analyze a pinned offline dbt artifact bundle (dbt-project-analysis/v1). "
            "Never executes dbt, Jinja, network calls, or SQL."
        ),
        "inputSchema": _schema(
            {
                "project_id": {"type": "string", "minLength": 1, "maxLength": 256},
                "revision": {"type": "string", "minLength": 1, "maxLength": 256},
                "target_id": {"type": "string", "minLength": 1, "maxLength": 256},
                "dialect": _DIALECT_PROPERTY,
                "bundle_dir": {"type": ["string", "null"]},
                "bundle_archive": {"type": ["string", "null"]},
                "artifacts": {"type": ["object", "null"]},
                "artifact_paths": {"type": ["object", "null"]},
                "target_mapping": {"type": ["object", "null"]},
                "completeness_declaration": {
                    "type": "string",
                    "enum": ["complete", "partial", "unknown"],
                },
                "protected": {"type": "boolean"},
                "accept_stale_catalog": {"type": "boolean"},
                "max_catalog_age_seconds": {"type": "integer", "minimum": 0, "maximum": 31536000},
            },
            ["project_id", "revision", "target_id", "dialect"],
            description="Offline dbt artifact bundle analysis request.",
        ),
    },
    {
        "name": "diff_dbt_snapshots",
        "description": (
            "Compare two verified dbt-project-analysis/v1 snapshots with bounded downstream "
            "traversal and fail-closed protected gating."
        ),
        "inputSchema": _schema(
            {
                "base_snapshot": {"type": "object", "description": "Verified base dbt-project-analysis/v1 snapshot."},
                "head_snapshot": {"type": "object", "description": "Verified head dbt-project-analysis/v1 snapshot."},
                "protected": {"type": "boolean"},
            },
            ["base_snapshot", "head_snapshot"],
            description="Immutable dbt snapshot diff request.",
        ),
    },
    {
        "name": "impact_dbt_project",
        "description": (
            "Compute bounded, cycle-safe forward/backward impact over a verified "
            "dbt-project-analysis/v1 snapshot with separate declared and inferred views."
        ),
        "inputSchema": _schema(
            {
                "snapshot": {"type": "object", "description": "Verified dbt-project-analysis/v1 snapshot."},
                "node_id": {"type": "string", "minLength": 1, "maxLength": 512},
                "column": {"type": ["string", "null"], "maxLength": 512},
                "direction": {"type": "string", "enum": ["forward", "backward", "both"]},
            },
            ["snapshot", "node_id"],
            description="Bounded dbt impact query over a verified snapshot.",
        ),
    },
    {
        "name": "analyze_workflow_impact",
        "description": (
            "Read-only transitive base/head graph impact, fail-closed policy gate, and "
            "offline evidence export. Never executes SQL or grants autonomous approval."
        ),
        "inputSchema": _schema(
            {
                "baseGraph": {"type": "object", "description": "Pinned base GraphSnapshot."},
                "headGraph": {"type": "object", "description": "Pinned head GraphSnapshot."},
                "protected": {"type": "boolean"},
                "policyVersion": {"type": "string", "maxLength": 128},
                "evidenceComplete": {"type": "boolean"},
                "unsupportedSyntax": {"type": "array", "items": {"type": "string"}},
                "maxDepth": {"type": "integer", "minimum": 1, "maximum": 64},
                "maxPaths": {"type": "integer", "minimum": 1, "maximum": 4096},
            },
            ["baseGraph", "headGraph"],
            description="Read-only transitive workflow impact request.",
        ),
    },
    {
        "name": "verify_workflow_evidence",
        "description": (
            "Read-only offline verification and replay of a workflow-evidence/v1 bundle "
            "with tamper detection."
        ),
        "inputSchema": _schema(
            {
                "bundle": {"type": "object", "description": "WorkflowEvidenceBundle."},
                "baseGraph": {"type": ["object", "null"]},
                "headGraph": {"type": ["object", "null"]},
                "replayRequest": {"type": ["object", "null"]},
            },
            ["bundle"],
            description="Read-only workflow evidence verification request.",
        ),
    },
    {
        "name": "analyze_semantic_lineage",
        "description": (
            "Read-only offline semantic-lineage-extension/v1 static analysis over polyglot-sql "
            "with explicit UNKNOWN on unsupported SQL or missing schema."
        ),
        "inputSchema": _schema(
            {
                "request": {"type": "object", "description": "SemanticLineageRequest payload."},
            },
            ["request"],
            description="Read-only semantic lineage analysis request.",
        ),
    },
    {
        "name": "analyze_omop_lineage_profile",
        "description": (
            "Read-only offline omop-lineage-profile/v1 static analysis separating static_inference "
            "from observed_execution without fabricating unknown edges."
        ),
        "inputSchema": _schema(
            {
                "request": {"type": "object", "description": "OmopLineageProfileRequest payload."},
            },
            ["request"],
            description="Read-only OMOP CDM 5.4 lineage profile request.",
        ),
    },
    {
        "name": "analyze_mapping_impact",
        "description": (
            "Read-only offline mapping-impact-analysis/v1 MappingRelease and ModelRelease version diff "
            "reporting direct, indirect, and unknown affected fields, models, quality checks, and consumers."
        ),
        "inputSchema": _schema(
            {
                "request": {"type": "object", "description": "MappingImpactRequest payload."},
            },
            ["request"],
            description="Read-only mapping/model release impact request.",
        ),
    },
)

_ALIAS_SPECS: tuple[dict[str, Any], ...] = (
    {
        "name": "analyze_sql",
        "aliasOf": "resolve_sql_lineage",
        "description": "Deprecated alias of resolve_sql_lineage; same engine and result contract.",
    },
    {
        "name": "trace_column",
        "aliasOf": "inspect_column_provenance",
        "description": "Deprecated alias of inspect_column_provenance; same engine and result contract.",
    },
    {
        "name": "assess_change",
        "aliasOf": "analyze_sql_impact",
        "description": "Deprecated alias of analyze_sql_impact; same engine and result contract.",
    },
)

ALIASES: dict[str, str] = {spec["name"]: spec["aliasOf"] for spec in _ALIAS_SPECS}

CANONICAL_TOOL_NAMES: tuple[str, ...] = tuple(spec["name"] for spec in _TOOL_SPECS)


def describe_mcp_tools() -> list[dict[str, Any]]:
    """Return the discovery payload for ``tools/list``.

    Aliases reuse the canonical schema so a client cannot see a divergent contract.
    """
    by_name = {spec["name"]: spec for spec in _TOOL_SPECS}
    tools: list[dict[str, Any]] = []
    for spec in _TOOL_SPECS:
        tools.append(
            {
                "name": spec["name"],
                "description": spec["description"],
                "inputSchema": spec["inputSchema"],
                "annotations": dict(_READ_ONLY_ANNOTATIONS),
            }
        )
    for alias in _ALIAS_SPECS:
        canonical = by_name[alias["aliasOf"]]
        tools.append(
            {
                "name": alias["name"],
                "description": alias["description"],
                "inputSchema": canonical["inputSchema"],
                "annotations": {**_READ_ONLY_ANNOTATIONS, "deprecated": True},
            }
        )
    return tools


def describe_mcp_contract() -> dict[str, Any]:
    """Deterministic contract discovery metadata (no private details)."""
    return {
        "contractVersion": MCP_TOOLS_CONTRACT_VERSION,
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "transport": "stdio",
        "remoteTransport": "deferred",
        "execution": "disabled",
        "tools": list(CANONICAL_TOOL_NAMES),
        "aliases": dict(ALIASES),
        "actions": ["CONTINUE", "HALT_AND_ASK"],
        "errorCodes": dict(sorted(RPC_ERROR_CODES.items())),
        "permitTool": {
            "name": "request_execution_permit",
            "contractVersion": MCP_PERMIT_CONTRACT_VERSION,
            "gatewayContractVersion": PERMIT_CONTRACT_VERSION,
            "status": "fail-closed-stub-without-host-configuration",
            "decision": "DENY",
            "issuance": "same gateway checks; requires host-configured permit keys, signing key, trusted policy, principal and authoritative metadata",
            "enforcement": "not-claimed",
            "execution": "external-executor-only",
            "enabledAfter": "implement-agent-fail-closed-gateway",
        },
        "referencedContracts": {
            "binding": "binding-report/v1",
            "policy": "policy-decision/v1",
            "metadata": METADATA_PROVIDER_VERSION,
            "receipt": "decision-receipt/v1",
            "permit": PERMIT_CONTRACT_VERSION,
            "dbt": DBT_ANALYSIS_CONTRACT_VERSION,
            "semanticLineage": SEMANTIC_LINEAGE_CONTRACT_VERSION,
            "omopProfile": OMOP_PROFILE_CONTRACT_VERSION,
            "mappingImpact": MAPPING_IMPACT_CONTRACT_VERSION,
        },
        "trustedContext": {
            "tenant": "adapter-supplied",
            "principal": "adapter-supplied",
            "policySnapshot": "host-configured",
            "receiptKeys": "host-configured",
            "argumentsTrusted": False,
        },
    }


# --------------------------------------------------------------------------------------
# Dispatch helpers
# --------------------------------------------------------------------------------------


def _check_tenant_claim(tenant_claim: Any, context: TrustedMcpContext) -> None:
    """Reject any tenant claim that the trusted adapter did not authorize."""
    if tenant_claim is None:
        return
    if not isinstance(tenant_claim, str) or not tenant_claim:
        raise McpToolError("TENANT_SCOPE_VIOLATION", rpc_code=RPC_TENANT_SCOPE_VIOLATION)
    if context.tenant is None:
        raise McpToolError("TENANT_NOT_TRUSTED", rpc_code=RPC_UNAUTHORIZED)
    if tenant_claim != context.tenant:
        raise McpToolError("TENANT_SCOPE_VIOLATION", rpc_code=RPC_TENANT_SCOPE_VIOLATION)


def _check_tenant_claims(arguments: dict[str, Any], context: TrustedMcpContext) -> None:
    for key in ("tenant", "tenantId"):
        if key in arguments:
            _check_tenant_claim(arguments.get(key), context)


def _validate(model: type[BaseModel], arguments: dict[str, Any]) -> Any:
    try:
        return model.model_validate(arguments)
    except ValidationError:
        raise McpToolError("INVALID_ARGUMENTS") from None
    except (TypeError, ValueError):
        raise McpToolError("INVALID_ARGUMENTS") from None


def _reason_codes(codes: list[str]) -> list[str]:
    seen: list[str] = []
    for code in codes:
        if code not in seen:
            seen.append(code)
        if len(seen) >= _MAX_REASON_CODES:
            break
    return seen


def _envelope(
    tool: str,
    *,
    status: ToolStatus,
    action: ToolAction,
    reason_codes: list[str],
    result: dict[str, Any],
    warnings: list[str] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "contractVersion": MCP_TOOLS_CONTRACT_VERSION,
        "tool": tool,
        "status": status,
        "action": action,
        "reasonCodes": _reason_codes(reason_codes),
        "result": result,
    }
    if warnings:
        payload["warnings"] = list(warnings)
    return payload


def _diagnostic_codes(diagnostics: list[Any]) -> list[str]:
    return [str(getattr(item, "code", "DIAGNOSTIC")) for item in diagnostics]


def _parse_request(args: LineageArgs) -> ParseColumnRequest:
    return ParseColumnRequest(
        dialect=args.dialect,
        sql=args.sql,
        defaultSchema=args.defaultSchema,
        catalogSchema=args.catalogSchema,
        dialectContext=args.dialectContext,
    )


def _run_lineage(args: LineageArgs, context: TrustedMcpContext) -> Any:
    try:
        return execute_parse(_parse_request(args), context.limits, tenant_id=context.tenant)
    except ConcurrencyLimitError:
        raise McpToolError("CAPACITY_EXHAUSTED", rpc_code=RPC_CAPACITY_EXHAUSTED) from None


def _handle_resolve(args: LineageArgs, context: TrustedMcpContext) -> dict[str, Any]:
    response = _run_lineage(args, context)
    payload = response.model_dump()
    note = untrusted_instruction_note(args.sql)
    if note:
        payload["securityNote"] = note
    ok = response.status == "OK"
    reasons = [] if ok else (_diagnostic_codes(response.diagnostics) or ["LINEAGE_INCONCLUSIVE"])
    return _envelope(
        "resolve_sql_lineage",
        status=response.status,  # type: ignore[arg-type]
        action="CONTINUE" if ok else "HALT_AND_ASK",
        reason_codes=reasons,
        result=payload,
    )


def _handle_trace(args: TraceArgs, context: TrustedMcpContext) -> dict[str, Any]:
    response = _run_lineage(args, context)
    edges: list[dict[str, Any]] = []
    for statement in response.statements:
        for edge in statement.edges:
            if edge.targetColumn != args.targetColumn:
                continue
            if args.targetTable and edge.targetTable != args.targetTable:
                continue
            edges.append(edge.model_dump())
    note = untrusted_instruction_note(args.sql)
    result: dict[str, Any] = {
        "status": response.status,
        "sqlHash": response.sqlHash,
        "targetColumn": args.targetColumn,
        "targetTable": args.targetTable,
        "edges": edges,
        "diagnostics": [item.model_dump() for item in response.diagnostics],
        "evidence": None if response.evidence is None else response.evidence.model_dump(),
    }
    if note:
        result["securityNote"] = note
    if response.status != "OK":
        reasons = _diagnostic_codes(response.diagnostics) or ["LINEAGE_INCONCLUSIVE"]
        action: ToolAction = "HALT_AND_ASK"
        status: ToolStatus = response.status  # type: ignore[assignment]
    elif not edges:
        reasons = ["COLUMN_PROVENANCE_UNAVAILABLE"]
        action = "HALT_AND_ASK"
        status = "INCONCLUSIVE"
    else:
        reasons = []
        action = "CONTINUE"
        status = "OK"
    return _envelope("inspect_column_provenance", status=status, action=action,
                     reason_codes=reasons, result=result)


def _handle_binding(args: BindingArgs, context: TrustedMcpContext) -> dict[str, Any]:
    request = BindingReportRequest(
        dialect=args.dialect,
        sql=args.sql,
        defaultSchema=args.defaultSchema,
        catalogSchema=args.catalogSchema,
        dialectContext=args.dialectContext,
    )
    report = build_binding_report(request, limits=context.limits)
    ok = report.status == "OK"
    reasons = [] if ok else (_diagnostic_codes(report.diagnostics) or ["BINDING_INCONCLUSIVE"])
    return _envelope(
        "check_schema_binding",
        status=report.status,  # type: ignore[arg-type]
        action="CONTINUE" if ok else "HALT_AND_ASK",
        reason_codes=reasons,
        result=report.model_dump(),
    )


def _handle_security(args: SecurityArgs, context: TrustedMcpContext) -> dict[str, Any]:
    if context.policy is None:
        return _envelope(
            "validate_sql_security",
            status="NEED_CONTEXT",
            action="HALT_AND_ASK",
            reason_codes=["POLICY_SNAPSHOT_UNAVAILABLE"],
            result={"trustedPolicyAvailable": False},
        )
    request = PolicyEvaluationRequest(
        dialect=args.dialect,
        sql=args.sql,
        defaultSchema=args.defaultSchema,
        dialectContext=args.dialectContext,
    )
    report: PolicyDecisionReport = evaluate_policy(
        request, context.policy, principal=context.principal(), limits=context.limits
    )
    ok = report.decision == "ALLOW"
    return _envelope(
        "validate_sql_security",
        status=report.decision,  # type: ignore[arg-type]
        action="CONTINUE" if ok else "HALT_AND_ASK",
        reason_codes=[] if ok else list(report.reasonCodes),
        result=report.model_dump(mode="json"),
    )


def _handle_impact(args: ImpactArgs, context: TrustedMcpContext) -> dict[str, Any]:
    outcome = decide_policy(args)
    ok = outcome.policyDecision == "PASS"
    reasons = [] if ok else (list(outcome.reasonCodes) or ["IMPACT_INCONCLUSIVE"])
    return _envelope(
        "analyze_sql_impact",
        status=outcome.policyDecision,  # type: ignore[arg-type]
        action="CONTINUE" if ok else "HALT_AND_ASK",
        reason_codes=reasons,
        result=outcome.model_dump(),
    )


def _label_index(labels: tuple[SensitivityLabel, ...]) -> tuple[dict[tuple[str, str], str], dict[str, str]]:
    exact: dict[tuple[str, str], str] = {}
    table_level: dict[str, str] = {}
    for label in labels:
        if label.column is None:
            table_level.setdefault(label.table, label.classification)
        else:
            exact[(label.table, label.column)] = label.classification
    return exact, table_level


def _edged_statement_indices(sql: str, dialect: str, statements: list[Any]) -> set[int]:
    """Map ``ParseColumnResponse.statements`` with non-empty edges back to 0-based SQL indices.

    Only statements that already produced lineage edges are excluded from the
    ``build_binding_report`` fallback so write targets in statement ``i`` can never
    suppress read references in statement ``j``. Any ambiguity fails closed (returns
    an empty set so all binding references are evaluated).
    """
    normalized = normalize_dialect((dialect or "").strip())
    if normalized is None:
        return set()
    try:
        parsed = [s for s in sqlglot.parse(sql, dialect=to_sqlglot_dialect(normalized)) if s is not None]
    except SqlglotError:
        return set()
    lineage_indices = [
        idx
        for idx, expr in enumerate(parsed)
        if isinstance(expr, exp.Insert)
        or (isinstance(expr, exp.Create) and expr.args.get("expression") is not None)
    ]
    if len(lineage_indices) != len(statements):
        return set()
    return {
        idx
        for idx, statement in zip(lineage_indices, statements)
        if statement.edges
    }


def _handle_sensitivity(args: SensitivityArgs, context: TrustedMcpContext) -> dict[str, Any]:
    response = _run_lineage(args, context)
    result: dict[str, Any] = {
        "status": response.status,
        "sqlHash": response.sqlHash,
        "sources": [],
        "unknownCount": 0,
        "propagation": "NOT_EVALUATED",
        "metadataStatus": None,
        "metadataScope": None,
    }
    if response.status != "OK":
        reasons = _diagnostic_codes(response.diagnostics) or ["LINEAGE_INCONCLUSIVE"]
        return _envelope("check_sensitive_lineage", status="UNKNOWN", action="HALT_AND_ASK",
                         reason_codes=reasons, result=result)

    if context.metadata_provider is None:
        result["metadataStatus"] = "NEED_CONTEXT"
        return _envelope(
            "check_sensitive_lineage",
            status="UNKNOWN",
            action="HALT_AND_ASK",
            reason_codes=["METADATA_ABSENT"],
            result=result,
        )
    if context.tenant is None:
        result["metadataStatus"] = "NEED_CONTEXT"
        return _envelope(
            "check_sensitive_lineage",
            status="UNKNOWN",
            action="HALT_AND_ASK",
            reason_codes=["TENANT_SCOPE_REQUIRED"],
            result=result,
        )

    target = args.target or (context.metadata_scope.target if context.metadata_scope else None)
    version = args.version or (
        context.metadata_scope.version if context.metadata_scope else STATIC_SNAPSHOT_VERSION
    )
    if not target:
        result["metadataStatus"] = "NEED_CONTEXT"
        return _envelope(
            "check_sensitive_lineage",
            status="UNKNOWN",
            action="HALT_AND_ASK",
            reason_codes=["TARGET_SCOPE_REQUIRED"],
            result=result,
        )

    resolution = context.metadata_provider.resolve(
        MetadataRequest(
            tenant=context.tenant,
            target=target,
            version=version,
            requiredMetadata=("sensitivity",),
        )
    )
    result["metadataStatus"] = resolution.status
    result["metadataScope"] = {
        "tenant": resolution.scope.tenant,
        "target": resolution.scope.target,
        "version": resolution.scope.version,
    }
    snapshot = resolution.snapshot
    if resolution.status != "RESOLVED" or snapshot is None:
        return _envelope(
            "check_sensitive_lineage",
            status="UNKNOWN",
            action="HALT_AND_ASK",
            reason_codes=[resolution.reasonCode or "METADATA_ABSENT"],
            result=result,
        )

    exact, table_level = _label_index(snapshot.sensitivity)
    seen: set[tuple[str, str]] = set()
    sources: list[dict[str, Any]] = []
    unknown = 0

    def _record_source(table: str, column: str) -> None:
        nonlocal unknown
        key = (table, column)
        if key in seen:
            return
        seen.add(key)
        classification = exact.get(key)
        scope = "COLUMN"
        if classification is None:
            classification = table_level.get(table)
            scope = "TABLE" if classification is not None else "UNKNOWN"
        if classification is None:
            unknown += 1
        sources.append(
            {
                "table": table,
                "column": column,
                "classification": classification,
                "scope": scope,
            }
        )

    for statement in response.statements:
        for edge in statement.edges:
            _record_source(edge.sourceTable, edge.sourceColumn)

    warnings = ["SENSITIVITY_PROPAGATION_NOT_EVALUATED"]
    unverified_reason: str | None = None
    expected_statements = (
        response.evidence.statementCount if response.evidence is not None else len(response.statements)
    )
    has_edgeless_statement = (
        not sources
        or len(response.statements) < expected_statements
        or any(not statement.edges for statement in response.statements)
    )
    if has_edgeless_statement:
        binding_catalog = snapshot.to_catalog_schema() if snapshot.tables else args.catalogSchema
        binding = build_binding_report(
            BindingReportRequest(
                dialect=args.dialect,
                sql=args.sql,
                defaultSchema=args.defaultSchema,
                catalogSchema=binding_catalog,
                dialectContext=args.dialectContext or snapshot.to_dialect_context(),
            ),
            limits=context.limits,
        )
        if binding.status != "OK":
            diag_codes = _diagnostic_codes(binding.diagnostics)
            unverified_reason = diag_codes[0] if diag_codes else "SENSITIVITY_SOURCES_UNVERIFIED"
        edged_indices = _edged_statement_indices(args.sql, args.dialect, response.statements)
        table_map = {table.name: table for table in snapshot.tables}
        for ref in binding.references:
            if ref.statementIndex in edged_indices:
                continue
            if ref.state != "BOUND" or ref.table is None or ref.column is None:
                if unverified_reason is None:
                    unverified_reason = "SENSITIVITY_SOURCES_UNVERIFIED"
                continue
            if ref.column == "*":
                entry = table_map.get(ref.table)
                if entry is not None and entry.complete and entry.columns:
                    for col in entry.columns:
                        _record_source(ref.table, col)
                elif unverified_reason is None:
                    unverified_reason = "SENSITIVITY_SOURCES_UNVERIFIED"
                continue
            _record_source(ref.table, ref.column)

    result["sources"] = sources
    result["unknownCount"] = unknown
    result["authoritative"] = snapshot.authoritative

    if unverified_reason is not None:
        return _envelope(
            "check_sensitive_lineage",
            status="UNKNOWN",
            action="HALT_AND_ASK",
            reason_codes=[unverified_reason],
            result=result,
            warnings=warnings,
        )
    if not sources:
        return _envelope(
            "check_sensitive_lineage",
            status="UNKNOWN",
            action="HALT_AND_ASK",
            reason_codes=["SENSITIVITY_SOURCES_UNAVAILABLE"],
            result=result,
            warnings=warnings,
        )
    if unknown:
        return _envelope(
            "check_sensitive_lineage",
            status="UNKNOWN",
            action="HALT_AND_ASK",
            reason_codes=["SENSITIVITY_LABEL_MISSING"],
            result=result,
            warnings=warnings,
        )
    return _envelope(
        "check_sensitive_lineage",
        status="OK",
        action="CONTINUE",
        reason_codes=[],
        result=result,
        warnings=warnings,
    )


def _handle_receipt(args: ReceiptVerifyArgs, context: TrustedMcpContext) -> dict[str, Any]:
    if context.receipt_keys is None:
        return _envelope(
            "verify_guardrail_receipt",
            status="NEED_CONTEXT",
            action="HALT_AND_ASK",
            reason_codes=["TRUSTED_RECEIPT_KEYS_UNAVAILABLE"],
            result={"trustedKeysAvailable": False},
        )
    if context.tenant is None:
        return _envelope(
            "verify_guardrail_receipt",
            status="NEED_CONTEXT",
            action="HALT_AND_ASK",
            reason_codes=["TENANT_SCOPE_REQUIRED"],
            result={"trustedTenantAvailable": False},
        )
    try:
        receipt = DecisionReceipt.model_validate(args.receipt)
    except (ValidationError, ReceiptError):
        return _envelope(
            "verify_guardrail_receipt",
            status="ERROR",
            action="HALT_AND_ASK",
            reason_codes=["RECEIPT_INVALID"],
            result={"verified": False},
        )

    verification = verify_decision_receipt(
        receipt, keys=context.receipt_keys, authorized_tenant=context.tenant
    )
    verified = verification.status == "VERIFIED"
    result = verification.model_dump(mode="json")
    result["verified"] = verified
    return _envelope(
        "verify_guardrail_receipt",
        status=verification.status,  # type: ignore[arg-type]
        action="CONTINUE" if verified else "HALT_AND_ASK",
        reason_codes=list(verification.reasonCodes),
        result=result,
    )


_PERMIT_DENIAL: dict[str, Any] = {
    "decision": "DENY",
    "permit": None,
    "contractVersion": MCP_PERMIT_CONTRACT_VERSION,
    "gatewayContract": "implement-agent-fail-closed-gateway",
    "gatewayContractVersion": PERMIT_CONTRACT_VERSION,
    "gatewayStatus": "NOT_ACCEPTED",
    "advisory": True,
    "enforcement": "not-claimed",
    "execution": "disabled",
    "note": (
        "Execution permits are issued only by the gateway and honoured only by an external "
        "executor that verifies and consumes them. This MCP session has no host-configured "
        "permit keys, trusted policy, principal and authoritative metadata, so it denies."
    ),
}


def _permit_denied(code: str, *, note: str | None = None) -> dict[str, Any]:
    result = {
        "decision": "DENY",
        "permit": None,
        "contractVersion": PERMIT_CONTRACT_VERSION,
        "gatewayStatus": "CONFIGURED" if code != "PERMIT_GATEWAY_NOT_ACCEPTED" else "NOT_ACCEPTED",
        "advisory": True,
        "enforcement": "not-claimed",
        "execution": "disabled",
        "note": note or PERMIT_ENFORCEMENT_BOUNDARY,
    }
    return _envelope(
        "request_execution_permit",
        status="DENY",
        action="HALT_AND_ASK",
        reason_codes=[code],
        result=result,
    )


def _handle_permit(args: PermitArgs, context: TrustedMcpContext) -> dict[str, Any]:
    """Issue a permit only through the gateway's trusted inputs; otherwise fail closed.

    The MCP surface is advisory and never executes SQL. A returned permit is only an
    authorization artifact that an external executor must still verify and consume.
    """
    if context.permit_keys is None or context.permit_audience is None:
        return _envelope(
            "request_execution_permit",
            status="NEED_CONTEXT",
            action="HALT_AND_ASK",
            reason_codes=["PERMIT_GATEWAY_NOT_ACCEPTED"],
            result=dict(_PERMIT_DENIAL),
        )
    if context.permit_key_id is None:
        return _permit_denied("PERMIT_KEY_NOT_ACTIVE")
    if (
        context.policy is None
        or context.tenant is None
        or context.metadata_provider is None
        or context.metadata_scope is None
    ):
        return _permit_denied("PERMIT_METADATA_UNTRUSTED")
    principal = context.principal()
    if principal is None:
        return _permit_denied("PERMIT_POLICY_NEED_CONTEXT")
    if not args.dialect or not args.sql:
        return _permit_denied("PERMIT_INPUT_INVALID")
    if not args.sessionId:
        return _permit_denied("PERMIT_SESSION_UNSUPPORTED")

    scope = context.metadata_scope
    target = args.target or scope.target
    if target != scope.target:
        return _permit_denied("PERMIT_TARGET_MISMATCH")

    parameters: list[PermitParameter] = []
    try:
        parameters = [PermitParameter.model_validate(item) for item in args.parameters]
    except (ValidationError, ValueError, TypeError):
        return _permit_denied("PERMIT_PARAMETER_UNSUPPORTED")
    try:
        session = PermitSession(
            sessionId=args.sessionId,
            mode=args.sessionMode or "single-statement",
        )
    except (ValidationError, ValueError, TypeError):
        return _permit_denied("PERMIT_SESSION_UNSUPPORTED")

    resolution = context.metadata_provider.resolve(
        MetadataRequest(
            tenant=context.tenant,
            target=target,
            version=scope.version,
        )
    )
    if resolution.status != "RESOLVED" or resolution.snapshot is None:
        reason = {
            "METADATA_NOT_AUTHORITATIVE": "PERMIT_METADATA_UNTRUSTED",
            "METADATA_STALE": "PERMIT_METADATA_STALE",
            "METADATA_PARTIAL": "PERMIT_METADATA_PARTIAL",
        }.get(resolution.reasonCode or "", "PERMIT_METADATA_ABSENT")
        return _permit_denied(reason)

    try:
        permit: ExecutionPermit = issue_execution_permit(
            PolicyEvaluationRequest(dialect=args.dialect, sql=args.sql),
            tenant=context.tenant,
            target=target,
            principal=principal,
            policy=context.policy,
            metadata=resolution.snapshot,
            session=session,
            audience=(context.permit_audience,),
            keys=context.permit_keys,
            key_id=context.permit_key_id,
            parameters=parameters,
            ttl_seconds=context.permit_ttl_seconds,
            limits=context.limits,
        )
    except PermitError as err:
        return _permit_denied(err.code)
    except Exception:
        return _permit_denied("PERMIT_INPUT_INVALID")

    return _envelope(
        "request_execution_permit",
        status="ALLOW",
        action="CONTINUE",
        reason_codes=["PERMIT_ISSUED"],
        result={
            "decision": "ALLOW",
            "permit": permit.model_dump(mode="json"),
            "contractVersion": PERMIT_CONTRACT_VERSION,
            "gatewayStatus": "CONFIGURED",
            "advisory": True,
            "enforcement": "not-claimed",
            "execution": "not-executed",
            "boundary": PERMIT_ENFORCEMENT_BOUNDARY,
        },
    )


def _handle_dbt_analyze(args: AnalyzeDbtProjectArgs, context: TrustedMcpContext) -> dict[str, Any]:
    bundle_limits = DbtBundleLimits.for_profile(context.limits.profile)
    try:
        req = DbtProjectAnalysisRequest(
            project_id=args.project_id,
            revision=args.revision,
            target_id=args.target_id,
            dialect=args.dialect,
            bundle_dir=args.bundle_dir,
            bundle_archive=args.bundle_archive,
            artifacts=args.artifacts,
            artifact_paths=args.artifact_paths,
            target_mapping=args.target_mapping,
            completeness_declaration=args.completeness_declaration,
            protected=args.protected,
            accept_stale_catalog=args.accept_stale_catalog,
            max_catalog_age_seconds=args.max_catalog_age_seconds,
        )
        snapshot = analyze_dbt_project(
            req,
            limits=bundle_limits,
            execution_limits=context.limits,
        )
    except DbtAdapterError as err:
        return _envelope(
            "analyze_dbt_project",
            status="ERROR",
            action="HALT_AND_ASK",
            reason_codes=[err.code],
            result={"error": {"code": err.code, "message": err.message}},
        )
    payload = snapshot.model_dump(mode="json", by_alias=True)
    ok = snapshot.status == "OK"
    reasons = [] if ok else (_diagnostic_codes(snapshot.diagnostics) or ["DBT_ANALYSIS_INCONCLUSIVE"])
    return _envelope(
        "analyze_dbt_project",
        status=snapshot.status,  # type: ignore[arg-type]
        action="CONTINUE" if ok else "HALT_AND_ASK",
        reason_codes=reasons,
        result=payload,
    )


def _handle_dbt_diff(args: DiffDbtSnapshotsArgs, context: TrustedMcpContext) -> dict[str, Any]:
    bundle_limits = DbtBundleLimits.for_profile(context.limits.profile)
    try:
        diff = diff_dbt_snapshots(
            args.base_snapshot,
            args.head_snapshot,
            protected=args.protected,
            limits=bundle_limits,
        )
    except DbtAdapterError as err:
        return _envelope(
            "diff_dbt_snapshots",
            status="ERROR",
            action="HALT_AND_ASK",
            reason_codes=[err.code],
            result={"error": {"code": err.code, "message": err.message}},
        )
    payload = diff.model_dump(mode="json", by_alias=True)
    ok = diff.status == "OK"
    tool_status: ToolStatus = (
        "BLOCK" if diff.protected_decision == "BLOCK" else diff.status  # type: ignore[assignment]
    )
    reasons = [] if ok else (_diagnostic_codes(diff.diagnostics) or ["DBT_DIFF_INCONCLUSIVE"])
    return _envelope(
        "diff_dbt_snapshots",
        status=tool_status,
        action="CONTINUE" if ok else "HALT_AND_ASK",
        reason_codes=reasons,
        result=payload,
    )


def _handle_dbt_impact(args: ImpactDbtProjectArgs, context: TrustedMcpContext) -> dict[str, Any]:
    bundle_limits = DbtBundleLimits.for_profile(context.limits.profile)
    try:
        impact = impact_dbt_project(
            args.snapshot,
            node_id=args.node_id,
            column=args.column,
            direction=args.direction,
            limits=bundle_limits,
        )
    except DbtAdapterError as err:
        return _envelope(
            "impact_dbt_project",
            status="ERROR",
            action="HALT_AND_ASK",
            reason_codes=[err.code],
            result={"error": {"code": err.code, "message": err.message}},
        )
    payload = impact.model_dump(mode="json", by_alias=True)
    ok = impact.status == "OK"
    reasons = [] if ok else (_diagnostic_codes(impact.diagnostics) or ["DBT_IMPACT_INCONCLUSIVE"])
    return _envelope(
        "impact_dbt_project",
        status=impact.status,  # type: ignore[arg-type]
        action="CONTINUE" if ok else "HALT_AND_ASK",
        reason_codes=reasons,
        result=payload,
    )


def _handle_workflow_impact(args: WorkflowImpactArgs, context: TrustedMcpContext) -> dict[str, Any]:
    req = TransitiveImpactRequest(
        baseGraph=args.baseGraph,
        headGraph=args.headGraph,
        protected=args.protected,
        policyVersion=args.policyVersion,
        evidenceComplete=args.evidenceComplete,
        unsupportedSyntax=args.unsupportedSyntax,
        maxDepth=args.maxDepth,
        maxPaths=args.maxPaths,
    )
    impact = evaluate_transitive_impact(req)
    bundle = export_workflow_evidence(request=req, impact=impact)
    ok = impact.policyDecision == "PASS"
    return _envelope(
        "analyze_workflow_impact",
        status=impact.analysisStatus,
        action="CONTINUE" if ok else "HALT_AND_ASK",
        reason_codes=impact.reasonCodes or ["WORKFLOW_IMPACT_EVALUATED"],
        result={
            "impact": impact.model_dump(mode="json"),
            "evidence": bundle.model_dump(mode="json"),
            "untrustedInputNote": "Input graphs and SQL metadata are treated strictly as untrusted data; never executed or auto-approved.",
        },
    )


def _handle_workflow_evidence_verify(
    args: WorkflowEvidenceVerifyArgs, context: TrustedMcpContext
) -> dict[str, Any]:
    ver = verify_workflow_evidence(
        args.bundle,
        base_graph=args.baseGraph,
        head_graph=args.headGraph,
        replay_request=args.replayRequest,
    )
    return _envelope(
        "verify_workflow_evidence",
        status="OK" if ver.verified else "ERROR",
        action="CONTINUE" if ver.verified else "HALT_AND_ASK",
        reason_codes=ver.reasonCodes,
        result=ver.model_dump(mode="json"),
    )


def _handle_semantic_analyze(
    args: AnalyzeSemanticLineageArgs, context: TrustedMcpContext
) -> dict[str, Any]:
    try:
        req = SemanticLineageRequest.model_validate(args.request)
        if context.tenant is not None and req.authorized_workspaces is None:
            req = req.model_copy(update={"authorized_workspaces": [context.tenant]})
        artifact = analyze_semantic_lineage(req, limits=context.limits)
    except SemanticLineageError as err:
        return _envelope(
            "analyze_semantic_lineage",
            status="ERROR",
            action="HALT_AND_ASK",
            reason_codes=[err.code],
            result={
                "error": {"code": err.code, "message": err.message},
                "preserved_release_ref": (
                    err.preserved_release_ref.model_dump(mode="json") if err.preserved_release_ref else None
                ),
            },
        )
    except ValidationError:
        return _envelope(
            "analyze_semantic_lineage",
            status="ERROR",
            action="HALT_AND_ASK",
            reason_codes=["SEMANTIC_INVALID_REQUEST"],
            result={"error": {"code": "SEMANTIC_INVALID_REQUEST", "message": "invalid semantic request"}},
        )
    ok = artifact.status == "OK"
    reasons = [] if ok else ([d.code for d in artifact.diagnostics] or ["SEMANTIC_UNKNOWN"])
    return _envelope(
        "analyze_semantic_lineage",
        status=artifact.status,
        action="CONTINUE" if ok else "HALT_AND_ASK",
        reason_codes=reasons,
        result=artifact.model_dump(mode="json"),
    )


def _handle_omop_analyze(
    args: AnalyzeOmopProfileArgs, context: TrustedMcpContext
) -> dict[str, Any]:
    try:
        req = OmopLineageProfileRequest.model_validate(args.request)
        if context.tenant is not None and req.authorized_workspaces is None:
            req = req.model_copy(update={"authorized_workspaces": [context.tenant]})
        artifact = analyze_omop_lineage_profile(req, limits=context.limits)
    except OmopProfileError as err:
        return _envelope(
            "analyze_omop_lineage_profile",
            status="ERROR",
            action="HALT_AND_ASK",
            reason_codes=[err.code],
            result={
                "error": {"code": err.code, "message": err.message},
                "preserved_release_ref": (
                    err.preserved_release_ref.model_dump(mode="json") if err.preserved_release_ref else None
                ),
            },
        )
    except ValidationError:
        return _envelope(
            "analyze_omop_lineage_profile",
            status="ERROR",
            action="HALT_AND_ASK",
            reason_codes=["OMOP_INVALID_REQUEST"],
            result={"error": {"code": "OMOP_INVALID_REQUEST", "message": "invalid OMOP profile request"}},
        )
    ok = artifact.status == "OK"
    reasons = [] if ok else ([d.code for d in artifact.diagnostics] or ["OMOP_UNKNOWN"])
    return _envelope(
        "analyze_omop_lineage_profile",
        status=artifact.status,
        action="CONTINUE" if ok else "HALT_AND_ASK",
        reason_codes=reasons,
        result=artifact.model_dump(mode="json"),
    )


def _handle_mapping_impact_analyze(
    args: AnalyzeMappingImpactArgs, context: TrustedMcpContext
) -> dict[str, Any]:
    try:
        req = MappingImpactRequest.model_validate(args.request)
        if context.tenant is not None and req.authorized_workspaces is None:
            req = req.model_copy(update={"authorized_workspaces": [context.tenant]})
        artifact = analyze_mapping_impact(req)
    except MappingImpactError as err:
        return _envelope(
            "analyze_mapping_impact",
            status="ERROR",
            action="HALT_AND_ASK",
            reason_codes=[err.code],
            result={
                "error": {"code": err.code, "message": err.message},
                "preserved_release_ref": (
                    err.preserved_release_ref.model_dump(mode="json") if err.preserved_release_ref else None
                ),
            },
        )
    except ValidationError:
        return _envelope(
            "analyze_mapping_impact",
            status="ERROR",
            action="HALT_AND_ASK",
            reason_codes=["MAPPING_IMPACT_INVALID_REQUEST"],
            result={"error": {"code": "MAPPING_IMPACT_INVALID_REQUEST", "message": "invalid mapping impact request"}},
        )
    ok = artifact.status == "OK"
    reasons = [] if ok else ([d.code for d in artifact.diagnostics] or ["MAPPING_IMPACT_UNKNOWN"])
    return _envelope(
        "analyze_mapping_impact",
        status=artifact.status,
        action="CONTINUE" if ok else "HALT_AND_ASK",
        reason_codes=reasons,
        result=artifact.model_dump(mode="json"),
    )


_HANDLERS = {
    "analyze_workflow_impact": (WorkflowImpactArgs, _handle_workflow_impact),
    "verify_workflow_evidence": (WorkflowEvidenceVerifyArgs, _handle_workflow_evidence_verify),
    "analyze_semantic_lineage": (AnalyzeSemanticLineageArgs, _handle_semantic_analyze),
    "analyze_omop_lineage_profile": (AnalyzeOmopProfileArgs, _handle_omop_analyze),
    "analyze_mapping_impact": (AnalyzeMappingImpactArgs, _handle_mapping_impact_analyze),
    "resolve_sql_lineage": (LineageArgs, _handle_resolve),
    "inspect_column_provenance": (TraceArgs, _handle_trace),
    "check_schema_binding": (BindingArgs, _handle_binding),
    "validate_sql_security": (SecurityArgs, _handle_security),
    "analyze_sql_impact": (ImpactArgs, _handle_impact),
    "check_sensitive_lineage": (SensitivityArgs, _handle_sensitivity),
    "verify_guardrail_receipt": (ReceiptVerifyArgs, _handle_receipt),
    "request_execution_permit": (PermitArgs, _handle_permit),
    "analyze_dbt_project": (AnalyzeDbtProjectArgs, _handle_dbt_analyze),
    "diff_dbt_snapshots": (DiffDbtSnapshotsArgs, _handle_dbt_diff),
    "impact_dbt_project": (ImpactDbtProjectArgs, _handle_dbt_impact),
}


def call_tool(
    name: str,
    arguments: dict[str, Any] | None,
    context: TrustedMcpContext,
) -> dict[str, Any]:
    """Validate and dispatch one tool call. Never executes SQL.

    Raises :class:`McpToolError` for protocol-level failures (unknown tool,
    authorization, tenant scope, capacity). Tool-data failures are returned as
    sanitized ``isError`` envelopes by the server.
    """
    if _SCOPE_READ not in context.scopes:
        raise McpToolError("UNAUTHORIZED", rpc_code=RPC_UNAUTHORIZED)
    canonical = ALIASES.get(name, name)
    if canonical not in _HANDLERS:
        raise McpToolError("UNKNOWN_TOOL", rpc_code=RPC_INVALID_PARAMS)
    raw = arguments if arguments is not None else {}
    if not isinstance(raw, dict):
        raise McpToolError("INVALID_ARGUMENTS")
    _check_tenant_claims(raw, context)
    model, handler = _HANDLERS[canonical]
    validated = _validate(model, raw)
    try:
        payload = handler(validated, context)
    except McpToolError:
        raise
    except ConcurrencyLimitError:
        raise McpToolError("CAPACITY_EXHAUSTED", rpc_code=RPC_CAPACITY_EXHAUSTED) from None
    except Exception:
        raise McpToolError("INTERNAL_ERROR") from None
    payload["requestedTool"] = name
    return payload


def tool_error_payload(name: str, error: McpToolError) -> dict[str, Any]:
    """Return a sanitized structured payload for an ``isError`` tool result."""
    tool = ALIASES.get(name, name)
    return {
        "contractVersion": MCP_TOOLS_CONTRACT_VERSION,
        "tool": tool,
        "requestedTool": name,
        "action": "HALT_AND_ASK",
        "status": "ERROR",
        "reasonCodes": [error.code],
        "error": {"code": error.code, "message": error.message},
        "result": {},
    }


def tool_result_text(payload: dict[str, Any]) -> str:
    """Render a tool payload as deterministic text content."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
