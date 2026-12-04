"""Generic versioned semantic lineage extension (``semantic-lineage-extension/v1``).

Design guarantees (constitution C1-C10 and OpenSpec ``implement-semantic-lineage-extension``):

* Extends generic versioned metadata for semantic tags, source/target identifiers,
  immutable ``MappingRelease`` bindings, and ``polyglot-sql`` transformation evidence.
* Offline, deterministic static analysis using the ``polyglot-sql`` parser backend only;
  never invokes ``sqlglot`` lineage parsing, never executes SQL, never evaluates a
  clinical rule engine, and never processes or emits patient data.
* Unsupported SQL or missing catalog schema yields explicit ``UNKNOWN`` (``Unknown is not PASS``),
  never fabricated proven edges or silent ``OK`` promotion.
* Validates workspace authorization, schema version compatibility, and upstream artifact
  digest integrity before execution; fails closed and preserves ``prior_accepted_release``
  unchanged when any gate fails.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .backends.registry import get_backend
from .dbt_adapter import DbtProjectSnapshot
from .limits import ExecutionLimits
from .models import CatalogSchema, CatalogTableSchema, DialectContext, ParseColumnRequest
from .parser import sql_hash

SEMANTIC_LINEAGE_CONTRACT_VERSION = "semantic-lineage-extension/v1"
SEMANTIC_LINEAGE_PRODUCER_VERSION = "0.1.0"
SEMANTIC_LINEAGE_ENABLE_ENV = "LINEAGEKIT_SEMANTIC_LINEAGE_ENABLED"

SUPPORTED_UPSTREAM_SCHEMA_PREFIXES: frozenset[str] = frozenset(
    {
        "dbt-project-analysis/v1",
        "semantic-lineage-extension/v1",
        "mapping-release/v1",
        "tag-catalog/v1",
        "omop-domain-contract/v1",
    }
)

_SHA256_PREFIX_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")

SEMANTIC_GOVERNANCE_NOTE = (
    "Static polyglot-sql semantic lineage metadata only; no clinical rule engine, "
    "no patient data, and UNKNOWN is never treated as PASS."
)

SEMANTIC_ERROR_MESSAGES: dict[str, str] = {
    "SEMANTIC_LINEAGE_DISABLED": "semantic lineage extension is disabled by configuration",
    "SEMANTIC_UNSUPPORTED_SCHEMA_VERSION": "requested or upstream schema_version is not supported",
    "SEMANTIC_WORKSPACE_UNAUTHORIZED": "workspace_id is not authorized for this semantic analysis scope",
    "SEMANTIC_UPSTREAM_DIGEST_MISMATCH": "upstream artifact digest verification failed",
    "SEMANTIC_DUPLICATE_RULE_ID": "mapping_release contains duplicate rule_id entries",
    "SEMANTIC_INVALID_IDENTIFIER": "identifier must be a qualified relation.column token without unsafe characters",
    "SEMANTIC_PARSER_UNAVAILABLE": "polyglot-sql parser backend is unavailable",
    "SEMANTIC_MISSING_EVIDENCE_INPUT": "at least one transformation unit or dbt snapshot is required",
}


class SemanticLineageError(Exception):
    """Sanitized fail-closed error raised on pre-execution contract/auth/integrity failure."""

    def __init__(
        self,
        code: str,
        message: str | None = None,
        *,
        preserved_release_ref: UpstreamArtifactRef | None = None,
    ) -> None:
        resolved = message or SEMANTIC_ERROR_MESSAGES.get(code, "semantic lineage validation failed")
        super().__init__(resolved)
        self.code = code
        self.message = resolved
        self.preserved_release_ref = preserved_release_ref


def is_semantic_lineage_enabled() -> bool:
    raw = (os.environ.get(SEMANTIC_LINEAGE_ENABLE_ENV) or "1").strip().lower()
    return raw not in {"0", "false", "no", "off", "disabled"}


def _canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def compute_semantic_digest(payload: Any) -> str:
    return f"sha256:{hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()}"


class UpstreamArtifactRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_id: str = Field(min_length=1, max_length=128)
    schema_version: str = Field(min_length=1, max_length=64)
    artifact_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    role: Literal[
        "dbt_snapshot",
        "mapping_release",
        "tag_catalog",
        "prior_accepted_release",
        "external_profile",
    ]


class SemanticTagSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tag_id: str = Field(min_length=1, max_length=128)
    tag_namespace: str = Field(min_length=1, max_length=128)
    tag_version: str = Field(min_length=1, max_length=64)


class DeclaredSemanticTag(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tag_id: str = Field(min_length=1, max_length=128)
    tag_namespace: str = Field(min_length=1, max_length=128)
    tag_version: str = Field(min_length=1, max_length=64)
    endpoint_identifier: str = Field(min_length=3, max_length=256)


class MappingRuleSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1, max_length=128)
    rule_version: str = Field(min_length=1, max_length=64)
    source_identifier: str = Field(min_length=3, max_length=256)
    target_identifier: str = Field(min_length=3, max_length=256)
    semantic_tags: list[SemanticTagSpec] = Field(default_factory=list)


class MappingReleaseInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    release_id: str = Field(min_length=1, max_length=128)
    release_version: str = Field(min_length=1, max_length=64)
    expected_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    rules: list[MappingRuleSpec] = Field(default_factory=list)

    def canonical_digest(self) -> str:
        rules_payload = [
            {
                "rule_id": r.rule_id,
                "rule_version": r.rule_version,
                "source_identifier": r.source_identifier,
                "target_identifier": r.target_identifier,
                "semantic_tags": [
                    t.model_dump(mode="json")
                    for t in sorted(r.semantic_tags, key=lambda x: (x.tag_namespace, x.tag_id, x.tag_version))
                ],
            }
            for r in sorted(self.rules, key=lambda x: x.rule_id)
        ]
        return compute_semantic_digest(
            {
                "release_id": self.release_id,
                "release_version": self.release_version,
                "rules": rules_payload,
            }
        )


class SemanticTransformationUnit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    unit_id: str = Field(min_length=1, max_length=256)
    dialect: str = Field(min_length=1, max_length=64)
    sql: str = Field(min_length=1, max_length=2_000_000)
    default_schema: str | None = None
    dialect_context: DialectContext | None = None
    expected_targets: list[str] = Field(default_factory=list)


class SemanticLineageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    workspace_id: str = Field(min_length=1, max_length=128)
    requested_schema_version: str = SEMANTIC_LINEAGE_CONTRACT_VERSION
    authorized_workspaces: list[str] | None = None
    created_at: str | None = None
    catalog_schema: CatalogSchema | None = None
    mapping_release: MappingReleaseInput
    declared_tags: list[DeclaredSemanticTag] = Field(default_factory=list)
    units: list[SemanticTransformationUnit] = Field(default_factory=list)
    dbt_snapshot: DbtProjectSnapshot | None = None
    dbt_compiled_sql: dict[str, str] = Field(default_factory=dict)
    upstream_references: list[UpstreamArtifactRef] = Field(default_factory=list)
    verified_upstream_digests: dict[str, str] = Field(default_factory=dict)
    prior_accepted_release: UpstreamArtifactRef | None = None


class MappingReleaseSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    release_id: str
    release_version: str
    release_digest: str
    rule_count: int


class SemanticEndpoint(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identifier: str
    relation_id: str
    column_name: str
    role: Literal["source", "target", "intermediate"]
    schema_known: bool


class SemanticTagBinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tag_id: str
    tag_namespace: str
    tag_version: str
    endpoint_identifier: str
    binding_source: Literal["declared", "mapping_rule"]


class TransformationEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    unit_id: str
    source_identifier: str | None
    target_identifier: str
    dependency_type: Literal["DIRECT", "INDIRECT", "UNKNOWN"]
    relation_kind: Literal["COPY", "TRANSFORM", "FILTER", "JOIN", "GROUP_BY", "UNKNOWN"]
    transform_expression: str | None = None
    evidence_status: Literal["PROVEN", "UNKNOWN"]
    sql_hash: str
    parser_backend: Literal["polyglot-sql"] = "polyglot-sql"
    mapping_release_id: str | None = None
    mapping_rule_id: str | None = None
    unknown_reasons: list[str] = Field(default_factory=list)


class SemanticDiagnostic(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str
    severity: Literal["INFO", "UNKNOWN", "ERROR"]
    message: str
    unit_id: str | None = None


class SemanticLineageArtifact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    workspace_id: str
    schema_version: Literal["semantic-lineage-extension/v1"] = SEMANTIC_LINEAGE_CONTRACT_VERSION
    artifact_id: str
    artifact_digest: str
    producer_version: str = SEMANTIC_LINEAGE_PRODUCER_VERSION
    created_at: str
    status: Literal["OK", "UNKNOWN", "ERROR"]
    promotion_allowed: bool
    preserved_release_ref: UpstreamArtifactRef | None = None
    upstream_references: list[UpstreamArtifactRef]
    parser_backend: Literal["polyglot-sql"] = "polyglot-sql"
    parser_backend_version: str
    mapping_release: MappingReleaseSummary
    endpoints: list[SemanticEndpoint]
    semantic_tags: list[SemanticTagBinding]
    transformation_evidence: list[TransformationEvidence]
    diagnostics: list[SemanticDiagnostic]
    governance_note: str = SEMANTIC_GOVERNANCE_NOTE


class SemanticVerificationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verified: bool
    schema_version: str
    expected_digest: str
    computed_digest: str
    reason_codes: list[str] = Field(default_factory=list)


def _split_endpoint_identifier(identifier: str) -> tuple[str, str]:
    cleaned = identifier.strip()
    if "@" in cleaned or "/" in cleaned or "\\" in cleaned or " " in cleaned:
        raise SemanticLineageError("SEMANTIC_INVALID_IDENTIFIER")
    parts = [p for p in cleaned.split(".") if p]
    if len(parts) < 2:
        raise SemanticLineageError("SEMANTIC_INVALID_IDENTIFIER")
    return ".".join(parts[:-1]), parts[-1]


def _normalize_catalog_lookup(catalog: CatalogSchema | None) -> dict[str, set[str]]:
    lookup: dict[str, set[str]] = {}
    if not catalog:
        return lookup
    for table_name, cols in catalog.items():
        t_key = table_name.strip().lower()
        if isinstance(cols, CatalogTableSchema):
            if cols.complete:
                lookup[t_key] = {c.lower() for c in cols.columns}
        elif isinstance(cols, list):
            lookup[t_key] = {c.lower() for c in cols}
    return lookup


def _is_endpoint_in_catalog(identifier: str, catalog_lookup: dict[str, set[str]]) -> bool:
    relation_id, col_name = _split_endpoint_identifier(identifier)
    cols = catalog_lookup.get(relation_id.lower())
    if cols is None:
        return False
    return col_name.lower() in cols


def _normalize_created_at(created_at: str | None) -> str:
    if created_at:
        return created_at
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_units_from_dbt_snapshot(
    snapshot: DbtProjectSnapshot,
    compiled_sql_map: dict[str, str],
) -> list[SemanticTransformationUnit]:
    units: list[SemanticTransformationUnit] = []
    for node in sorted(snapshot.nodes, key=lambda n: n.unique_id):
        if node.resource_type != "model" or not node.supported:
            continue
        sql_text = compiled_sql_map.get(node.unique_id)
        if not sql_text:
            continue
        rel_prefix = None
        if node.relation is not None:
            parts = [p for p in (node.relation.schema_name, node.relation.identifier) if p]
            if parts:
                rel_prefix = ".".join(parts)
        expected_targets: list[str] = []
        if rel_prefix:
            for edge in snapshot.edges.inferred:
                if edge.to_node == node.unique_id and edge.to_column:
                    target_id = f"{rel_prefix}.{edge.to_column}"
                    if target_id not in expected_targets:
                        expected_targets.append(target_id)
        units.append(
            SemanticTransformationUnit(
                unit_id=node.unique_id,
                dialect=snapshot.dialect,
                sql=sql_text,
                expected_targets=sorted(expected_targets),
            )
        )
    return units


def describe_semantic_lineage_contract() -> dict[str, Any]:
    backend = get_backend("polyglot-sql")
    return {
        "schema_version": SEMANTIC_LINEAGE_CONTRACT_VERSION,
        "producer_version": SEMANTIC_LINEAGE_PRODUCER_VERSION,
        "enabled": is_semantic_lineage_enabled(),
        "parser_backend": "polyglot-sql",
        "parser_backend_version": backend.version,
        "supported_upstream_schemas": sorted(SUPPORTED_UPSTREAM_SCHEMA_PREFIXES),
        "clinical_rule_engine": False,
        "unknown_is_pass": False,
    }


def analyze_semantic_lineage(
    request: SemanticLineageRequest,
    *,
    limits: ExecutionLimits | None = None,
) -> SemanticLineageArtifact:
    """Execute deterministic ``semantic-lineage-extension/v1`` static analysis via ``polyglot-sql``."""
    prior_ref = request.prior_accepted_release
    if not is_semantic_lineage_enabled():
        raise SemanticLineageError("SEMANTIC_LINEAGE_DISABLED", preserved_release_ref=prior_ref)

    if request.requested_schema_version != SEMANTIC_LINEAGE_CONTRACT_VERSION:
        raise SemanticLineageError(
            "SEMANTIC_UNSUPPORTED_SCHEMA_VERSION",
            preserved_release_ref=prior_ref,
        )

    if not _SAFE_ID_RE.fullmatch(request.workspace_id) or "@" in request.workspace_id:
        raise SemanticLineageError("SEMANTIC_WORKSPACE_UNAUTHORIZED", preserved_release_ref=prior_ref)

    if request.authorized_workspaces is not None and request.workspace_id not in set(
        request.authorized_workspaces
    ):
        raise SemanticLineageError("SEMANTIC_WORKSPACE_UNAUTHORIZED", preserved_release_ref=prior_ref)

    # Validate upstream references and pin digests before execution.
    upstream_refs: list[UpstreamArtifactRef] = list(request.upstream_references)
    for ref in upstream_refs:
        if ref.schema_version not in SUPPORTED_UPSTREAM_SCHEMA_PREFIXES:
            raise SemanticLineageError(
                "SEMANTIC_UNSUPPORTED_SCHEMA_VERSION",
                preserved_release_ref=prior_ref,
            )
        expected_actual = request.verified_upstream_digests.get(ref.artifact_id)
        if expected_actual is not None and expected_actual != ref.artifact_digest:
            raise SemanticLineageError(
                "SEMANTIC_UPSTREAM_DIGEST_MISMATCH",
                preserved_release_ref=prior_ref,
            )

    seen_rules: set[str] = set()
    rule_index: dict[tuple[str, str], MappingRuleSpec] = {}
    rules_by_target: dict[str, list[MappingRuleSpec]] = {}
    for rule in request.mapping_release.rules:
        if rule.rule_id in seen_rules:
            raise SemanticLineageError("SEMANTIC_DUPLICATE_RULE_ID", preserved_release_ref=prior_ref)
        seen_rules.add(rule.rule_id)
        _split_endpoint_identifier(rule.source_identifier)
        _split_endpoint_identifier(rule.target_identifier)
        key = (rule.source_identifier.lower(), rule.target_identifier.lower())
        rule_index[key] = rule
        rules_by_target.setdefault(rule.target_identifier.lower(), []).append(rule)

    for dtag in request.declared_tags:
        _split_endpoint_identifier(dtag.endpoint_identifier)

    release_digest = request.mapping_release.canonical_digest()
    if (
        request.mapping_release.expected_digest is not None
        and request.mapping_release.expected_digest != release_digest
    ):
        raise SemanticLineageError(
            "SEMANTIC_UPSTREAM_DIGEST_MISMATCH",
            preserved_release_ref=prior_ref,
        )

    upstream_refs.append(
        UpstreamArtifactRef(
            artifact_id=request.mapping_release.release_id,
            schema_version="mapping-release/v1",
            artifact_digest=release_digest,
            role="mapping_release",
        )
    )

    units = list(request.units)
    if request.dbt_snapshot is not None:
        snap = request.dbt_snapshot
        dbt_digest = snap.snapshot_id if _SHA256_PREFIX_RE.fullmatch(snap.snapshot_id) else compute_semantic_digest(snap.model_dump(mode="json"))
        expected_dbt = request.verified_upstream_digests.get(snap.evidence_id)
        if expected_dbt is not None and expected_dbt != dbt_digest:
            raise SemanticLineageError(
                "SEMANTIC_UPSTREAM_DIGEST_MISMATCH",
                preserved_release_ref=prior_ref,
            )
        upstream_refs.append(
            UpstreamArtifactRef(
                artifact_id=snap.evidence_id,
                schema_version=snap.contract_version,
                artifact_digest=dbt_digest,
                role="dbt_snapshot",
            )
        )
        units.extend(_build_units_from_dbt_snapshot(snap, request.dbt_compiled_sql))

    if prior_ref is not None:
        upstream_refs.append(prior_ref)

    if not units:
        raise SemanticLineageError("SEMANTIC_MISSING_EVIDENCE_INPUT", preserved_release_ref=prior_ref)

    backend = get_backend("polyglot-sql")
    if backend.version == "unavailable":
        raise SemanticLineageError("SEMANTIC_PARSER_UNAVAILABLE", preserved_release_ref=prior_ref)

    catalog_lookup = _normalize_catalog_lookup(request.catalog_schema)
    endpoint_roles: dict[str, Literal["source", "target", "intermediate"]] = {}
    endpoint_canonical: dict[str, str] = {}

    def register_endpoint(identifier: str, role: Literal["source", "target"]) -> None:
        low = identifier.lower()
        endpoint_canonical.setdefault(low, identifier)
        prev = endpoint_roles.get(low)
        if prev is None:
            endpoint_roles[low] = role
        elif prev != role:
            endpoint_roles[low] = "intermediate"

    for rule in request.mapping_release.rules:
        register_endpoint(rule.source_identifier, "source")
        register_endpoint(rule.target_identifier, "target")
    for dtag in request.declared_tags:
        endpoint_canonical.setdefault(dtag.endpoint_identifier.lower(), dtag.endpoint_identifier)
        endpoint_roles.setdefault(dtag.endpoint_identifier.lower(), "source")

    evidence_items: list[TransformationEvidence] = []
    diagnostics: list[SemanticDiagnostic] = []
    any_unknown = False
    active_limits = limits or ExecutionLimits.for_profile("private")

    for unit in sorted(units, key=lambda u: u.unit_id):
        unit_hash = sql_hash(unit.sql)
        try:
            parse_req = ParseColumnRequest(
                dialect=unit.dialect,
                sql=unit.sql,
                defaultSchema=unit.default_schema,
                catalogSchema=request.catalog_schema,
                dialectContext=unit.dialect_context,
            )
        except Exception:
            any_unknown = True
            targets = unit.expected_targets or [f"{unit.unit_id}.__unknown_target__"]
            for tgt in sorted(targets):
                if "." in tgt:
                    register_endpoint(tgt, "target")
                evidence_items.append(
                    TransformationEvidence(
                        unit_id=unit.unit_id,
                        source_identifier=None,
                        target_identifier=tgt,
                        dependency_type="UNKNOWN",
                        relation_kind="UNKNOWN",
                        transform_expression=None,
                        evidence_status="UNKNOWN",
                        sql_hash=unit_hash,
                        mapping_release_id=request.mapping_release.release_id,
                        mapping_rule_id=None,
                        unknown_reasons=["UNSUPPORTED_DIALECT"],
                    )
                )
            diagnostics.append(
                SemanticDiagnostic(
                    code="UNSUPPORTED_DIALECT",
                    severity="UNKNOWN",
                    message="unit dialect is not supported by polyglot-sql",
                    unit_id=unit.unit_id,
                )
            )
            continue

        parsed = backend.parse_column_lineage(parse_req, active_limits)
        if parsed.status != "OK" or not parsed.statements:
            any_unknown = True
            diag_codes = sorted({d.code for d in parsed.diagnostics if d.severity != "INFO"})
            if not catalog_lookup or any(
                c in {"STAR_WITHOUT_SCHEMA", "UNRESOLVED_COLUMN", "TARGET_COLUMNS_UNKNOWN"}
                for c in diag_codes
            ):
                diag_codes = sorted(set(diag_codes) | {"MISSING_SCHEMA"})
            if not diag_codes:
                diag_codes = ["UNPROVEN_STATEMENT"]
            targets = unit.expected_targets or [
                r.target_identifier for r in request.mapping_release.rules
            ] or [f"{unit.unit_id}.__unknown_target__"]
            for tgt in sorted(set(targets)):
                if "." in tgt and not tgt.endswith(".__unknown_target__"):
                    register_endpoint(tgt, "target")
                matched_rules = rules_by_target.get(tgt.lower(), [])
                evidence_items.append(
                    TransformationEvidence(
                        unit_id=unit.unit_id,
                        source_identifier=None,
                        target_identifier=tgt,
                        dependency_type="UNKNOWN",
                        relation_kind="UNKNOWN",
                        transform_expression=None,
                        evidence_status="UNKNOWN",
                        sql_hash=parsed.sqlHash,
                        mapping_release_id=request.mapping_release.release_id,
                        mapping_rule_id=matched_rules[0].rule_id if len(matched_rules) == 1 else None,
                        unknown_reasons=diag_codes,
                    )
                )
            for code in diag_codes:
                diagnostics.append(
                    SemanticDiagnostic(
                        code=code,
                        severity="UNKNOWN",
                        message=f"polyglot-sql could not establish complete lineage ({code})",
                        unit_id=unit.unit_id,
                    )
                )
            continue

        produced_targets: set[str] = set()
        for stmt in parsed.statements:
            for edge in stmt.edges:
                src_id = f"{edge.sourceTable}.{edge.sourceColumn}"
                tgt_id = f"{edge.targetTable}.{edge.targetColumn}"
                register_endpoint(src_id, "source")
                register_endpoint(tgt_id, "target")
                produced_targets.add(tgt_id.lower())

                unknown_reasons: list[str] = []
                if not catalog_lookup:
                    unknown_reasons.append("MISSING_SCHEMA")
                else:
                    if not _is_endpoint_in_catalog(src_id, catalog_lookup):
                        unknown_reasons.append("MISSING_SOURCE_SCHEMA")
                    if not _is_endpoint_in_catalog(tgt_id, catalog_lookup):
                        unknown_reasons.append("MISSING_TARGET_SCHEMA")

                matched_rule = rule_index.get((src_id.lower(), tgt_id.lower()))
                rel_kind: Literal["COPY", "TRANSFORM", "FILTER", "JOIN", "GROUP_BY", "UNKNOWN"] = (
                    edge.relation  # type: ignore[assignment]
                    if edge.relation in {"COPY", "TRANSFORM", "FILTER", "JOIN", "GROUP_BY"}
                    else "UNKNOWN"
                )
                if unknown_reasons:
                    any_unknown = True
                    for reason in unknown_reasons:
                        diagnostics.append(
                            SemanticDiagnostic(
                                code=reason,
                                severity="UNKNOWN",
                                message=f"catalog schema incomplete for transformation edge ({reason})",
                                unit_id=unit.unit_id,
                            )
                        )
                    evidence_items.append(
                        TransformationEvidence(
                            unit_id=unit.unit_id,
                            source_identifier=src_id,
                            target_identifier=tgt_id,
                            dependency_type="UNKNOWN",
                            relation_kind=rel_kind,
                            transform_expression=edge.transformExpr,
                            evidence_status="UNKNOWN",
                            sql_hash=parsed.sqlHash,
                            mapping_release_id=request.mapping_release.release_id if matched_rule else None,
                            mapping_rule_id=matched_rule.rule_id if matched_rule else None,
                            unknown_reasons=sorted(set(unknown_reasons)),
                        )
                    )
                else:
                    evidence_items.append(
                        TransformationEvidence(
                            unit_id=unit.unit_id,
                            source_identifier=src_id,
                            target_identifier=tgt_id,
                            dependency_type=edge.dependencyType,
                            relation_kind=rel_kind,
                            transform_expression=edge.transformExpr,
                            evidence_status="PROVEN",
                            sql_hash=parsed.sqlHash,
                            mapping_release_id=request.mapping_release.release_id if matched_rule else None,
                            mapping_rule_id=matched_rule.rule_id if matched_rule else None,
                            unknown_reasons=[],
                        )
                    )

        for expected_tgt in sorted(unit.expected_targets):
            if expected_tgt.lower() not in produced_targets:
                any_unknown = True
                register_endpoint(expected_tgt, "target")
                matched_rules = rules_by_target.get(expected_tgt.lower(), [])
                evidence_items.append(
                    TransformationEvidence(
                        unit_id=unit.unit_id,
                        source_identifier=None,
                        target_identifier=expected_tgt,
                        dependency_type="UNKNOWN",
                        relation_kind="UNKNOWN",
                        transform_expression=None,
                        evidence_status="UNKNOWN",
                        sql_hash=parsed.sqlHash,
                        mapping_release_id=request.mapping_release.release_id,
                        mapping_rule_id=matched_rules[0].rule_id if len(matched_rules) == 1 else None,
                        unknown_reasons=["EXPECTED_TARGET_UNRESOLVED"],
                    )
                )
                diagnostics.append(
                    SemanticDiagnostic(
                        code="EXPECTED_TARGET_UNRESOLVED",
                        severity="UNKNOWN",
                        message="expected target column has no proven lineage edge",
                        unit_id=unit.unit_id,
                    )
                )

    endpoints: list[SemanticEndpoint] = []
    for low_key in sorted(endpoint_canonical):
        canonical_id = endpoint_canonical[low_key]
        rel_id, col_name = _split_endpoint_identifier(canonical_id)
        schema_known = bool(catalog_lookup) and _is_endpoint_in_catalog(canonical_id, catalog_lookup)
        endpoints.append(
            SemanticEndpoint(
                identifier=canonical_id,
                relation_id=rel_id,
                column_name=col_name,
                role=endpoint_roles.get(low_key, "source"),
                schema_known=schema_known,
            )
        )

    tag_bindings_map: dict[tuple[str, str, str, str, str], SemanticTagBinding] = {}
    for dtag in request.declared_tags:
        b = SemanticTagBinding(
            tag_id=dtag.tag_id,
            tag_namespace=dtag.tag_namespace,
            tag_version=dtag.tag_version,
            endpoint_identifier=dtag.endpoint_identifier,
            binding_source="declared",
        )
        tag_bindings_map[(b.tag_namespace, b.tag_id, b.tag_version, b.endpoint_identifier, b.binding_source)] = b

    for rule in request.mapping_release.rules:
        for tspec in rule.semantic_tags:
            b = SemanticTagBinding(
                tag_id=tspec.tag_id,
                tag_namespace=tspec.tag_namespace,
                tag_version=tspec.tag_version,
                endpoint_identifier=rule.target_identifier,
                binding_source="mapping_rule",
            )
            tag_bindings_map[(b.tag_namespace, b.tag_id, b.tag_version, b.endpoint_identifier, b.binding_source)] = b

    sorted_tags = [tag_bindings_map[k] for k in sorted(tag_bindings_map)]
    sorted_evidence = sorted(
        evidence_items,
        key=lambda e: (
            e.unit_id,
            e.target_identifier,
            e.source_identifier or "",
            e.dependency_type,
            e.relation_kind,
        ),
    )
    dedup_diags: dict[tuple[str, str, str, str], SemanticDiagnostic] = {}
    for d in diagnostics:
        dedup_diags[(d.code, d.severity, d.unit_id or "", d.message)] = d
    sorted_diags = [dedup_diags[k] for k in sorted(dedup_diags)]

    dedup_refs: dict[tuple[str, str, str, str], UpstreamArtifactRef] = {}
    for r in upstream_refs:
        dedup_refs[(r.role, r.artifact_id, r.schema_version, r.artifact_digest)] = r
    sorted_refs = [dedup_refs[k] for k in sorted(dedup_refs)]

    overall_status: Literal["OK", "UNKNOWN"] = "UNKNOWN" if any_unknown else "OK"
    promotion_allowed = overall_status == "OK"
    preserved_ref = prior_ref if not promotion_allowed else None
    created_ts = _normalize_created_at(request.created_at)

    mapping_summary = MappingReleaseSummary(
        release_id=request.mapping_release.release_id,
        release_version=request.mapping_release.release_version,
        release_digest=release_digest,
        rule_count=len(request.mapping_release.rules),
    )

    body_for_digest = {
        "workspace_id": request.workspace_id,
        "schema_version": SEMANTIC_LINEAGE_CONTRACT_VERSION,
        "producer_version": SEMANTIC_LINEAGE_PRODUCER_VERSION,
        "status": overall_status,
        "promotion_allowed": promotion_allowed,
        "preserved_release_ref": preserved_ref.model_dump(mode="json") if preserved_ref else None,
        "upstream_references": [r.model_dump(mode="json") for r in sorted_refs],
        "parser_backend": "polyglot-sql",
        "parser_backend_version": backend.version,
        "mapping_release": mapping_summary.model_dump(mode="json"),
        "endpoints": [ep.model_dump(mode="json") for ep in endpoints],
        "semantic_tags": [tb.model_dump(mode="json") for tb in sorted_tags],
        "transformation_evidence": [ev.model_dump(mode="json") for ev in sorted_evidence],
        "diagnostics": [dg.model_dump(mode="json") for dg in sorted_diags],
        "governance_note": SEMANTIC_GOVERNANCE_NOTE,
    }
    artifact_digest = compute_semantic_digest(body_for_digest)
    artifact_id = f"sem-{artifact_digest.split(':', 1)[1][:16]}"

    return SemanticLineageArtifact(
        workspace_id=request.workspace_id,
        artifact_id=artifact_id,
        artifact_digest=artifact_digest,
        created_at=created_ts,
        status=overall_status,
        promotion_allowed=promotion_allowed,
        preserved_release_ref=preserved_ref,
        upstream_references=sorted_refs,
        parser_backend_version=backend.version,
        mapping_release=mapping_summary,
        endpoints=endpoints,
        semantic_tags=sorted_tags,
        transformation_evidence=sorted_evidence,
        diagnostics=sorted_diags,
    )


def verify_semantic_lineage_artifact(
    artifact: SemanticLineageArtifact | dict[str, Any],
) -> SemanticVerificationResult:
    """Offline deterministic verification of a ``semantic-lineage-extension/v1`` artifact."""
    try:
        parsed = (
            artifact
            if isinstance(artifact, SemanticLineageArtifact)
            else SemanticLineageArtifact.model_validate(artifact)
        )
    except Exception:
        return SemanticVerificationResult(
            verified=False,
            schema_version="unknown",
            expected_digest="",
            computed_digest="",
            reason_codes=["SEMANTIC_SCHEMA_INVALID"],
        )

    body = {
        "workspace_id": parsed.workspace_id,
        "schema_version": parsed.schema_version,
        "producer_version": parsed.producer_version,
        "status": parsed.status,
        "promotion_allowed": parsed.promotion_allowed,
        "preserved_release_ref": (
            parsed.preserved_release_ref.model_dump(mode="json")
            if parsed.preserved_release_ref
            else None
        ),
        "upstream_references": [r.model_dump(mode="json") for r in parsed.upstream_references],
        "parser_backend": parsed.parser_backend,
        "parser_backend_version": parsed.parser_backend_version,
        "mapping_release": parsed.mapping_release.model_dump(mode="json"),
        "endpoints": [ep.model_dump(mode="json") for ep in parsed.endpoints],
        "semantic_tags": [tb.model_dump(mode="json") for tb in parsed.semantic_tags],
        "transformation_evidence": [ev.model_dump(mode="json") for ev in parsed.transformation_evidence],
        "diagnostics": [dg.model_dump(mode="json") for dg in parsed.diagnostics],
        "governance_note": parsed.governance_note,
    }
    computed = compute_semantic_digest(body)
    expected_id = f"sem-{computed.split(':', 1)[1][:16]}"
    reasons: list[str] = []
    if computed != parsed.artifact_digest:
        reasons.append("SEMANTIC_DIGEST_MISMATCH")
    if expected_id != parsed.artifact_id:
        reasons.append("SEMANTIC_ARTIFACT_ID_MISMATCH")
    if parsed.status != "OK" and parsed.promotion_allowed:
        reasons.append("SEMANTIC_UNKNOWN_PROMOTION_FORBIDDEN")
    return SemanticVerificationResult(
        verified=not reasons,
        schema_version=parsed.schema_version,
        expected_digest=parsed.artifact_digest,
        computed_digest=computed,
        reason_codes=reasons,
    )
