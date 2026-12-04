"""OMOP CDM 5.4 domain lineage profile adapter (``omop-lineage-profile/v1``).

Design guarantees (constitution C1-C10 and OpenSpec ``implement-omop-lineage-profile``):

* Consumes an external versioned ``omop-domain-contract/v1`` profile (CDM 5.4), pinned
  dbt ``manifest`` / ``catalog`` / ``run_results`` artifacts, and ``MappingReleaseInput``,
  routing static SQL lineage through ``semantic-lineage-extension/v1`` (``polyglot-sql`` only).
* Resolves field/expression edges, mapping references/versions, and model versions while
  strictly separating ``static_inference`` from ``observed_execution``.
* Observed ``run_results`` statuses are observation-only metadata and never fabricate,
  promote, or suppress static lineage edges. Unknown edges remain explicitly ``UNKNOWN``.
* Zero patient data (PHI), zero clinical rule engine, zero proprietary vocabulary
  distribution, and zero full CDM compliance claim.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .dbt_adapter import DbtAdapterError, DbtProjectAnalysisRequest, DbtProjectSnapshot, analyze_dbt_project
from .limits import ExecutionLimits
from .models import CatalogSchema
from .semantic_lineage import (
    MappingReleaseInput,
    SemanticLineageArtifact,
    SemanticLineageError,
    SemanticLineageRequest,
    SemanticTransformationUnit,
    UpstreamArtifactRef,
    analyze_semantic_lineage,
)

OMOP_PROFILE_CONTRACT_VERSION = "omop-lineage-profile/v1"
OMOP_PROFILE_PRODUCER_VERSION = "0.1.0"
OMOP_PROFILE_ENABLE_ENV = "LINEAGEKIT_OMOP_PROFILE_ENABLED"
EXTERNAL_OMOP_DOMAIN_SCHEMA = "omop-domain-contract/v1"

OMOP_OBSERVED_DISCLAIMER = (
    "Observed dbt run_results are execution telemetry only; they never prove, fabricate, "
    "or invalidate static OMOP field/expression lineage."
)

OMOP_ERROR_MESSAGES: dict[str, str] = {
    "OMOP_PROFILE_DISABLED": "OMOP lineage profile adapter is disabled by configuration",
    "OMOP_UNSUPPORTED_SCHEMA_VERSION": "requested or external OMOP profile schema_version is not supported",
    "OMOP_UNSUPPORTED_CDM_VERSION": "external OMOP domain profile cdm_version must be 5.4",
    "OMOP_WORKSPACE_UNAUTHORIZED": "workspace_id is not authorized for this OMOP lineage scope",
    "OMOP_UPSTREAM_DIGEST_MISMATCH": "external profile or upstream artifact digest verification failed",
    "OMOP_DBT_BUNDLE_INVALID": "dbt manifest/catalog/run_results bundle failed validation",
}

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")
_SELECT_OR_WITH_RE = re.compile(r"^\s*(SELECT|WITH)\b", re.IGNORECASE)


class OmopProfileError(Exception):
    """Sanitized fail-closed error raised on OMOP profile pre-execution validation failure."""

    def __init__(
        self,
        code: str,
        message: str | None = None,
        *,
        preserved_release_ref: UpstreamArtifactRef | None = None,
    ) -> None:
        resolved = message or OMOP_ERROR_MESSAGES.get(code, "OMOP profile validation failed")
        super().__init__(resolved)
        self.code = code
        self.message = resolved
        self.preserved_release_ref = preserved_release_ref


def is_omop_profile_enabled() -> bool:
    raw = (os.environ.get(OMOP_PROFILE_ENABLE_ENV) or "1").strip().lower()
    return raw not in {"0", "false", "no", "off", "disabled"}


def _canonical_bytes(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def compute_omop_digest(payload: Any) -> str:
    return f"sha256:{hashlib.sha256(_canonical_bytes(payload)).hexdigest()}"


class OmopTableContract(BaseModel):
    model_config = ConfigDict(extra="forbid")

    required_fields: list[str] = Field(default_factory=list)
    optional_fields: list[str] = Field(default_factory=list)


class ExternalOmopDomainProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str
    profile_id: str = Field(min_length=1, max_length=128)
    profile_version: str = Field(min_length=1, max_length=64)
    cdm_version: str = Field(min_length=1, max_length=16)
    expected_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    tables: dict[str, OmopTableContract]

    def canonical_digest(self) -> str:
        tables_norm = {
            t_name: {
                "required_fields": sorted(spec.required_fields),
                "optional_fields": sorted(spec.optional_fields),
            }
            for t_name, spec in sorted(self.tables.items())
        }
        return compute_omop_digest(
            {
                "schema_version": self.schema_version,
                "profile_id": self.profile_id,
                "profile_version": self.profile_version,
                "cdm_version": self.cdm_version,
                "tables": tables_norm,
            }
        )


class OmopDbtBundleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(min_length=1, max_length=256)
    revision: str = Field(min_length=1, max_length=256)
    target_id: str = Field(min_length=1, max_length=256)
    dialect: str = Field(min_length=1, max_length=64)
    manifest: dict[str, Any]
    catalog: dict[str, Any] | None = None
    run_results: dict[str, Any] | None = None


class OmopLineageProfileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    workspace_id: str = Field(min_length=1, max_length=128)
    requested_schema_version: str = OMOP_PROFILE_CONTRACT_VERSION
    authorized_workspaces: list[str] | None = None
    created_at: str | None = None
    external_omop_profile: ExternalOmopDomainProfile
    mapping_release: MappingReleaseInput
    dbt_bundle: OmopDbtBundleInput
    prior_accepted_release: UpstreamArtifactRef | None = None


class OmopDomainSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile_id: str
    profile_version: str
    cdm_version: Literal["5.4"] = "5.4"
    profile_digest: str
    table_count: int


class OmopModelDescriptor(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_unique_id: str
    relation_id: str
    omop_table: str | None
    model_version: str
    compiled_sql_sha256: str | None


class OmopFieldEdge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_unique_id: str
    model_version: str
    source_field: str | None
    target_field: str
    omop_table: str
    omop_field: str
    dependency_type: Literal["DIRECT", "INDIRECT", "UNKNOWN"]
    relation_kind: Literal["COPY", "TRANSFORM", "FILTER", "JOIN", "GROUP_BY", "UNKNOWN"]
    transform_expression: str | None = None
    mapping_release_id: str | None = None
    mapping_version: str | None = None
    mapping_rule_id: str | None = None
    evidence_status: Literal["PROVEN", "UNKNOWN"]
    unknown_reasons: list[str] = Field(default_factory=list)


class OmopDeclaredModelEdge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    from_node: str
    to_node: str


class OmopStaticInference(BaseModel):
    model_config = ConfigDict(extra="forbid")

    namespace: Literal["static_inference"] = "static_inference"
    parser_backend: Literal["polyglot-sql"] = "polyglot-sql"
    declared_model_edges: list[OmopDeclaredModelEdge]
    field_edges: list[OmopFieldEdge]


class OmopObservedRun(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_unique_id: str
    execution_status: str
    execution_time_seconds: float | None = None
    observation_only: Literal[True] = True


class OmopObservedExecution(BaseModel):
    model_config = ConfigDict(extra="forbid")

    namespace: Literal["observed_execution"] = "observed_execution"
    observation_only: Literal[True] = True
    disclaimer: str = OMOP_OBSERVED_DISCLAIMER
    runs: list[OmopObservedRun]


class OmopDiagnostic(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str
    severity: Literal["INFO", "UNKNOWN", "ERROR"]
    message: str
    scope_id: str | None = None


class OmopNonClaims(BaseModel):
    model_config = ConfigDict(extra="forbid")

    full_cdm_compliance_claimed: Literal[False] = False
    vocabulary_distribution_claimed: Literal[False] = False
    observed_execution_proves_lineage: Literal[False] = False
    patient_data_present: Literal[False] = False


class OmopLineageProfileArtifact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    workspace_id: str
    schema_version: Literal["omop-lineage-profile/v1"] = OMOP_PROFILE_CONTRACT_VERSION
    artifact_id: str
    artifact_digest: str
    producer_version: str = OMOP_PROFILE_PRODUCER_VERSION
    created_at: str
    status: Literal["OK", "UNKNOWN", "ERROR"]
    promotion_allowed: bool
    preserved_release_ref: UpstreamArtifactRef | None = None
    upstream_references: list[UpstreamArtifactRef]
    domain_profile: OmopDomainSummary
    models: list[OmopModelDescriptor]
    static_inference: OmopStaticInference
    observed_execution: OmopObservedExecution
    diagnostics: list[OmopDiagnostic]
    non_claims: OmopNonClaims = Field(default_factory=OmopNonClaims)


class OmopVerificationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verified: bool
    schema_version: str
    expected_digest: str
    computed_digest: str
    reason_codes: list[str] = Field(default_factory=list)


def _extract_catalog_schema(catalog_obj: dict[str, Any] | None) -> CatalogSchema | None:
    if not catalog_obj:
        return None
    schema_map: dict[str, list[str]] = {}
    for section in ("sources", "nodes"):
        entries = catalog_obj.get(section)
        if not isinstance(entries, dict):
            continue
        for entry in entries.values():
            if not isinstance(entry, dict):
                continue
            meta = entry.get("metadata") or {}
            cols_dict = entry.get("columns") or {}
            schema_name = meta.get("schema")
            table_name = meta.get("name")
            if not table_name or not isinstance(cols_dict, dict):
                continue
            rel_key = f"{schema_name}.{table_name}" if schema_name else str(table_name)
            ordered = sorted(
                cols_dict.values(),
                key=lambda c: (int(c.get("index", 0)) if isinstance(c, dict) else 0),
            )
            col_names = [str(c.get("name")) for c in ordered if isinstance(c, dict) and c.get("name")]
            if col_names:
                schema_map[rel_key] = col_names
    return schema_map or None


def _wrap_dbt_model_sql(relation_id: str, compiled_code: str) -> str:
    stripped = compiled_code.strip().rstrip(";")
    if _SELECT_OR_WITH_RE.match(stripped):
        return f"CREATE TABLE {relation_id} AS {stripped}"
    return stripped


def describe_omop_profile_contract() -> dict[str, Any]:
    return {
        "schema_version": OMOP_PROFILE_CONTRACT_VERSION,
        "producer_version": OMOP_PROFILE_PRODUCER_VERSION,
        "enabled": is_omop_profile_enabled(),
        "required_external_profile": EXTERNAL_OMOP_DOMAIN_SCHEMA,
        "supported_cdm_versions": ["5.4"],
        "parser_backend": "polyglot-sql",
        "full_cdm_compliance_claimed": False,
        "vocabulary_distribution_claimed": False,
    }


def analyze_omop_lineage_profile(
    request: OmopLineageProfileRequest,
    *,
    limits: ExecutionLimits | None = None,
) -> OmopLineageProfileArtifact:
    """Resolve OMOP CDM 5.4 static field/expression lineage and separate observed execution."""
    prior_ref = request.prior_accepted_release
    if not is_omop_profile_enabled():
        raise OmopProfileError("OMOP_PROFILE_DISABLED", preserved_release_ref=prior_ref)

    if request.requested_schema_version != OMOP_PROFILE_CONTRACT_VERSION:
        raise OmopProfileError("OMOP_UNSUPPORTED_SCHEMA_VERSION", preserved_release_ref=prior_ref)

    if not _SAFE_ID_RE.fullmatch(request.workspace_id) or "@" in request.workspace_id:
        raise OmopProfileError("OMOP_WORKSPACE_UNAUTHORIZED", preserved_release_ref=prior_ref)

    if request.authorized_workspaces is not None and request.workspace_id not in set(
        request.authorized_workspaces
    ):
        raise OmopProfileError("OMOP_WORKSPACE_UNAUTHORIZED", preserved_release_ref=prior_ref)

    ext = request.external_omop_profile
    if ext.schema_version != EXTERNAL_OMOP_DOMAIN_SCHEMA:
        raise OmopProfileError("OMOP_UNSUPPORTED_SCHEMA_VERSION", preserved_release_ref=prior_ref)
    if ext.cdm_version != "5.4":
        raise OmopProfileError("OMOP_UNSUPPORTED_CDM_VERSION", preserved_release_ref=prior_ref)

    profile_digest = ext.canonical_digest()
    if ext.expected_digest is not None and ext.expected_digest != profile_digest:
        raise OmopProfileError("OMOP_UPSTREAM_DIGEST_MISMATCH", preserved_release_ref=prior_ref)

    # Analyze dbt manifest/catalog/run_results via dbt-project-analysis/v1.
    inline_artifacts: dict[str, str | bytes] = {"manifest": json.dumps(request.dbt_bundle.manifest)}
    if request.dbt_bundle.catalog is not None:
        inline_artifacts["catalog"] = json.dumps(request.dbt_bundle.catalog)
    if request.dbt_bundle.run_results is not None:
        inline_artifacts["run_results"] = json.dumps(request.dbt_bundle.run_results)

    try:
        dbt_snap: DbtProjectSnapshot = analyze_dbt_project(
            DbtProjectAnalysisRequest(
                project_id=request.dbt_bundle.project_id,
                revision=request.dbt_bundle.revision,
                target_id=request.dbt_bundle.target_id,
                dialect=request.dbt_bundle.dialect,
                artifacts=inline_artifacts,
                completeness_declaration="complete" if request.dbt_bundle.catalog else "unknown",
            ),
            execution_limits=limits,
        )
    except DbtAdapterError as exc:
        raise OmopProfileError("OMOP_DBT_BUNDLE_INVALID", exc.message, preserved_release_ref=prior_ref) from exc

    catalog_schema = _extract_catalog_schema(request.dbt_bundle.catalog)
    manifest_nodes = request.dbt_bundle.manifest.get("nodes") or {}

    models: list[OmopModelDescriptor] = []
    model_by_unit: dict[str, OmopModelDescriptor] = {}
    semantic_units: list[SemanticTransformationUnit] = []
    diagnostics: list[OmopDiagnostic] = []
    any_unknown = False

    for dbt_node in sorted(dbt_snap.nodes, key=lambda n: n.unique_id):
        if dbt_node.resource_type != "model" or not dbt_node.supported:
            continue
        raw_node = manifest_nodes.get(dbt_node.unique_id) or {}
        schema_name = raw_node.get("schema") or (dbt_node.relation.schema_name if dbt_node.relation else None)
        ident = raw_node.get("alias") or raw_node.get("name") or dbt_node.unique_id
        rel_id = f"{schema_name}.{ident}" if schema_name else str(ident)
        table_short = str(ident).lower()
        omop_table = table_short if table_short in ext.tables else None
        model_ver = str(dbt_node.version) if dbt_node.version is not None else "unversioned"
        desc = OmopModelDescriptor(
            model_unique_id=dbt_node.unique_id,
            relation_id=rel_id,
            omop_table=omop_table,
            model_version=model_ver,
            compiled_sql_sha256=dbt_node.compiled_sql_sha256,
        )
        models.append(desc)
        model_by_unit[dbt_node.unique_id] = desc

        expected_targets: list[str] = []
        if omop_table is not None:
            for req_field in ext.tables[omop_table].required_fields:
                expected_targets.append(f"{rel_id}.{req_field}")

        compiled_code = raw_node.get("compiled_code")
        if not isinstance(compiled_code, str) or not compiled_code.strip():
            any_unknown = True
            diagnostics.append(
                OmopDiagnostic(
                    code="MISSING_COMPILED_SQL",
                    severity="UNKNOWN",
                    message="dbt model has no compiled_code; OMOP edges remain UNKNOWN",
                    scope_id=dbt_node.unique_id,
                )
            )
            continue

        wrapped_sql = _wrap_dbt_model_sql(rel_id, compiled_code)
        semantic_units.append(
            SemanticTransformationUnit(
                unit_id=dbt_node.unique_id,
                dialect=request.dbt_bundle.dialect,
                sql=wrapped_sql,
                expected_targets=sorted(expected_targets),
            )
        )

    ext_ref = UpstreamArtifactRef(
        artifact_id=ext.profile_id,
        schema_version=ext.schema_version,
        artifact_digest=profile_digest,
        role="external_profile",
    )

    try:
        sem_artifact: SemanticLineageArtifact = analyze_semantic_lineage(
            SemanticLineageRequest(
                workspace_id=request.workspace_id,
                authorized_workspaces=request.authorized_workspaces,
                created_at=request.created_at,
                catalog_schema=catalog_schema,
                mapping_release=request.mapping_release,
                units=semantic_units,
                upstream_references=[ext_ref],
                prior_accepted_release=prior_ref,
            ),
            limits=limits,
        )
    except SemanticLineageError as exc:
        raise OmopProfileError(exc.code, exc.message, preserved_release_ref=prior_ref) from exc

    if sem_artifact.status != "OK":
        any_unknown = True

    field_edges: list[OmopFieldEdge] = []
    proven_by_omop_table: dict[str, set[str]] = {}
    for ev in sem_artifact.transformation_evidence:
        mdesc = model_by_unit.get(ev.unit_id)
        if mdesc is None or mdesc.omop_table is None:
            continue
        tgt_parts = ev.target_identifier.split(".")
        omop_field = tgt_parts[-1]
        if ev.evidence_status == "PROVEN":
            proven_by_omop_table.setdefault(mdesc.omop_table, set()).add(omop_field)
        else:
            any_unknown = True
        field_edges.append(
            OmopFieldEdge(
                model_unique_id=mdesc.model_unique_id,
                model_version=mdesc.model_version,
                source_field=ev.source_identifier,
                target_field=ev.target_identifier,
                omop_table=mdesc.omop_table,
                omop_field=omop_field,
                dependency_type=ev.dependency_type,
                relation_kind=ev.relation_kind,
                transform_expression=ev.transform_expression,
                mapping_release_id=ev.mapping_release_id,
                mapping_version=(
                    request.mapping_release.release_version if ev.mapping_release_id else None
                ),
                mapping_rule_id=ev.mapping_rule_id,
                evidence_status=ev.evidence_status,
                unknown_reasons=list(ev.unknown_reasons),
            )
        )

    for mdesc in models:
        if mdesc.omop_table is None:
            continue
        req_fields = ext.tables[mdesc.omop_table].required_fields
        covered = proven_by_omop_table.get(mdesc.omop_table, set())
        existing_unknown_targets = {
            fe.omop_field for fe in field_edges if fe.model_unique_id == mdesc.model_unique_id
        }
        for rf in sorted(req_fields):
            if rf not in covered:
                any_unknown = True
                if rf not in existing_unknown_targets:
                    field_edges.append(
                        OmopFieldEdge(
                            model_unique_id=mdesc.model_unique_id,
                            model_version=mdesc.model_version,
                            source_field=None,
                            target_field=f"{mdesc.relation_id}.{rf}",
                            omop_table=mdesc.omop_table,
                            omop_field=rf,
                            dependency_type="UNKNOWN",
                            relation_kind="UNKNOWN",
                            evidence_status="UNKNOWN",
                            unknown_reasons=["REQUIRED_OMOP_FIELD_UNRESOLVED"],
                        )
                    )
                diagnostics.append(
                    OmopDiagnostic(
                        code="REQUIRED_OMOP_FIELD_UNRESOLVED",
                        severity="UNKNOWN",
                        message=f"required OMOP CDM 5.4 field {mdesc.omop_table}.{rf} is not statically proven",
                        scope_id=mdesc.model_unique_id,
                    )
                )

    for sdiag in sem_artifact.diagnostics:
        diagnostics.append(
            OmopDiagnostic(
                code=sdiag.code,
                severity=sdiag.severity,
                message=sdiag.message,
                scope_id=sdiag.unit_id,
            )
        )

    declared_edges = sorted(
        [
            OmopDeclaredModelEdge(from_node=e.from_node, to_node=e.to_node)
            for e in dbt_snap.edges.declared
        ],
        key=lambda x: (x.from_node, x.to_node),
    )
    sorted_field_edges = sorted(
        field_edges,
        key=lambda e: (
            e.model_unique_id,
            e.target_field,
            e.source_field or "",
            e.dependency_type,
            e.relation_kind,
        ),
    )

    observed_runs = [
        OmopObservedRun(
            node_unique_id=uid,
            execution_status=run.status,
            execution_time_seconds=run.execution_time_seconds,
        )
        for uid, run in sorted(dbt_snap.observed.run_results.items())
    ]

    upstream_refs: list[UpstreamArtifactRef] = [
        ext_ref,
        UpstreamArtifactRef(
            artifact_id=dbt_snap.evidence_id,
            schema_version=dbt_snap.contract_version,
            artifact_digest=dbt_snap.snapshot_id,
            role="dbt_snapshot",
        ),
        UpstreamArtifactRef(
            artifact_id=sem_artifact.artifact_id,
            schema_version=sem_artifact.schema_version,
            artifact_digest=sem_artifact.artifact_digest,
            role="external_profile",
        ),
        UpstreamArtifactRef(
            artifact_id=sem_artifact.mapping_release.release_id,
            schema_version="mapping-release/v1",
            artifact_digest=sem_artifact.mapping_release.release_digest,
            role="mapping_release",
        ),
    ]
    if prior_ref is not None:
        upstream_refs.append(prior_ref)

    dedup_diags: dict[tuple[str, str, str, str], OmopDiagnostic] = {}
    for d in diagnostics:
        dedup_diags[(d.code, d.severity, d.scope_id or "", d.message)] = d
    sorted_diags = [dedup_diags[k] for k in sorted(dedup_diags)]

    overall_status: Literal["OK", "UNKNOWN"] = "UNKNOWN" if any_unknown else "OK"
    promotion_allowed = overall_status == "OK"
    preserved_ref = prior_ref if not promotion_allowed else None
    created_ts = request.created_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    domain_summary = OmopDomainSummary(
        profile_id=ext.profile_id,
        profile_version=ext.profile_version,
        profile_digest=profile_digest,
        table_count=len(catalog_schema) if catalog_schema else len(models),
    )
    static_block = OmopStaticInference(
        declared_model_edges=declared_edges,
        field_edges=sorted_field_edges,
    )
    observed_block = OmopObservedExecution(runs=observed_runs)
    non_claims = OmopNonClaims()

    body = {
        "workspace_id": request.workspace_id,
        "schema_version": OMOP_PROFILE_CONTRACT_VERSION,
        "producer_version": OMOP_PROFILE_PRODUCER_VERSION,
        "status": overall_status,
        "promotion_allowed": promotion_allowed,
        "preserved_release_ref": preserved_ref.model_dump(mode="json") if preserved_ref else None,
        "upstream_references": [r.model_dump(mode="json") for r in upstream_refs],
        "domain_profile": domain_summary.model_dump(mode="json"),
        "models": [m.model_dump(mode="json") for m in models],
        "static_inference": static_block.model_dump(mode="json"),
        "observed_execution": observed_block.model_dump(mode="json"),
        "diagnostics": [dg.model_dump(mode="json") for dg in sorted_diags],
        "non_claims": non_claims.model_dump(mode="json"),
    }
    artifact_digest = compute_omop_digest(body)
    artifact_id = f"omop-{artifact_digest.split(':', 1)[1][:16]}"

    return OmopLineageProfileArtifact(
        workspace_id=request.workspace_id,
        artifact_id=artifact_id,
        artifact_digest=artifact_digest,
        created_at=created_ts,
        status=overall_status,
        promotion_allowed=promotion_allowed,
        preserved_release_ref=preserved_ref,
        upstream_references=upstream_refs,
        domain_profile=domain_summary,
        models=models,
        static_inference=static_block,
        observed_execution=observed_block,
        diagnostics=sorted_diags,
        non_claims=non_claims,
    )


def verify_omop_lineage_artifact(
    artifact: OmopLineageProfileArtifact | dict[str, Any],
) -> OmopVerificationResult:
    try:
        parsed = (
            artifact
            if isinstance(artifact, OmopLineageProfileArtifact)
            else OmopLineageProfileArtifact.model_validate(artifact)
        )
    except Exception:
        return OmopVerificationResult(
            verified=False,
            schema_version="unknown",
            expected_digest="",
            computed_digest="",
            reason_codes=["OMOP_SCHEMA_INVALID"],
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
        "domain_profile": parsed.domain_profile.model_dump(mode="json"),
        "models": [m.model_dump(mode="json") for m in parsed.models],
        "static_inference": parsed.static_inference.model_dump(mode="json"),
        "observed_execution": parsed.observed_execution.model_dump(mode="json"),
        "diagnostics": [dg.model_dump(mode="json") for dg in parsed.diagnostics],
        "non_claims": parsed.non_claims.model_dump(mode="json"),
    }
    computed = compute_omop_digest(body)
    expected_id = f"omop-{computed.split(':', 1)[1][:16]}"
    reasons: list[str] = []
    if computed != parsed.artifact_digest:
        reasons.append("OMOP_DIGEST_MISMATCH")
    if expected_id != parsed.artifact_id:
        reasons.append("OMOP_ARTIFACT_ID_MISMATCH")
    if parsed.status != "OK" and parsed.promotion_allowed:
        reasons.append("OMOP_UNKNOWN_PROMOTION_FORBIDDEN")
    return OmopVerificationResult(
        verified=not reasons,
        schema_version=parsed.schema_version,
        expected_digest=parsed.artifact_digest,
        computed_digest=computed,
        reason_codes=reasons,
    )
