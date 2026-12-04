"""Request, response, versioned evidence, and sanitized HTTP error contracts."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, StrictBool, field_validator

from .dialects import SUPPORTED_DIALECTS, normalize_dialect


class CatalogTableSchema(BaseModel):
    model_config = ConfigDict(extra="forbid")

    columns: list[str]
    complete: StrictBool


CatalogSchema = dict[str, list[str] | CatalogTableSchema]


class DialectContext(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lowerCaseTableNames: Annotated[int, Field(strict=True, ge=0, le=2)] | None = None
    collation: Literal["Latin1_General_100_BIN2", "Latin1_General_100_CI_AS"] | None = None


class ParseColumnRequest(BaseModel):
    dialect: str = Field(description=f"SQL dialect. One of: {', '.join(SUPPORTED_DIALECTS)}")
    sql: str = Field(
        min_length=1,
        max_length=2_000_000,
        description="SQL statement or script to analyze statically (never executed).",
    )
    defaultSchema: str | None = Field(
        default=None,
        description="Optional default schema applied to unqualified table references.",
    )
    catalogSchema: CatalogSchema | None = Field(
        default=None,
        description="Ordered complete column lists or explicit complete/partial table entries.",
    )

    dialectContext: DialectContext | None = Field(
        default=None, description="Explicit database identifier settings, when known.",
    )

    @field_validator("dialect")
    @classmethod
    def _check_dialect(cls, value: str) -> str:
        normalized = normalize_dialect(value)
        if normalized is None:
            raise ValueError(f"unsupported dialect, expected one of {list(SUPPORTED_DIALECTS)}")
        return normalized


class ColumnEdge(BaseModel):
    sourceTable: str
    sourceColumn: str
    targetTable: str
    targetColumn: str
    dependencyType: Literal["DIRECT", "INDIRECT"]
    relation: str = Field(
        description="DIRECT: COPY | TRANSFORM; INDIRECT: FILTER | JOIN | GROUP_BY",
    )
    transformExpr: str | None = None
    maskingApplied: bool = Field(
        default=False,
        description="Syntactic detection of masking/hashing function wrappers only; NOT proof of anonymization.",
    )


class StatementLineage(BaseModel):
    targetTable: str
    edges: list[ColumnEdge] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class Diagnostic(BaseModel):
    code: str
    severity: Literal["INFO", "INCONCLUSIVE", "ERROR"]
    message: str
    statementIndex: int | None = None


class ParseEvidence(BaseModel):
    """Versioned, backward-compatible reproducibility metadata (v1.2).

    IMPORTANT:
    * SHA-256 hashes are reproducibility fingerprints, NOT anonymization or correctness proof.
    * Never contains raw SQL text, raw defaultSchema, or raw catalogSchema names.
    """

    evidenceVersion: str = Field(default="1.2")
    contractVersion: str = Field(default="1.0.0")
    parserVersion: str
    sqlglotVersion: str
    dependencyLockDigest: str
    buildSourceIdentity: str = Field(
        default="unverified",
        description="Package/build source identity when bundled; never fabricated.",
    )
    dialect: str
    identifierPolicy: str = Field(
        description="Documented dialect-specific identifier folding and quoting policy.",
    )
    dialectContext: DialectContext | None = None
    profile: Literal["private", "public"] = "private"
    defaultSchemaState: Literal["absent", "empty", "provided"] = "absent"
    defaultSchemaSha256: str | None = Field(
        default=None,
        description="SHA-256 fingerprint of effective defaultSchema when provided (not anonymization).",
    )
    catalogSchemaState: Literal["absent", "empty", "provided"] = "absent"
    schemaSha256: str | None = Field(
        default=None,
        description="Canonical quote/case/order-preserving SHA-256 fingerprint of catalogSchema.",
    )
    inputSha256: str = Field(
        description="SHA-256 fingerprint of SQL input for reproducibility (NOT anonymization).",
    )
    effectiveLimits: dict[str, int | float | bool | str] = Field(default_factory=dict)
    effectiveLimitsSha256: str = Field(
        description="Canonical SHA-256 fingerprint of effective execution limits.",
    )
    contextSha256: str = Field(
        description="Canonical SHA-256 over input, effective schema/defaultSchema, dialect policy, limits, and build provenance.",
    )
    statementCount: int = 0
    diagnosticCodes: list[str] = Field(default_factory=list)
    runtimeEnvironment: dict[str, str] | None = Field(
        default=None,
        description="Non-sensitive runtime metadata recorded on resource/worker failure paths (excluded from contextSha256).",
    )


class ParseColumnResponse(BaseModel):
    # Internal backend marker for tests/diagnostics; never serialized into the contract.
    _backend: str = PrivateAttr(default="sqlglot")

    status: Literal["OK", "INCONCLUSIVE", "ERROR"]
    sqlHash: str
    statements: list[StatementLineage] = Field(default_factory=list)
    diagnostics: list[Diagnostic] = Field(default_factory=list)
    evidence: ParseEvidence | None = Field(
        default=None,
        description="Optional backward-compatible versioned parse evidence envelope.",
    )


class ErrorResponse(BaseModel):
    """Sanitized HTTP error envelope for 413, 429, and 500 responses (never echoes raw SQL)."""

    status: Literal["ERROR"] = "ERROR"
    code: str
    message: str


class ValidationErrorItem(BaseModel):
    """Sanitized validation issue item (omits raw 'input' to avoid echoing SQL)."""

    loc: list[str | int]
    type: str
    msg: str


class SanitizedValidationErrorResponse(BaseModel):
    """Sanitized HTTP 422 response schema matching the actual FastAPI exception handler."""

    status: Literal["ERROR"] = "ERROR"
    code: Literal["VALIDATION_ERROR"] = "VALIDATION_ERROR"
    message: str = "request validation failed"
    detail: list[ValidationErrorItem]


class DialectsResponse(BaseModel):
    """Read-only discovery contract for supported SQL dialects and identifier policies."""

    dialects: list[str]
    identifierPolicies: dict[str, str]


class ContractMetadataResponse(BaseModel):
    """Read-only versioned product contract metadata shared across CLI, HTTP, and SDK."""

    contractVersion: str
    evidenceVersion: str
    parserVersion: str
    dialects: list[str]
    profiles: list[Literal["private", "public"]]
