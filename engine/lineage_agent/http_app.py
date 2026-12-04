"""FastAPI HTTP adapter for the standalone column-level SQL lineage parser.

Enforces pre-decode HTTP body limits (including chunked/streamed requests without Content-Length),
concurrency bounds, documented OpenAPI response schemas for 200/413/422/429/500, sanitized
validation errors (never echoing raw SQL), and non-leaking structured request logs.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Callable

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse

from .contracts import build_contract_metadata, build_dialects_response
from .limits import ExecutionLimits
from .models import (
    ContractMetadataResponse,
    DialectsResponse,
    ErrorResponse,
    ParseColumnRequest,
    ParseColumnResponse,
    SanitizedValidationErrorResponse,
    ValidationErrorItem,
)
from .parser import CONTRACT_VERSION, PARSER_VERSION
from .worker import CapacityLimiter, ConcurrencyLimitError, execute_parse
from .workflow.evidence import (
    WorkflowEvidenceBundle,
    WorkflowEvidenceVerification,
    export_workflow_evidence,
    verify_workflow_evidence,
)
from .workflow.graph import GraphSnapshot
from .workflow.impact import (
    TransitiveImpactRequest,
    TransitiveImpactResult,
    evaluate_transitive_impact,
)
from pydantic import BaseModel

logger = logging.getLogger("lineage_agent.http")

TenantResolver = Callable[[Request], str | None]


class WorkflowImpactHttpResponse(BaseModel):
    impact: TransitiveImpactResult
    evidence: WorkflowEvidenceBundle


class WorkflowEvidenceVerifyHttpRequest(BaseModel):
    bundle: WorkflowEvidenceBundle
    baseGraph: GraphSnapshot | None = None
    headGraph: GraphSnapshot | None = None
    replayRequest: TransitiveImpactRequest | None = None


class _PayloadTooLargeError(Exception):
    pass


class BodySizeLimitMiddleware:
    """Pure ASGI middleware rejecting oversized request bodies BEFORE JSON decoding.

    Handles both Content-Length requests and streamed/chunked bodies without Content-Length,
    stopping reads as soon as ``max_body_bytes`` is exceeded so FastAPI never decodes oversized input.
    """

    def __init__(self, app: Any, max_body_bytes: int) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        for header_name, header_val in scope.get("headers") or []:
            if header_name.lower() == b"content-length":
                try:
                    content_length = int(header_val.decode("ascii").strip())
                except ValueError:
                    content_length = 0
                if content_length > self.max_body_bytes:
                    await self._send_413(send)
                    return

        method = str(scope.get("method", "GET")).upper()
        if method in {"GET", "HEAD", "OPTIONS"}:
            await self.app(scope, receive, send)
            return

        chunks: list[bytes] = []
        received_bytes = 0
        while True:
            message = await receive()
            msg_type = message.get("type")
            if msg_type == "http.disconnect":
                return
            if msg_type == "http.request":
                chunk = message.get("body", b"")
                if chunk:
                    received_bytes += len(chunk)
                    if received_bytes > self.max_body_bytes:
                        await self._send_413(send)
                        return
                    chunks.append(chunk)
                if not message.get("more_body", False):
                    break

        full_body = b"".join(chunks)
        sent_body = False

        async def replay_receive() -> dict[str, Any]:
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": full_body, "more_body": False}
            return {"type": "http.disconnect"}

        await self.app(scope, replay_receive, send)

    async def _send_413(self, send: Any) -> None:
        payload = ErrorResponse(
            code="PAYLOAD_TOO_LARGE",
            message=f"request body exceeds limit ({self.max_body_bytes} bytes)",
        )
        resp = JSONResponse(status_code=413, content=payload.model_dump())
        await resp({"type": "http"}, None, send)


_REQUEST_FIELDS = {"dialect", "sql", "defaultSchema", "catalogSchema", "dialectContext"}


def _safe_validation_issue(err: dict[str, Any]) -> ValidationErrorItem:
    loc = err.get("loc", ())
    safe_loc = ["body"]
    if len(loc) > 1 and loc[0] == "body" and loc[1] in _REQUEST_FIELDS:
        safe_loc.append(loc[1])
    if err.get("type") == "json_invalid":
        return ValidationErrorItem(loc=safe_loc, type="json_invalid", msg="invalid JSON request body")
    return ValidationErrorItem(loc=safe_loc, type="validation_error", msg="invalid request field")


def create_app(limits: ExecutionLimits | None = None, *, tenant_resolver: TenantResolver | None = None) -> FastAPI:
    """Build the HTTP adapter.

    ``tenant_resolver`` is an adapter hook: it must return an identity derived from an
    authenticated request (for example a verified gateway header). The engine never treats a
    raw client-supplied header as a tenant identity on its own. When omitted, all callers share
    one admission bucket.
    """
    active_limits = limits or ExecutionLimits.from_env()
    admission = CapacityLimiter(active_limits.max_concurrency, active_limits.effective_tenant_concurrency())

    application = FastAPI(
        title="lineageAgent Column Lineage API",
        version=PARSER_VERSION,
        description=(
            "Stateless, offline column-level SQL lineage parser (SQLGlot). "
            "Never executes SQL and never connects to any database. "
            f"Contract version: {CONTRACT_VERSION}."
        ),
    )
    application.state.limits = active_limits
    application.add_middleware(BodySizeLimitMiddleware, max_body_bytes=active_limits.max_http_body_bytes)

    @application.exception_handler(RequestValidationError)
    async def _validation_error_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
        # Strip 'input' to guarantee raw SQL / sensitive literals are never echoed in 422 responses.
        items = [_safe_validation_issue(err) for err in exc.errors()[:32]]
        payload = SanitizedValidationErrorResponse(detail=items)
        logger.warning("request validation failed count=%d", len(items))
        return JSONResponse(status_code=422, content=payload.model_dump())

    @application.exception_handler(ConcurrencyLimitError)
    async def _concurrency_handler(_request: Request, _exc: ConcurrencyLimitError) -> JSONResponse:
        logger.warning("concurrency limit reached profile=%s", active_limits.profile)
        payload = ErrorResponse(
            code="CONCURRENCY_LIMIT_EXCEEDED",
            message="parser concurrency limit reached; retry later",
        )
        return JSONResponse(status_code=429, content=payload.model_dump())

    def _internal_error() -> JSONResponse:
        logger.error("unexpected parser error")
        payload = ErrorResponse(
            code="INTERNAL_ERROR",
            message="internal parser failure",
        )
        return JSONResponse(status_code=500, content=payload.model_dump())

    @application.get("/health")
    def health() -> dict[str, bool]:
        return {"ok": True}

    @application.get("/v1/dialects", response_model=DialectsResponse)
    def list_dialects() -> DialectsResponse:
        return build_dialects_response()

    @application.get("/v1/contract", response_model=ContractMetadataResponse)
    def contract_metadata() -> ContractMetadataResponse:
        return build_contract_metadata()

    @application.post(
        "/v1/parse/column",
        response_model=ParseColumnResponse,
        responses={
            413: {"model": ErrorResponse, "description": "Request body exceeds configured byte limit"},
            422: {
                "model": SanitizedValidationErrorResponse,
                "description": "Sanitized request validation error (never echoes raw SQL input)",
            },
            429: {"model": ErrorResponse, "description": "Parser concurrency capacity exhausted"},
            500: {"model": ErrorResponse, "description": "Sanitized unexpected internal failure"},
        },
    )
    def parse_column(payload: ParseColumnRequest, request: Request) -> Any:
        started = time.monotonic()
        try:
            tenant_id = tenant_resolver(request) if tenant_resolver is not None else None
            response = execute_parse(
                payload, limits=active_limits, tenant_id=tenant_id, admission=admission,
            )
        except ConcurrencyLimitError:
            raise
        except Exception:
            return _internal_error()
        elapsed_ms = int((time.monotonic() - started) * 1000)
        # Never log raw SQL, identifiers, schema names, tenant identities, or transform expressions.
        logger.info(
            "parse completed dialect=%s profile=%s status=%s statements=%d diagnostics=%s elapsed_ms=%d",
            payload.dialect,
            active_limits.profile,
            response.status,
            len(response.statements),
            [d.code for d in response.diagnostics],
            elapsed_ms,
        )
        return response



    @application.post(
        "/v1/workflow/impact",
        response_model=WorkflowImpactHttpResponse,
    )
    def workflow_impact(payload: TransitiveImpactRequest) -> WorkflowImpactHttpResponse:
        impact = evaluate_transitive_impact(payload)
        bundle = export_workflow_evidence(request=payload, impact=impact)
        return WorkflowImpactHttpResponse(impact=impact, evidence=bundle)

    @application.post(
        "/v1/workflow/evidence/verify",
        response_model=WorkflowEvidenceVerification,
    )
    def workflow_evidence_verify(
        payload: WorkflowEvidenceVerifyHttpRequest,
    ) -> WorkflowEvidenceVerification:
        return verify_workflow_evidence(
            payload.bundle,
            base_graph=payload.baseGraph,
            head_graph=payload.headGraph,
            replay_request=payload.replayRequest,
        )

    def _custom_openapi() -> dict[str, Any]:
        if application.openapi_schema:
            return application.openapi_schema
        schema = get_openapi(
            title=application.title,
            version=application.version,
            description=application.description,
            routes=application.routes,
        )
        schema["info"]["x-contract-version"] = CONTRACT_VERSION
        # Remove unused default FastAPI HTTPValidationError / ValidationError if replaced by sanitized 422
        comps = schema.get("components", {}).get("schemas", {})
        comps.pop("HTTPValidationError", None)
        comps.pop("ValidationError", None)
        application.openapi_schema = schema
        return schema

    application.openapi = _custom_openapi  # type: ignore[method-assign]
    return application


app = create_app()
