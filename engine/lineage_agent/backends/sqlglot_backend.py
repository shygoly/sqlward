from __future__ import annotations

import sqlglot

from ..limits import ExecutionLimits
from ..models import ParseColumnRequest, ParseColumnResponse
from .. import parser as production_parser
from .base import BackendKind, ShadowObservation


class SqlglotBackend:
    kind: BackendKind = "sqlglot"

    @property
    def version(self) -> str:
        return getattr(sqlglot, "__version__", "unknown")

    def parse_column_lineage(
        self,
        request: ParseColumnRequest,
        limits: ExecutionLimits | None = None,
    ) -> ParseColumnResponse:
        return production_parser.parse_column_lineage_sqlglot(request, limits)

    def shadow_observe(
        self,
        request: ParseColumnRequest,
        limits: ExecutionLimits | None = None,
    ) -> ShadowObservation:
        response = self.parse_column_lineage(request, limits)
        return ShadowObservation(
            backend=self.kind,
            backendVersion=self.version,
            parseOk=response.status != "ERROR",
            statementCount=len(response.statements),
            errorCode=response.diagnostics[0].code if response.diagnostics else None,
            errorMessage=response.diagnostics[0].message if response.diagnostics else None,
            details={"status": response.status, "sqlHash": response.sqlHash},
        )
