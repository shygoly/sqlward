from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from ..limits import ExecutionLimits
from ..models import ParseColumnRequest, ParseColumnResponse

BackendKind = Literal["sqlglot", "polyglot-sql"]


@dataclass(frozen=True)
class ShadowObservation:
    """Non-authoritative observation from a shadow/oracle backend."""

    backend: BackendKind
    backendVersion: str
    parseOk: bool
    statementCount: int = 0
    errorCode: str | None = None
    errorMessage: str | None = None
    notes: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)


class ParseBackend(Protocol):
    kind: BackendKind

    @property
    def version(self) -> str: ...

    def parse_column_lineage(
        self,
        request: ParseColumnRequest,
        limits: ExecutionLimits | None = None,
    ) -> ParseColumnResponse: ...

    def shadow_observe(
        self,
        request: ParseColumnRequest,
        limits: ExecutionLimits | None = None,
    ) -> ShadowObservation: ...
