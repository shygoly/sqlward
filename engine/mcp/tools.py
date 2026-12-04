"""Legacy in-process MCP shim.

The supported MCP surface is the versioned stdio adapter in
:mod:`lineage_agent.mcp_server` / :mod:`lineage_agent.mcp_tools` (``mcp-tools/v1``).
This module keeps the earlier ``mcp.tools`` import path working for existing
callers and tests. It only translates the legacy ``McpToolResult`` envelope; it
does not duplicate any engine, and the prior tool names are aliases handled by
the canonical tool registry.
"""

from __future__ import annotations

import hashlib
from typing import Any

from pydantic import BaseModel, Field

from lineage_agent.mcp_tools import (
    McpToolError,
    TrustedMcpContext,
    call_tool,
    describe_mcp_tools,
)


class McpAuthContext(BaseModel):
    subject: str = "anonymous"
    tenant: str | None = None
    scopes: list[str] = Field(default_factory=lambda: ["lineage:read"])
    quotaRemaining: int = 100


class McpToolResult(BaseModel):
    ok: bool
    tool: str
    result: dict[str, Any] = Field(default_factory=dict)
    errorCode: str | None = None
    errorMessage: str | None = None


MCP_TOOLS = tuple(
    tool for tool in describe_mcp_tools() if tool["name"] in {"analyze_sql", "trace_column", "assess_change"}
)


def handle_mcp_tool(
    name: str,
    arguments: dict[str, Any],
    auth: McpAuthContext | None = None,
) -> McpToolResult:
    """Dispatch a legacy in-process tool call through the canonical registry."""
    ctx = auth or McpAuthContext()
    if not ctx.scopes:
        return McpToolResult(ok=False, tool=name, errorCode="UNAUTHORIZED", errorMessage="UNAUTHORIZED")
    if ctx.quotaRemaining <= 0:
        return McpToolResult(ok=False, tool=name, errorCode="QUOTA_EXCEEDED", errorMessage="QUOTA_EXCEEDED")

    trusted = TrustedMcpContext(tenant=ctx.tenant, scopes=tuple(ctx.scopes))
    try:
        payload = call_tool(name, arguments, trusted)
    except McpToolError as err:
        return McpToolResult(ok=False, tool=name, errorCode=err.code, errorMessage=err.message)
    return McpToolResult(ok=True, tool=name, result=dict(payload.get("result", {})))


def content_digest(payload: dict[str, Any]) -> str:
    blob = repr(sorted(payload.items())).encode()
    return hashlib.sha256(blob).hexdigest()
