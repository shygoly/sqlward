"""Legacy read-only MCP import path (polyglot-workflow-security task 4.3).

The supported surface is the versioned stdio adapter in
``lineage_agent.mcp_server`` (``mcp-tools/v1``); this package re-exports it for
existing callers. It is a compatibility path, not a second implementation.
"""

from .tools import MCP_TOOLS, McpAuthContext, McpToolResult, content_digest, handle_mcp_tool

__all__ = [
    "MCP_TOOLS",
    "McpAuthContext",
    "McpToolResult",
    "content_digest",
    "handle_mcp_tool",
]
