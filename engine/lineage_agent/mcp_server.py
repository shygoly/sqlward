"""Thin JSON-RPC 2.0 stdio adapter for the versioned MCP tool surface.

The adapter is deliberately small and host-agnostic:

* Protocol version is pinned (:data:`lineage_agent.mcp_tools.MCP_PROTOCOL_VERSION`,
  ``2024-11-05``). ``initialize``/``tools/list``/``tools/call``/``ping`` are
  implemented; authenticated remote transport is deferred.
* Newline-delimited JSON-RPC 2.0 over stdio only. Request, SQL and response sizes
  are bounded by the existing :class:`~lineage_agent.limits.ExecutionLimits`.
* Trusted tenant/principal/policy/key context comes from the host, never from
  tool arguments (see :class:`~lineage_agent.mcp_tools.TrustedMcpContext`).
* Cancellation is best effort: ``notifications/cancelled`` is observed by the
  reader thread while a call runs, and a pre-cancelled request is not dispatched.
  A cancellation that arrives after the engine returned is ignored.
* No SQL execution, no second parser, no database, no network. Errors are typed
  and sanitized; no raw SQL, identifiers or tenant values are logged or echoed.
"""

from __future__ import annotations

import json
import queue
import sys
import threading
from dataclasses import dataclass
from typing import Any, Callable, BinaryIO

from .limits import ExecutionLimits
from .mcp_tools import (
    MCP_PROTOCOL_VERSION,
    MCP_SERVER_NAME,
    MCP_TOOLS_CONTRACT_VERSION,
    RPC_INTERNAL_ERROR,
    RPC_INVALID_PARAMS,
    RPC_INVALID_REQUEST,
    RPC_METHOD_NOT_FOUND,
    RPC_PARSE_ERROR,
    RPC_QUOTA_EXCEEDED,
    RPC_REQUEST_CANCELLED,
    RPC_REQUEST_TOO_LARGE,
    McpToolError,
    TrustedMcpContext,
    call_tool,
    describe_mcp_contract,
    describe_mcp_tools,
    tool_error_payload,
    tool_result_text,
)
from .metadata import (
    AuthorizedCatalogAdapter,
    CatalogPayload,
    MetadataProvider,
    MetadataProviderError,
    MetadataScope,
)
from .parser import PARSER_VERSION

MAX_PENDING_CANCELLATIONS = 256


@dataclass(frozen=True)
class RpcFault(Exception):
    """Typed JSON-RPC failure with a stable code and a sanitized message."""

    code: int
    message: str
    data_code: str | None = None

    def envelope(self, request_id: Any) -> dict[str, Any]:
        error: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.data_code:
            error["data"] = {"code": self.data_code}
        return {"jsonrpc": "2.0", "id": request_id, "error": error}


def _id_key(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


def _valid_id(value: Any) -> bool:
    return value is None or isinstance(value, (str, int)) and not isinstance(value, bool)


class ConfiguredCatalogAdapter(AuthorizedCatalogAdapter):
    """Serve one host-configured metadata payload for its exact scope.

    The payload is caller/operator supplied, so the adapter is **not** authorized
    for protected decisions: the provider can only return ``NEED_CONTEXT``. The
    adapter never fetches anything, never opens a connection and never executes
    SQL; its only job is to let the provider validate identity, digest, bounds
    and freshness.
    """

    authorized = False

    def __init__(self, payload: CatalogPayload) -> None:
        if not isinstance(payload, CatalogPayload):
            raise TypeError("payload must be a validated CatalogPayload")
        self._payload = payload
        self._scope = MetadataScope(
            tenant=payload.tenant, target=payload.target, version=payload.version
        )

    @property
    def scope(self) -> MetadataScope:
        return self._scope

    def fetch(self, scope: MetadataScope) -> CatalogPayload:
        if scope != self._scope:
            raise MetadataProviderError(
                "METADATA_UNAUTHORIZED",
                "configured metadata context is bound to a different tenant/target/version scope",
            )
        return self._payload


def build_metadata_provider(
    payload: CatalogPayload,
    *,
    limits: ExecutionLimits | None = None,
) -> tuple[MetadataProvider, MetadataScope]:
    """Build the bounded provider plus the scope a tool should request by default."""
    adapter = ConfiguredCatalogAdapter(payload)
    provider = MetadataProvider(adapter, limits=limits)
    return provider, adapter.scope


class McpServer:
    """One stdio session over a trusted context. Sequential dispatch, best-effort cancel."""

    def __init__(
        self,
        context: TrustedMcpContext,
        *,
        limits: ExecutionLimits | None = None,
        quota: int = 100,
        max_request_bytes: int | None = None,
        stdin: BinaryIO | None = None,
        stdout: BinaryIO | None = None,
    ) -> None:
        if quota < 0:
            raise ValueError("quota must be >= 0")
        self._context = context
        self._limits = limits or context.limits
        self._quota = quota
        self._quota_remaining = quota
        self._max_request_bytes = max_request_bytes or self._limits.max_http_body_bytes
        if self._max_request_bytes < 1:
            raise ValueError("max_request_bytes must be >= 1")
        self._stdin = stdin if stdin is not None else sys.stdin.buffer
        self._stdout = stdout if stdout is not None else sys.stdout.buffer
        self._initialized = False
        self._cancelled: set[str] = set()
        self._cancel_lock = threading.Lock()

    # -- observability -----------------------------------------------------------------

    @property
    def quota_remaining(self) -> int:
        return self._quota_remaining

    @property
    def initialized(self) -> bool:
        return self._initialized

    # -- public entry points -----------------------------------------------------------

    def serve_forever(self) -> int:
        """Read newline-delimited JSON-RPC messages until EOF."""
        messages: queue.Queue[tuple[str, Any]] = queue.Queue()
        stop = threading.Event()

        def reader() -> None:
            while not stop.is_set():
                try:
                    line = self._read_line()
                except _OversizedLine:
                    messages.put(("too_large", None))
                    continue
                if line is None:
                    break
                text = line.strip()
                if not text:
                    continue
                try:
                    message = json.loads(text)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    messages.put(("parse_error", None))
                    continue
                if isinstance(message, dict) and message.get("method") == "notifications/cancelled":
                    params = message.get("params")
                    if isinstance(params, dict) and "requestId" in params:
                        with self._cancel_lock:
                            if len(self._cancelled) >= MAX_PENDING_CANCELLATIONS:
                                # Bounded best-effort state: drop one arbitrary stale id.
                                self._cancelled.pop()
                            self._cancelled.add(_id_key(params.get("requestId")))
                    continue
                messages.put(("message", message))
            messages.put(("eof", None))

        thread = threading.Thread(target=reader, name="mcp-stdio-reader", daemon=True)
        thread.start()
        try:
            while True:
                kind, payload = messages.get()
                if kind == "eof":
                    return 0
                if kind == "parse_error":
                    self._write(RpcFault(RPC_PARSE_ERROR, "parse error").envelope(None))
                    continue
                if kind == "too_large":
                    self._write(
                        RpcFault(RPC_REQUEST_TOO_LARGE, "request exceeds the configured size limit",
                                 "REQUEST_TOO_LARGE").envelope(None)
                    )
                    continue
                response = self.handle(payload)
                if response is not None:
                    self._write(response)
        finally:
            stop.set()

    def handle(
        self,
        message: Any,
        *,
        cancelled: Callable[[Any], bool] | None = None,
    ) -> dict[str, Any] | None:
        """Handle one decoded message. Returns a response dict, or None for notifications."""
        is_cancelled = cancelled or (lambda request_id: self._is_cancelled(request_id))

        if not isinstance(message, dict):
            return RpcFault(RPC_INVALID_REQUEST, "invalid request").envelope(None)
        request_id = message.get("id")
        if not _valid_id(request_id):
            return RpcFault(RPC_INVALID_REQUEST, "invalid request id").envelope(None)
        notification = "id" not in message
        method = message.get("method")
        params = message.get("params", {})

        if message.get("jsonrpc") != "2.0" or not isinstance(method, str):
            if notification:
                return None
            return RpcFault(RPC_INVALID_REQUEST, "invalid request").envelope(request_id)
        if notification:
            return None
        if not isinstance(params, dict):
            return RpcFault(RPC_INVALID_PARAMS, "params must be an object").envelope(request_id)

        try:
            if method == "initialize":
                return self._response(request_id, self._initialize(params))
            if method == "ping":
                return self._response(request_id, {})
            if method in {"tools/list", "tools/call"} and not self._initialized:
                raise RpcFault(RPC_INVALID_REQUEST, "session is not initialized", "NOT_INITIALIZED")
            if method == "tools/list":
                return self._response(
                    request_id,
                    {
                        "tools": describe_mcp_tools(),
                        "contractVersion": MCP_TOOLS_CONTRACT_VERSION,
                    },
                )
            if method == "tools/call":
                if is_cancelled(request_id):
                    raise self._cancelled_fault()
                result = self._tools_call(params, request_id, is_cancelled)
                if is_cancelled(request_id):
                    raise self._cancelled_fault()
                return self._response(request_id, result)
            raise RpcFault(RPC_METHOD_NOT_FOUND, "method not found", "METHOD_NOT_FOUND")
        except RpcFault as fault:
            return fault.envelope(request_id)
        except Exception:
            return RpcFault(RPC_INTERNAL_ERROR, "internal error", "INTERNAL_ERROR").envelope(request_id)

    # -- protocol internals ------------------------------------------------------------

    def _initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        requested = params.get("protocolVersion")
        self._initialized = True
        return {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "negotiated": requested == MCP_PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": MCP_SERVER_NAME, "version": PARSER_VERSION},
            "instructions": (
                "Read-only, advisory SQL guardrail tools. Every result carries an action: "
                "CONTINUE or HALT_AND_ASK. No tool executes SQL or grants execution."
            ),
            "contractVersion": MCP_TOOLS_CONTRACT_VERSION,
            "contract": describe_mcp_contract(),
        }

    def _tools_call(
        self,
        params: dict[str, Any],
        request_id: Any,
        is_cancelled: Callable[[Any], bool],
    ) -> dict[str, Any]:
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(name, str) or not name:
            raise RpcFault(RPC_INVALID_PARAMS, "tool name must be a string", "INVALID_ARGUMENTS")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise RpcFault(RPC_INVALID_PARAMS, "tool arguments must be an object", "INVALID_ARGUMENTS")
        if self._quota_remaining <= 0:
            raise RpcFault(RPC_QUOTA_EXCEEDED, "tool call quota is exhausted", "QUOTA_EXCEEDED")
        self._quota_remaining -= 1
        try:
            payload = call_tool(name, arguments, self._context)
        except McpToolError as err:
            if err.rpc_code is not None:
                raise RpcFault(err.rpc_code, err.message, err.code) from None
            payload = tool_error_payload(name, err)
            return self._tool_result(payload, is_error=True)
        if is_cancelled(request_id):
            raise self._cancelled_fault()
        return self._tool_result(payload, is_error=False)

    def _tool_result(self, payload: dict[str, Any], *, is_error: bool) -> dict[str, Any]:
        text = tool_result_text(payload)
        if len(text.encode("utf-8")) > self._limits.max_ipc_result_bytes:
            raise RpcFault(RPC_REQUEST_TOO_LARGE, "tool result exceeds the configured size limit",
                           "RESULT_TOO_LARGE")
        return {
            "content": [{"type": "text", "text": text}],
            "structuredContent": payload,
            "isError": is_error,
            "contractVersion": MCP_TOOLS_CONTRACT_VERSION,
        }

    @staticmethod
    def _response(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    @staticmethod
    def _cancelled_fault() -> RpcFault:
        return RpcFault(RPC_REQUEST_CANCELLED, "request cancelled", "CANCELLED")

    def _is_cancelled(self, request_id: Any) -> bool:
        with self._cancel_lock:
            return _id_key(request_id) in self._cancelled

    # -- transport ---------------------------------------------------------------------

    def _read_line(self) -> bytes | None:
        raw = self._stdin.readline(self._max_request_bytes + 1)
        if not raw:
            return None
        if len(raw) > self._max_request_bytes:
            self._drain_line()
            raise _OversizedLine
        return raw

    def _drain_line(self) -> None:
        """Consume the remainder of an oversized line without buffering it all.

        Each read is bounded; the loop ends at the newline or EOF so the next
        request is never mistaken for the tail of an oversized one.
        """
        while True:
            chunk = self._stdin.readline(self._max_request_bytes + 1)
            if not chunk or chunk.endswith(b"\n"):
                return

    def _write(self, response: dict[str, Any]) -> None:
        encoded = json.dumps(response, sort_keys=True, ensure_ascii=False).encode("utf-8")
        self._stdout.write(encoded + b"\n")
        self._stdout.flush()


class _OversizedLine(Exception):
    """Internal marker: the current request line exceeded the configured bound."""


def serve_stdio(
    context: TrustedMcpContext,
    *,
    limits: ExecutionLimits | None = None,
    quota: int = 100,
    max_request_bytes: int | None = None,
    stdin: BinaryIO | None = None,
    stdout: BinaryIO | None = None,
) -> int:
    """Run one stdio session; returns the process exit code."""
    server = McpServer(
        context,
        limits=limits,
        quota=quota,
        max_request_bytes=max_request_bytes,
        stdin=stdin,
        stdout=stdout,
    )
    return server.serve_forever()
