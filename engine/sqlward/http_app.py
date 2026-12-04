"""Primary SqlWard ASGI submodule entrypoint (``uvicorn sqlward.http_app:app``)."""

from __future__ import annotations

from lineage_agent.http_app import app, create_app

__all__ = ["app", "create_app"]
