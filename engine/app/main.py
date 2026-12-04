"""Compatibility FastAPI entrypoint for mother-repo sidecar (``uvicorn app.main:app``)."""

from __future__ import annotations

from lineage_agent.http_app import app, create_app

__all__ = ["app", "create_app"]
