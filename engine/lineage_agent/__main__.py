"""Module execution entrypoint: ``python -m lineage_agent``."""

from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
