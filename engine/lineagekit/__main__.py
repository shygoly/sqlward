"""Allow ``python -m lineagekit`` as a forward-compatible alias of ``python -m lineage_agent``."""

from __future__ import annotations

from lineage_agent.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
