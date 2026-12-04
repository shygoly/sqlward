"""Allow ``python -m sqlward`` as the primary CLI entrypoint (compat with ``lineage_agent``)."""

from __future__ import annotations

from lineage_agent.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
