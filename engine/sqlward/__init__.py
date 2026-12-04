"""Public SqlWard Python package re-exporting the standalone lineage_agent core.

Target distribution and import namespace per ``docs/architecture/adr-002-public-package-naming.md``.
Preserves 100% compatibility with ``lineage_agent``, ``lineagekit``, and ``app.main:app`` during
0.x staging (see ``docs/architecture/adr-001-package-naming-and-versioning.md``).
"""

from __future__ import annotations

import lineage_agent as _core
from lineage_agent import *  # noqa: F401, F403
from lineage_agent import __version__, http_app

__all__ = [*_core.__all__, "http_app"]
