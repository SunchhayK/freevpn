"""Shared pytest setup.

Puts the repository root on ``sys.path`` so ``import us_proxy`` resolves to the
checkout, whether the suite runs as ``python3 -m pytest``, a bare ``pytest``,
or from another working directory. The tests themselves are plain
``unittest.TestCase`` classes and stay runnable with ``python3 -m unittest``.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# Relay city lookups must never reach ip-api.com from a test, and must not read
# or write the developer's real ``~/.us-proxy/cache/ip_locations.json``.
os.environ["US_PROXY_NO_REMOTE_GEO"] = "1"
os.environ["US_PROXY_GEO_CACHE"] = str(
    Path(tempfile.mkdtemp(prefix="us-proxy-geo-test-")) / "ip_locations.json"
)
