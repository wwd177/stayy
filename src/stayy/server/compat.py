"""Runtime compatibility helpers preserving monkeypatch points on `stayy.web_pwa`."""

from __future__ import annotations

import sys
from typing import Any


def wp_attr(name: str, default: Any) -> Any:
    """Resolve `name` from the `stayy.web_pwa` facade module when loaded, else return `default`."""
    mod = sys.modules.get("stayy.web_pwa")
    if mod is not None and hasattr(mod, name):
        return getattr(mod, name)
    return default
