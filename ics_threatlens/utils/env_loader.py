"""Minimal project-local .env loader."""

from __future__ import annotations

import os
from pathlib import Path


def load_project_env(path: Path) -> None:
    """Load KEY=VALUE lines from .env without printing secrets."""
    if not path.exists():
        return
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key, value = stripped.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip("\"'"))
