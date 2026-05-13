"""Per-run state container for ICS-ThreatLens analysis."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class AnalysisSession:
    """Own mutable state for a single analysis run."""

    project_root: Path
    parsed_advisories: list[Any] = field(default_factory=list)
    matches: list[Any] = field(default_factory=list)
    audit_entries: list[dict[str, Any]] = field(default_factory=list)
    api_call_count: int = 0

    def register_api_call(self) -> int:
        """Increment and return the live API call count for this run."""
        self.api_call_count += 1
        return self.api_call_count

    @property
    def cache_dir(self) -> Path:
        """Return the project-local cache directory."""
        path = self.project_root / "cache"
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def output_dir(self) -> Path:
        """Return the project-local output directory."""
        path = self.project_root / "output"
        path.mkdir(parents=True, exist_ok=True)
        return path
