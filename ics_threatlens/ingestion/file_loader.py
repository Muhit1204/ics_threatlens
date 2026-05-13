"""Load advisory text from local files."""

from __future__ import annotations

from pathlib import Path

from ics_threatlens.utils.error_handler import UserSafeError


def load_advisory_text(path: Path) -> str:
    """Read public advisory text from a local file."""
    try:
        with path.open("r", encoding="utf-8") as handle:
            return handle.read()
    except OSError as exc:
        raise UserSafeError("Advisory text could not be read.") from exc
