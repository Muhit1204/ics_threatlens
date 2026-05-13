"""Generic user-facing error handling."""

from __future__ import annotations

import logging
from pathlib import Path


class UserSafeError(Exception):
    """Exception with a generic message safe for terminal display."""


def configure_app_logging(log_path: Path, debug: bool = False) -> None:
    """Configure file logging for detailed diagnostic information."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    level = logging.DEBUG if debug else logging.INFO
    logging.basicConfig(
        filename=str(log_path),
        level=level,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        force=True,
    )


def safe_error_message(message: str = "Operation failed. See cache/app.log for details.") -> str:
    """Return a one-line terminal-safe error message."""
    return message.replace("\n", " ").strip()
