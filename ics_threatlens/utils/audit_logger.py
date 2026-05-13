"""Hash-only audit logging for live API and sanitization events."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def sha256_payload(payload: str) -> str:
    """Return a SHA-256 hash for a request payload."""
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def append_audit_event(log_path: Path, event: dict[str, Any]) -> None:
    """Append a metadata-only audit event as JSONL."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    safe_event = {"timestamp": now_iso(), **event}
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(safe_event, sort_keys=True) + "\n")


def log_api_call(
    log_path: Path,
    advisory_id: str,
    payload: str,
    http_status: int,
    token_usage: int | None = None,
) -> None:
    """Log only metadata and request hash for a live API call."""
    append_audit_event(
        log_path,
        {
            "event": "api_call",
            "advisory_id": advisory_id,
            "payload_sha256": sha256_payload(payload),
            "http_status": http_status,
            "token_usage": token_usage,
        },
    )


def log_sanitization(log_path: Path, advisory_id: str, pattern: str) -> None:
    """Log a sanitizer strip event without storing advisory text."""
    append_audit_event(
        log_path,
        {
            "event": "sanitization_strip",
            "advisory_id": advisory_id,
            "pattern": pattern,
        },
    )


def now_iso() -> str:
    """Return a UTC timestamp for audit records."""
    return datetime.now(timezone.utc).isoformat()
