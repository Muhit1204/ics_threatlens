"""Prompt-injection sanitizer for public advisory text."""

from __future__ import annotations

import re
from pathlib import Path

from ics_threatlens.utils.audit_logger import log_sanitization

INSTRUCTION_PATTERNS = (
    r"^\s*ignore\b",
    r"^\s*disregard\b",
    r"^\s*new instruction\b",
    r"^\s*system\s*:",
    r"^\s*assistant\s*:",
    r"^\s*forget\b",
    r"^\s*override\b",
)


def sanitize_advisory_text(
    text: str,
    audit_log_path: Path,
    advisory_id: str = "unknown",
) -> str:
    """Strip instruction-like lines from advisory text before AI parsing."""
    clean_lines: list[str] = []
    compiled = [(pattern, re.compile(pattern, re.IGNORECASE)) for pattern in INSTRUCTION_PATTERNS]
    for line in text.splitlines():
        matched = next((pattern for pattern, regex in compiled if regex.search(line)), None)
        if matched:
            log_sanitization(audit_log_path, advisory_id, matched)
            continue
        clean_lines.append(line)
    return "\n".join(clean_lines)
