"""Claude parser placeholder for future provider enablement."""

from __future__ import annotations

from ics_threatlens.models import ParsedAdvisory
from ics_threatlens.parser.base import AIParser
from ics_threatlens.utils.error_handler import UserSafeError


class ClaudeParser(AIParser):
    """Interface-compatible Claude parser stub."""

    def parse(self, advisory_text: str, advisory_id: str = "unknown") -> ParsedAdvisory:
        """Raise a safe error until the provider is implemented."""
        raise UserSafeError("Claude parser is not enabled in this MVP build.")
