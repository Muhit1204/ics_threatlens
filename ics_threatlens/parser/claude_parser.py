"""Claude parser implementation using the Anthropic SDK."""

from __future__ import annotations

import json
import os
from pathlib import Path

try:
    import anthropic
except ImportError:
    anthropic = None  # type: ignore[assignment]

from ics_threatlens.models import ParsedAdvisory
from ics_threatlens.parser.base import AIParser
from ics_threatlens.parser.fixture_parser import advisory_from_dict
from ics_threatlens.parser.prompts import SYSTEM_PROMPT
from ics_threatlens.parser.sanitizer import sanitize_advisory_text
from ics_threatlens.utils.audit_logger import log_api_call
from ics_threatlens.utils.error_handler import UserSafeError


class ClaudeParser(AIParser):
    """Live Claude parser for public advisory text only."""

    def __init__(self, session, model: str, audit_log_path: Path, max_tokens: int = 1024) -> None:
        super().__init__(session)
        self.model = model
        self.audit_log_path = audit_log_path
        self.max_tokens = max_tokens

    def parse(self, advisory_text: str, advisory_id: str = "unknown") -> ParsedAdvisory:
        """Parse public advisory text with Claude and validate returned JSON."""
        if anthropic is None:
            raise UserSafeError("anthropic SDK is not installed. Run: pip install anthropic")
        api_key = os.getenv("ANTHROPIC_API_KEY", "")
        if not api_key:
            raise UserSafeError("Claude parsing requires ANTHROPIC_API_KEY in .env.")
        clean_text = sanitize_advisory_text(advisory_text, self.audit_log_path, advisory_id)
        self.before_live_api_call()
        client = anthropic.Anthropic(api_key=api_key)
        message = client.messages.create(
            model=self.model,
            max_tokens=self.max_tokens,
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": f"ADVISORY:\n{clean_text}"}],
        )
        token_count = message.usage.input_tokens + message.usage.output_tokens
        log_api_call(self.audit_log_path, advisory_id, f"model={self.model}", 200, token_count)
        raw_text = message.content[0].text
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise UserSafeError("Claude parser returned invalid structured data.") from exc
        return advisory_from_dict(data)
