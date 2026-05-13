"""Gemini parser implementation using direct REST calls."""

from __future__ import annotations

import json
import os
from pathlib import Path

from ics_threatlens.models import ParsedAdvisory
from ics_threatlens.parser.base import AIParser
from ics_threatlens.parser.fixture_parser import advisory_from_dict
from ics_threatlens.parser.prompts import SYSTEM_PROMPT
from ics_threatlens.parser.sanitizer import sanitize_advisory_text
from ics_threatlens.utils.audit_logger import log_api_call
from ics_threatlens.utils.error_handler import UserSafeError


class GeminiParser(AIParser):
    """Live Gemini parser for public advisory text only."""

    def __init__(self, session, model: str, endpoint: str, audit_log_path: Path) -> None:
        super().__init__(session)
        self.model = model
        self.endpoint = endpoint
        self.audit_log_path = audit_log_path

    def parse(self, advisory_text: str, advisory_id: str = "unknown") -> ParsedAdvisory:
        """Parse public advisory text with Gemini and validate returned JSON."""
        api_key = os.getenv("GEMINI_API_KEY", "")
        if not api_key:
            raise UserSafeError("Live parsing requires an API key. See .env.example.")
        clean_text = sanitize_advisory_text(advisory_text, self.audit_log_path, advisory_id)
        payload = self._build_payload(clean_text)
        self.before_live_api_call()
        try:
            import httpx
        except ImportError as exc:
            raise UserSafeError("Live parsing dependencies are not installed.") from exc
        url = self.endpoint.format(model=self.model)
        response = httpx.post(f"{url}?key={api_key}", json=payload, timeout=60)
        log_api_call(self.audit_log_path, advisory_id, json.dumps(payload), response.status_code, None)
        if response.status_code >= 400:
            raise UserSafeError("Live parser request failed.")
        return advisory_from_dict(self._extract_json(response.json()))

    def _build_payload(self, advisory_text: str) -> dict:
        """Build the Gemini request payload with the hardcoded system prompt."""
        return {
            "contents": [
                {
                    "role": "user",
                    "parts": [{"text": f"{SYSTEM_PROMPT}\n\nADVISORY:\n{advisory_text}"}],
                }
            ]
        }

    def _extract_json(self, response_json: dict) -> dict:
        """Extract a JSON object from Gemini response content."""
        try:
            text = response_json["candidates"][0]["content"]["parts"][0]["text"]
            return json.loads(text)
        except (KeyError, IndexError, json.JSONDecodeError) as exc:
            raise UserSafeError("Live parser returned invalid structured data.") from exc
