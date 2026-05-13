"""Tests for parser base rate limiting."""

from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import patch

from ics_threatlens.parser.base import AIParser
from ics_threatlens.session import AnalysisSession
from ics_threatlens.utils.error_handler import UserSafeError


class DummyParser(AIParser):
    def parse(self, advisory_text: str, advisory_id: str = "unknown"):
        self.before_live_api_call()
        return None


class RateLimiterTests(unittest.TestCase):
    def test_stops_at_call_cap(self) -> None:
        parser = DummyParser(AnalysisSession(Path(".")), max_calls=1, delay_seconds=0)
        parser.parse("")
        with self.assertRaises(UserSafeError):
            parser.parse("")

    def test_enforces_delay_between_calls(self) -> None:
        parser = DummyParser(AnalysisSession(Path(".")), max_calls=2, delay_seconds=0.02)
        parser.parse("")
        with patch("ics_threatlens.parser.base.time.sleep") as sleep_mock:
            parser.parse("")
        self.assertTrue(sleep_mock.called)


if __name__ == "__main__":
    unittest.main()
