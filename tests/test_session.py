"""Tests for per-run session isolation."""

import unittest
from pathlib import Path

from ics_threatlens.session import AnalysisSession


class SessionTests(unittest.TestCase):
    def test_fresh_sessions_do_not_share_mutable_state(self) -> None:
        first = AnalysisSession(Path("."))
        second = AnalysisSession(Path("."))
        first.parsed_advisories.append("item")
        first.register_api_call()
        self.assertEqual(second.parsed_advisories, [])
        self.assertEqual(second.api_call_count, 0)


if __name__ == "__main__":
    unittest.main()
