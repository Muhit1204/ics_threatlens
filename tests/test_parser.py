"""Tests for offline parser fixture validation."""

import unittest
from pathlib import Path

from ics_threatlens.parser.fixture_parser import FixtureParser
from ics_threatlens.session import AnalysisSession


class ParserTests(unittest.TestCase):
    def test_fixture_parser_returns_schema(self) -> None:
        parser = FixtureParser(AnalysisSession(Path(".")), Path("tests/fixtures"))
        advisory = parser.parse("", "advisory_01")
        self.assertEqual(advisory.advisory_id, "ICSA-26-089-01")
        self.assertEqual(advisory.firmware_range.fixed_in, "V3.1.2")


if __name__ == "__main__":
    unittest.main()
