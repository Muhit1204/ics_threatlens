"""Tests for priority scoring."""

import unittest
from pathlib import Path

from ics_threatlens.matching.inventory_loader import load_inventory
from ics_threatlens.matching.scorer import score_match
from ics_threatlens.parser.fixture_parser import FixtureParser
from ics_threatlens.session import AnalysisSession


class ScorerTests(unittest.TestCase):
    def test_priority_score_uses_cvss_and_criticality(self) -> None:
        asset = load_inventory(Path("tests/fixtures/sample_inventory.yaml"))[0]
        advisory = FixtureParser(AnalysisSession(Path(".")), Path("tests/fixtures")).parse("", "advisory_01")
        score = score_match(asset, advisory)
        self.assertEqual(score.value, 128.0)


if __name__ == "__main__":
    unittest.main()
