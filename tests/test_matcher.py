"""Tests for deterministic matching."""

import unittest
from pathlib import Path

from ics_threatlens.matching.inventory_loader import load_inventory
from ics_threatlens.matching.matcher import firmware_is_vulnerable, match_advisories
from ics_threatlens.models import Asset
from ics_threatlens.parser.fixture_parser import FixtureParser
from ics_threatlens.session import AnalysisSession


class MatcherTests(unittest.TestCase):
    def setUp(self) -> None:
        parser = FixtureParser(AnalysisSession(Path(".")), Path("tests/fixtures"))
        self.advisory = parser.parse("", "advisory_01")

    def test_exact_asset_match(self) -> None:
        assets = load_inventory(Path("tests/fixtures/sample_inventory.yaml"))
        matches = match_advisories(assets, [self.advisory])
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].asset.asset_id, "PLC-DOCK-01")

    def test_product_partial_match(self) -> None:
        asset = Asset("A1", "Siemens", "S7-1500", "6ES7 515-2AM02-0AB0", "V2.0.0", "Local", "high", "OT")
        self.assertEqual(len(match_advisories([asset], [self.advisory])), 1)

    def test_no_match(self) -> None:
        asset = Asset("A2", "Other", "Other", "Other", "V1.0.0", "Local", "low", "OT")
        self.assertEqual(match_advisories([asset], [self.advisory]), [])

    def test_firmware_boundaries(self) -> None:
        self.assertTrue(firmware_is_vulnerable("V3.1.1", self.advisory))
        self.assertFalse(firmware_is_vulnerable("V3.1.2", self.advisory))


if __name__ == "__main__":
    unittest.main()
