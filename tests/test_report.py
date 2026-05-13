"""Tests for Markdown report generation."""

import unittest
from pathlib import Path

from ics_threatlens.matching.inventory_loader import load_inventory
from ics_threatlens.matching.matcher import match_advisories
from ics_threatlens.models import Report
from ics_threatlens.parser.fixture_parser import FixtureParser
from ics_threatlens.reporting.markdown_report import render_markdown
from ics_threatlens.session import AnalysisSession


class ReportTests(unittest.TestCase):
    def test_report_contains_required_sections(self) -> None:
        assets = load_inventory(Path("tests/fixtures/sample_inventory.yaml"))
        advisory = FixtureParser(AnalysisSession(Path(".")), Path("tests/fixtures")).parse("", "advisory_01")
        matches = match_advisories(assets, [advisory])
        markdown = render_markdown(Report([advisory], assets, matches))
        self.assertIn("Analyst review required", markdown)
        self.assertIn("MITRE ATT&CK ICS", markdown)
        self.assertIn("Recommended Actions", markdown)


if __name__ == "__main__":
    unittest.main()
