"""Tests for Markdown report generation."""

import unittest
from pathlib import Path

from ics_threatlens.matching.inventory_loader import load_inventory
from ics_threatlens.matching.matcher import match_advisories
from ics_threatlens.models import FirmwareRange, ParsedAdvisory, Report
from ics_threatlens.parser.fixture_parser import FixtureParser
from ics_threatlens.reporting.markdown_report import render_markdown
from ics_threatlens.session import AnalysisSession


class ReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.assets = load_inventory(Path("tests/fixtures/sample_inventory.yaml"))
        parser = FixtureParser(AnalysisSession(Path(".")), Path("tests/fixtures"))
        self.advisories = [parser.parse("", f"advisory_0{i}") for i in range(1, 4)]
        self.matches = match_advisories(self.assets, self.advisories)

    def test_report_contains_required_sections(self) -> None:
        markdown = render_markdown(Report(self.advisories, self.assets, self.matches))
        self.assertIn("Analyst review required", markdown)
        self.assertIn("MITRE ATT&CK ICS", markdown)
        self.assertIn("Recommended Actions", markdown)

    def test_location_and_network_zone_present(self) -> None:
        markdown = render_markdown(Report(self.advisories, self.assets, self.matches))
        self.assertIn("Location:", markdown)
        self.assertIn("Network Zone:", markdown)
        self.assertIn("Dock Crane Control Room A", markdown)
        self.assertIn("OT-Zone-1", markdown)

    def test_firmware_version_line_present(self) -> None:
        markdown = render_markdown(Report(self.advisories, self.assets, self.matches))
        self.assertIn("Vulnerable Below:", markdown)
        self.assertIn("Fixed In:", markdown)

    def test_publish_date_and_source_url_present(self) -> None:
        markdown = render_markdown(Report(self.advisories, self.assets, self.matches))
        self.assertIn("Published: 2026-03-30", markdown)
        self.assertIn("Source: https://www.cisa.gov/news-events/ics-advisories/icsa-26-089-01", markdown)

    def test_unmatched_advisories_section(self) -> None:
        unmatched = ParsedAdvisory(
            advisory_id="ICSA-26-999-01",
            publish_date="2026-05-01",
            vendor="UnknownVendor",
            product_family="NonExistent",
            affected_models=[],
            firmware_range=FirmwareRange(),
            cve_ids=[],
            cvss_score=6.2,
            cvss_vector="",
            attack_vector_summary="",
            mitre_attack_ics=[],
            recommended_actions=[],
            plain_language_summary="Test unmatched advisory.",
            source_url="",
        )
        all_advisories = self.advisories + [unmatched]
        matches = match_advisories(self.assets, all_advisories)
        markdown = render_markdown(Report(all_advisories, self.assets, matches))
        self.assertIn("Advisories With No Inventory Match", markdown)
        self.assertIn("ICSA-26-999-01", markdown)
        self.assertIn("No matching assets in inventory", markdown)

    def test_unaffected_assets_count_line(self) -> None:
        markdown = render_markdown(Report(self.advisories, self.assets, self.matches))
        self.assertIn("Assets With No Current Advisories:", markdown)

    def test_unmatched_section_omitted_when_truly_empty(self) -> None:
        # Only pass advisories that actually matched — no unmatched advisories remain.
        matched_ids = {m.advisory.advisory_id for m in self.matches}
        matched_advisories = [a for a in self.advisories if a.advisory_id in matched_ids]
        markdown = render_markdown(Report(matched_advisories, self.assets, self.matches))
        self.assertNotIn("Advisories With No Inventory Match", markdown)


if __name__ == "__main__":
    unittest.main()
