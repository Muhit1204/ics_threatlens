"""Tests for batch analyze CLI options and new commands."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from click.testing import CliRunner

from ics_threatlens.cache.advisory_store import AdvisoryStore
from ics_threatlens.cli import main
from ics_threatlens.models import FirmwareRange, ParsedAdvisory

_ADVISORY = ParsedAdvisory(
    advisory_id="ICSA-26-089-01",
    publish_date="2026-03-30",
    vendor="Siemens",
    product_family="SIMATIC S7-1500",
    affected_models=["6ES7 515-2AM02-0AB0"],
    firmware_range=FirmwareRange(vulnerable_below="V3.1.2", fixed_in="V3.1.2"),
    cve_ids=["CVE-2026-12345"],
    cvss_score=9.8,
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    attack_vector_summary="Remote code execution.",
    mitre_attack_ics=["T0855"],
    recommended_actions=["Update firmware."],
    plain_language_summary="Affected controllers may allow RCE.",
    source_url="https://www.cisa.gov/news-events/ics-advisories/icsa-26-089-01",
)


_FAKE_SETTINGS = {
    "ai": {
        "provider": "gemini",
        "model": "gemini-1.5-flash",
        "endpoint": "https://example.com/{model}",
        "api_audit_log": "cache/api_audit.log",
    },
    "scoring": {},
}


class AnalyzeFromCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.tmp = Path(self._tmpdir.name)
        self.db_path = self.tmp / "cache" / "advisories.db"
        self.db_path.parent.mkdir(parents=True)
        store = AdvisoryStore(db_path=self.db_path)
        store.upsert(_ADVISORY)
        store.close()

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    @patch("ics_threatlens.cli._load_settings", return_value=_FAKE_SETTINGS)
    @patch("ics_threatlens.cli._load_advisories", return_value=[_ADVISORY])
    def test_analyze_from_cache_writes_report(self, _mock_advisories, _mock_settings) -> None:
        runner = CliRunner()
        output_path = self.tmp / "report.md"
        result = runner.invoke(main, [
            "analyze",
            "--inventory", str(Path(__file__).parent / "fixtures" / "sample_inventory.yaml"),
            "--from-cache",
            "--output", str(output_path),
        ])
        if result.exit_code != 0:
            print(result.output)
        self.assertEqual(result.exit_code, 0)
        self.assertTrue(output_path.exists())
        self.assertIn("ICSA-26-089-01", output_path.read_text())


class AnalyzeFromDirTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)
        self.advisory_dir = self.tmp / "advisories"
        self.advisory_dir.mkdir()
        (self.advisory_dir / "test_advisory.txt").write_text("Advisory text for testing.")

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_analyze_from_dir_writes_report(self) -> None:
        runner = CliRunner()
        output_path = self.tmp / "report.md"
        mock_parser = MagicMock()
        mock_parser.parse.return_value = _ADVISORY

        with patch("ics_threatlens.cli._build_parser", return_value=mock_parser):
            result = runner.invoke(main, [
                "analyze",
                "--inventory", str(Path(__file__).parent / "fixtures" / "sample_inventory.yaml"),
                "--advisory-dir", str(self.advisory_dir),
                "--output", str(output_path),
            ])

        if result.exit_code != 0:
            print(result.output)
        self.assertEqual(result.exit_code, 0)
        self.assertTrue(output_path.exists())
        mock_parser.parse.assert_called_once()


class AnalyzeMutualExclusionTests(unittest.TestCase):
    def test_from_cache_and_advisory_file_fails(self) -> None:
        runner = CliRunner()
        result = runner.invoke(main, [
            "analyze",
            "--inventory", str(Path(__file__).parent / "fixtures" / "sample_inventory.yaml"),
            "--from-cache",
            "--advisory-file", "some.txt",
        ])
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("mutually exclusive", result.output)

    def test_from_cache_and_advisory_dir_fails(self) -> None:
        runner = CliRunner()
        result = runner.invoke(main, [
            "analyze",
            "--inventory", str(Path(__file__).parent / "fixtures" / "sample_inventory.yaml"),
            "--from-cache",
            "--advisory-dir", "somedir",
        ])
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("mutually exclusive", result.output)


class CacheStatusTests(unittest.TestCase):
    def test_cache_status_empty_db(self) -> None:
        runner = CliRunner()
        with runner.isolated_filesystem():
            Path("cache").mkdir()
            result = runner.invoke(main, ["cache-status"])
        if result.exit_code != 0:
            print(result.output)
        self.assertEqual(result.exit_code, 0)
        self.assertIn("0", result.output)


if __name__ == "__main__":
    unittest.main()
