"""Tests for the CISA feed fetch pipeline."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, call, patch

from ics_threatlens.cache.advisory_store import AdvisoryStore
from ics_threatlens.ingestion.cisa_fetcher import (
    _advisory_id_from_url,
    _extract_from_csaf,
    _strip_html,
    fetch_and_store_cisa_advisories,
)
from ics_threatlens.models import FirmwareRange, ParsedAdvisory
from ics_threatlens.session import AnalysisSession

_CSAF_FIXTURE = {
    "document": {
        "tracking": {
            "id": "icsa-26-089-01",
            "initial_release_date": "2026-03-30T00:00:00Z",
        },
        "references": [
            {"category": "self", "url": "https://www.cisa.gov/news-events/ics-advisories/icsa-26-089-01"},
        ],
    },
    "vulnerabilities": [
        {
            "cve": "CVE-2026-12345",
            "scores": [
                {"cvss_v3": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
            ],
            "notes": [{"category": "description", "text": "Remote code execution risk."}],
            "remediations": [{"category": "vendor_fix", "details": "Update firmware to V3.1.2."}],
        }
    ],
    "product_tree": {
        "branches": [
            {
                "category": "vendor",
                "name": "Siemens",
                "branches": [
                    {
                        "category": "product_family",
                        "name": "SIMATIC S7-1500",
                        "branches": [{"category": "product_version", "name": "6ES7 515-2AM02-0AB0"}],
                    }
                ],
            }
        ]
    },
}

_PARSED_ADVISORY = ParsedAdvisory(
    advisory_id="icsa-26-089-01",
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
    recommended_actions=["Update firmware to V3.1.2."],
    plain_language_summary="Affected controllers may allow remote code execution.",
    source_url="https://www.cisa.gov/news-events/ics-advisories/icsa-26-089-01",
)


def _fake_feed_entry(advisory_id: str = "icsa-26-089-01") -> MagicMock:
    entry = MagicMock()
    entry.get = lambda key, default="": {
        "title": f"Advisory {advisory_id}",
        "link": f"https://www.cisa.gov/news-events/ics-advisories/{advisory_id}",
    }.get(key, default)
    return entry


def _fake_feed(entries):
    feed = MagicMock()
    feed.entries = entries
    return feed


def _mock_httpx_csaf_ok():
    """Mock httpx: CSAF 200, returns fixture JSON."""
    mock = MagicMock()
    csaf_resp = MagicMock()
    csaf_resp.status_code = 200
    csaf_resp.json.return_value = _CSAF_FIXTURE
    mock.get.return_value = csaf_resp
    return mock


def _mock_httpx_csaf_404_html_ok():
    """Mock httpx: CSAF 404, then HTML 200."""
    mock = MagicMock()
    csaf_404 = MagicMock()
    csaf_404.status_code = 404
    html_200 = MagicMock()
    html_200.status_code = 200
    html_200.text = "<html><body><p>Advisory content.</p></body></html>"
    mock.get.side_effect = [csaf_404, html_200]
    return mock


class StripHtmlTests(unittest.TestCase):
    def test_strips_tags(self) -> None:
        result = _strip_html("<h1>Title</h1><p>Body text.</p>")
        self.assertNotIn("<h1>", result)
        self.assertIn("Title", result)
        self.assertIn("Body text.", result)

    def test_skips_script_content(self) -> None:
        result = _strip_html("<p>Visible</p><script>evil()</script>")
        self.assertIn("Visible", result)
        self.assertNotIn("evil()", result)

    def test_skips_style_content(self) -> None:
        result = _strip_html("<style>body{color:red}</style><p>Text</p>")
        self.assertNotIn("color:red", result)
        self.assertIn("Text", result)

    def test_collapses_whitespace(self) -> None:
        result = _strip_html("<p>   hello   </p>   <p>   world   </p>")
        self.assertNotIn("   ", result)


class AdvisoryIdFromUrlTests(unittest.TestCase):
    def test_extracts_slug(self) -> None:
        url = "https://www.cisa.gov/news-events/ics-advisories/icsa-26-089-01"
        self.assertEqual(_advisory_id_from_url(url), "icsa-26-089-01")

    def test_handles_trailing_slash(self) -> None:
        url = "https://www.cisa.gov/news-events/ics-advisories/icsa-26-089-01/"
        self.assertEqual(_advisory_id_from_url(url), "icsa-26-089-01")

    def test_empty_url_returns_empty(self) -> None:
        self.assertEqual(_advisory_id_from_url(""), "")


class ExtractFromCsafTests(unittest.TestCase):
    def test_extracts_expected_fields(self) -> None:
        partial = _extract_from_csaf(_CSAF_FIXTURE)
        self.assertEqual(partial["advisory_id"], "icsa-26-089-01")
        self.assertEqual(partial["publish_date"], "2026-03-30")
        self.assertEqual(partial["cve_ids"], ["CVE-2026-12345"])
        self.assertAlmostEqual(partial["cvss_score"], 9.8)
        self.assertEqual(partial["vendor"], "Siemens")
        self.assertEqual(partial["product_family"], "SIMATIC S7-1500")
        self.assertIn("6ES7 515-2AM02-0AB0", partial["affected_models"])


class FetchAndStorePipelineTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "test.db"
        self.audit_log = Path(self._tmpdir.name) / "audit.log"
        self.store = AdvisoryStore(db_path=self.db_path)
        self.session = AnalysisSession(Path(self._tmpdir.name))

    def tearDown(self) -> None:
        self.store.close()
        self._tmpdir.cleanup()

    def _make_parser(self, return_advisory: ParsedAdvisory = _PARSED_ADVISORY) -> MagicMock:
        parser = MagicMock()
        parser.parse.return_value = return_advisory
        return parser

    @patch("ics_threatlens.ingestion.cisa_fetcher.time.sleep")
    @patch("ics_threatlens.ingestion.cisa_fetcher.feedparser")
    def test_csaf_path_stores_advisory(self, mock_feedparser, mock_sleep) -> None:
        mock_feedparser.parse.return_value = _fake_feed([_fake_feed_entry("icsa-26-089-01")])
        parser = self._make_parser()

        with patch("ics_threatlens.ingestion.cisa_fetcher.httpx", _mock_httpx_csaf_ok()):
            fetched, stored = fetch_and_store_cisa_advisories(
                self.store, parser, self.audit_log, max_fetch=5
            )

        self.assertEqual(fetched, 1)
        self.assertEqual(stored, 1)
        result = self.store.get_by_id("icsa-26-089-01")
        self.assertIsNotNone(result)
        self.assertEqual(result.vendor, "Siemens")

    @patch("ics_threatlens.ingestion.cisa_fetcher.time.sleep")
    @patch("ics_threatlens.ingestion.cisa_fetcher.feedparser")
    def test_html_fallback_stores_advisory(self, mock_feedparser, mock_sleep) -> None:
        mock_feedparser.parse.return_value = _fake_feed([_fake_feed_entry("icsa-26-089-01")])
        parser = self._make_parser()

        with patch("ics_threatlens.ingestion.cisa_fetcher.httpx", _mock_httpx_csaf_404_html_ok()):
            fetched, stored = fetch_and_store_cisa_advisories(
                self.store, parser, self.audit_log, max_fetch=5
            )

        self.assertEqual(fetched, 1)
        self.assertEqual(stored, 1)
        parser.parse.assert_called_once()

    @patch("ics_threatlens.ingestion.cisa_fetcher.time.sleep")
    @patch("ics_threatlens.ingestion.cisa_fetcher.feedparser")
    def test_skips_already_cached_advisory(self, mock_feedparser, mock_sleep) -> None:
        self.store.upsert(_PARSED_ADVISORY)
        mock_feedparser.parse.return_value = _fake_feed([_fake_feed_entry("icsa-26-089-01")])
        mock_httpx = MagicMock()

        with patch("ics_threatlens.ingestion.cisa_fetcher.httpx", mock_httpx):
            fetched, stored = fetch_and_store_cisa_advisories(
                self.store, self._make_parser(), self.audit_log, max_fetch=5
            )

        self.assertEqual(fetched, 0)
        self.assertEqual(stored, 0)
        mock_httpx.get.assert_not_called()
        mock_sleep.assert_not_called()

    @patch("ics_threatlens.ingestion.cisa_fetcher.time.sleep")
    @patch("ics_threatlens.ingestion.cisa_fetcher.feedparser")
    def test_continues_on_per_entry_error(self, mock_feedparser, mock_sleep) -> None:
        entries = [_fake_feed_entry("icsa-26-001-01"), _fake_feed_entry("icsa-26-002-02")]
        mock_feedparser.parse.return_value = _fake_feed(entries)

        error_advisory = ParsedAdvisory(
            advisory_id="icsa-26-002-02",
            publish_date="2026-01-01",
            vendor="AnotherVendor",
            product_family="ProductX",
            affected_models=[],
            firmware_range=FirmwareRange(),
            cve_ids=[],
            cvss_score=5.0,
            cvss_vector="",
            attack_vector_summary="",
            mitre_attack_ics=[],
            recommended_actions=[],
            plain_language_summary="Second advisory.",
            source_url="",
        )
        parser = MagicMock()
        parser.parse.side_effect = [Exception("Network error"), error_advisory]

        csaf_404 = MagicMock()
        csaf_404.status_code = 404
        html_error = MagicMock()
        html_error.status_code = 200
        html_error.text = "<p>Advisory text</p>"
        mock_httpx = MagicMock()
        mock_httpx.get.side_effect = [csaf_404, html_error, csaf_404, html_error]

        with patch("ics_threatlens.ingestion.cisa_fetcher.httpx", mock_httpx):
            fetched, stored = fetch_and_store_cisa_advisories(
                self.store, parser, self.audit_log, max_fetch=5
            )

        self.assertEqual(fetched, 2)
        self.assertEqual(stored, 1)

    @patch("ics_threatlens.ingestion.cisa_fetcher.time.sleep")
    @patch("ics_threatlens.ingestion.cisa_fetcher.feedparser")
    def test_rate_limit_sleep_called_per_entry(self, mock_feedparser, mock_sleep) -> None:
        entries = [_fake_feed_entry("icsa-26-001-01"), _fake_feed_entry("icsa-26-002-02")]
        mock_feedparser.parse.return_value = _fake_feed(entries)

        p2 = ParsedAdvisory(
            advisory_id="icsa-26-002-02",
            publish_date="2026-01-01",
            vendor="VendorB",
            product_family="ProdB",
            affected_models=[],
            firmware_range=FirmwareRange(),
            cve_ids=[],
            cvss_score=5.0,
            cvss_vector="",
            attack_vector_summary="",
            mitre_attack_ics=[],
            recommended_actions=[],
            plain_language_summary="Second.",
            source_url="",
        )
        parser = MagicMock()
        parser.parse.side_effect = [_PARSED_ADVISORY, p2]

        with patch("ics_threatlens.ingestion.cisa_fetcher.httpx", _mock_httpx_csaf_ok()):
            fetch_and_store_cisa_advisories(self.store, parser, self.audit_log, max_fetch=5)

        self.assertGreaterEqual(mock_sleep.call_count, 2)

    @patch("ics_threatlens.ingestion.cisa_fetcher.time.sleep")
    @patch("ics_threatlens.ingestion.cisa_fetcher.feedparser")
    def test_max_fetch_cap_respected(self, mock_feedparser, mock_sleep) -> None:
        entries = [_fake_feed_entry(f"icsa-26-{i:03d}-01") for i in range(10)]
        mock_feedparser.parse.return_value = _fake_feed(entries)
        parser = self._make_parser()

        with patch("ics_threatlens.ingestion.cisa_fetcher.httpx", _mock_httpx_csaf_ok()):
            fetched, _ = fetch_and_store_cisa_advisories(
                self.store, parser, self.audit_log, max_fetch=3
            )

        self.assertEqual(fetched, 3)


if __name__ == "__main__":
    unittest.main()
