"""Tests for ClaudeParser."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from ics_threatlens.parser.claude_parser import ClaudeParser
from ics_threatlens.session import AnalysisSession
from ics_threatlens.utils.error_handler import UserSafeError

_FIXTURE_JSON = {
    "advisory_id": "ICSA-26-089-01",
    "publish_date": "2026-03-30",
    "vendor": "Siemens",
    "product_family": "SIMATIC S7-1500",
    "affected_models": ["6ES7 515-2AM02-0AB0"],
    "firmware_range": {"vulnerable_below": "V3.1.2", "fixed_in": "V3.1.2"},
    "cve_ids": ["CVE-2026-12345"],
    "cvss_score": 9.8,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "attack_vector_summary": "Remote code execution via crafted packets.",
    "mitre_attack_ics": ["T0855"],
    "recommended_actions": ["Update firmware to V3.1.2 or later."],
    "plain_language_summary": "Affected controllers may allow remote code execution.",
    "source_url": "https://www.cisa.gov/news-events/ics-advisories/icsa-26-089-01",
}


def _make_mock_message(content_text: str, input_tokens: int = 100, output_tokens: int = 50):
    msg = MagicMock()
    msg.content = [MagicMock(text=content_text)]
    msg.usage = MagicMock(input_tokens=input_tokens, output_tokens=output_tokens)
    return msg


class ClaudeParserTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.audit_log = Path(self._tmpdir.name) / "audit.log"
        self.session = AnalysisSession(Path(self._tmpdir.name))
        self.parser = ClaudeParser(
            session=self.session,
            model="claude-haiku-4-5-20251001",
            audit_log_path=self.audit_log,
        )

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _mock_anthropic(self, response_text: str):
        """Return a context manager that patches anthropic at module level."""
        import ics_threatlens.parser.claude_parser as _module
        mock_anthropic = MagicMock()
        mock_client = MagicMock()
        mock_anthropic.Anthropic.return_value = mock_client
        mock_client.messages.create.return_value = _make_mock_message(response_text)
        return patch.object(_module, "anthropic", mock_anthropic), mock_client

    @patch.dict(os.environ, {"ANTHROPIC_API_KEY": "test-key"})
    def test_returns_parsed_advisory(self) -> None:
        patcher, _ = self._mock_anthropic(json.dumps(_FIXTURE_JSON))
        with patcher:
            advisory = self.parser.parse("Some advisory text.", "ICSA-26-089-01")
        self.assertEqual(advisory.advisory_id, "ICSA-26-089-01")
        self.assertEqual(advisory.vendor, "Siemens")
        self.assertAlmostEqual(advisory.cvss_score, 9.8)
        self.assertEqual(advisory.mitre_attack_ics, ["T0855"])

    def test_raises_user_safe_error_without_api_key(self) -> None:
        import ics_threatlens.parser.claude_parser as _module
        mock_anthropic = MagicMock()
        with patch.object(_module, "anthropic", mock_anthropic), \
             patch.dict(os.environ, {}, clear=True):
            os.environ.pop("ANTHROPIC_API_KEY", None)
            with self.assertRaises(UserSafeError):
                self.parser.parse("Some advisory text.", "ICSA-26-089-01")

    @patch.dict(os.environ, {"ANTHROPIC_API_KEY": "test-key"})
    def test_raises_user_safe_error_on_invalid_json(self) -> None:
        patcher, _ = self._mock_anthropic("not valid json {{{")
        with patcher:
            with self.assertRaises(UserSafeError):
                self.parser.parse("Some advisory text.", "ICSA-26-089-01")

    @patch.dict(os.environ, {"ANTHROPIC_API_KEY": "test-key"})
    def test_audit_log_written(self) -> None:
        patcher, _ = self._mock_anthropic(json.dumps(_FIXTURE_JSON))
        with patcher:
            self.parser.parse("Some advisory text.", "ICSA-26-089-01")
        self.assertTrue(self.audit_log.exists())
        content = self.audit_log.read_text()
        self.assertIn("api_call", content)
        self.assertNotIn("test-key", content)


if __name__ == "__main__":
    unittest.main()
