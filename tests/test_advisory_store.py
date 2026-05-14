"""Tests for SQLite advisory cache."""

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from ics_threatlens.cache.advisory_store import AdvisoryStore, MAX_SIZE_BYTES
from ics_threatlens.models import FirmwareRange, ParsedAdvisory


def _make_advisory(advisory_id: str = "ICSA-26-001-01", cvss: float = 7.0) -> ParsedAdvisory:
    return ParsedAdvisory(
        advisory_id=advisory_id,
        publish_date="2026-01-01",
        vendor="TestVendor",
        product_family="TestProduct",
        affected_models=["ModelA", "ModelB"],
        firmware_range=FirmwareRange(vulnerable_below="V2.0", fixed_in="V2.0"),
        cve_ids=["CVE-2026-00001"],
        cvss_score=cvss,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        attack_vector_summary="Remote exploitation via crafted packet.",
        mitre_attack_ics=["T0855"],
        recommended_actions=["Update firmware.", "Restrict access."],
        plain_language_summary="Test advisory summary.",
        source_url="https://www.cisa.gov/news-events/ics-advisories/icsa-26-001-01",
    )


class AdvisoryStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "test.db"
        self.store = AdvisoryStore(db_path=self.db_path)

    def tearDown(self) -> None:
        self.store.close()
        self._tmpdir.cleanup()

    def test_upsert_and_get_all_round_trip(self) -> None:
        advisory = _make_advisory()
        self.store.upsert(advisory)
        results = self.store.get_all()
        self.assertEqual(len(results), 1)
        result = results[0]
        self.assertEqual(result.advisory_id, advisory.advisory_id)
        self.assertEqual(result.vendor, advisory.vendor)
        self.assertEqual(result.product_family, advisory.product_family)
        self.assertEqual(result.affected_models, advisory.affected_models)
        self.assertEqual(result.firmware_range.vulnerable_below, advisory.firmware_range.vulnerable_below)
        self.assertEqual(result.firmware_range.fixed_in, advisory.firmware_range.fixed_in)
        self.assertEqual(result.cve_ids, advisory.cve_ids)
        self.assertAlmostEqual(result.cvss_score, advisory.cvss_score)
        self.assertEqual(result.cvss_vector, advisory.cvss_vector)
        self.assertEqual(result.mitre_attack_ics, advisory.mitre_attack_ics)
        self.assertEqual(result.recommended_actions, advisory.recommended_actions)
        self.assertEqual(result.plain_language_summary, advisory.plain_language_summary)
        self.assertEqual(result.source_url, advisory.source_url)

    def test_upsert_deduplicates_by_advisory_id(self) -> None:
        advisory = _make_advisory()
        self.store.upsert(advisory)
        self.store.upsert(advisory)
        self.assertEqual(self.store.count(), 1)

    def test_get_by_id_returns_advisory(self) -> None:
        advisory = _make_advisory("ICSA-26-999-01")
        self.store.upsert(advisory)
        result = self.store.get_by_id("ICSA-26-999-01")
        self.assertIsNotNone(result)
        self.assertEqual(result.advisory_id, "ICSA-26-999-01")

    def test_get_by_id_returns_none_for_missing(self) -> None:
        result = self.store.get_by_id("DOES-NOT-EXIST")
        self.assertIsNone(result)

    def test_prune_removes_old_entries(self) -> None:
        old = _make_advisory("ICSA-26-OLD-01")
        recent = _make_advisory("ICSA-26-NEW-01")
        self.store.upsert(old)
        self.store.upsert(recent)

        old_ts = (datetime.now(timezone.utc) - timedelta(days=400)).isoformat(timespec="seconds")
        recent_ts = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(timespec="seconds")
        self.store._conn.execute(
            "UPDATE advisories SET fetched_at = ? WHERE advisory_id = ?",
            (old_ts, "ICSA-26-OLD-01"),
        )
        self.store._conn.execute(
            "UPDATE advisories SET fetched_at = ? WHERE advisory_id = ?",
            (recent_ts, "ICSA-26-NEW-01"),
        )
        self.store._conn.commit()

        deleted = self.store.prune_older_than_months(12)
        self.assertEqual(deleted, 1)
        self.assertEqual(self.store.count(), 1)
        remaining = self.store.get_all()
        self.assertEqual(remaining[0].advisory_id, "ICSA-26-NEW-01")

    def test_enforce_size_cap_deletes_oldest_first(self) -> None:
        for i in range(5):
            self.store.upsert(_make_advisory(f"ICSA-26-{i:03d}-01"))

        old_ts = (datetime.now(timezone.utc) - timedelta(days=100)).isoformat(timespec="seconds")
        self.store._conn.execute(
            "UPDATE advisories SET fetched_at = ? WHERE advisory_id = ?",
            (old_ts, "ICSA-26-000-01"),
        )
        self.store._conn.commit()

        with patch.object(type(self.store), "size_bytes", side_effect=[MAX_SIZE_BYTES + 1, 0]):
            self.store.enforce_size_cap()

        self.assertIsNone(self.store.get_by_id("ICSA-26-000-01"))

    def test_sql_injection_in_advisory_id_stored_literally(self) -> None:
        injection_id = "'; DROP TABLE advisories; --"
        advisory = _make_advisory(advisory_id=injection_id)
        self.store.upsert(advisory)
        result = self.store.get_by_id(injection_id)
        self.assertIsNotNone(result)
        self.assertEqual(result.advisory_id, injection_id)
        self.assertEqual(self.store.count(), 1)

    def test_log_fetch_inserts_row(self) -> None:
        self.store.log_fetch("https://example.com", "ok", "ICSA-26-001-01")
        cursor = self.store._conn.execute("SELECT COUNT(*) FROM fetch_log")
        self.assertEqual(cursor.fetchone()[0], 1)

    def test_size_bytes_returns_positive(self) -> None:
        self.store.upsert(_make_advisory())
        self.assertGreater(self.store.size_bytes(), 0)

    def test_oldest_newest_fetched_at(self) -> None:
        self.assertIsNone(self.store.oldest_fetched_at())
        self.assertIsNone(self.store.newest_fetched_at())
        self.store.upsert(_make_advisory("A"))
        self.store.upsert(_make_advisory("B"))
        self.assertIsNotNone(self.store.oldest_fetched_at())
        self.assertIsNotNone(self.store.newest_fetched_at())


if __name__ == "__main__":
    unittest.main()
