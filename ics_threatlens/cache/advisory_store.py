"""SQLite-backed advisory cache — all data is local, never transmitted."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ics_threatlens.models import ParsedAdvisory
from ics_threatlens.parser.fixture_parser import advisory_from_dict

MAX_SIZE_BYTES = 50 * 1024 * 1024  # 50 MB guardrail
DEFAULT_DB_PATH = Path("cache/advisories.db")

_DDL = """
PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY);
INSERT OR IGNORE INTO schema_version (version) VALUES (1);

CREATE TABLE IF NOT EXISTS advisories (
    advisory_id             TEXT PRIMARY KEY,
    publish_date            TEXT NOT NULL,
    vendor                  TEXT NOT NULL,
    product_family          TEXT NOT NULL,
    affected_models         TEXT NOT NULL,
    firmware_range          TEXT NOT NULL,
    cve_ids                 TEXT NOT NULL,
    cvss_score              REAL NOT NULL,
    cvss_vector             TEXT NOT NULL,
    attack_vector_summary   TEXT NOT NULL,
    mitre_attack_ics        TEXT NOT NULL,
    recommended_actions     TEXT NOT NULL,
    plain_language_summary  TEXT NOT NULL,
    source_url              TEXT NOT NULL,
    fetched_at              TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_advisories_fetched_at
    ON advisories (fetched_at);
CREATE INDEX IF NOT EXISTS idx_advisories_publish_date
    ON advisories (publish_date);

CREATE TABLE IF NOT EXISTS fetch_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    fetched_at TEXT NOT NULL,
    source_url TEXT NOT NULL,
    status     TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_fetch_log_fetched_at
    ON fetch_log (fetched_at);
"""


class AdvisoryStore:
    """Local SQLite cache for parsed advisory data."""

    def __init__(self, db_path: Path = DEFAULT_DB_PATH) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path))
        self._conn.row_factory = sqlite3.Row
        self._db_path = db_path
        self._conn.executescript(_DDL)
        self._conn.commit()

    def upsert(self, advisory: ParsedAdvisory) -> None:
        """Store advisory. Existing advisory_id is never overwritten (INSERT OR IGNORE)."""
        fetched_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        row = _advisory_to_row(advisory, fetched_at)
        self._conn.execute(
            """
            INSERT OR IGNORE INTO advisories (
                advisory_id, publish_date, vendor, product_family,
                affected_models, firmware_range, cve_ids, cvss_score,
                cvss_vector, attack_vector_summary, mitre_attack_ics,
                recommended_actions, plain_language_summary, source_url, fetched_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            row,
        )
        self._conn.commit()

    def get_all(self) -> list[ParsedAdvisory]:
        """Return all stored advisories."""
        cursor = self._conn.execute("SELECT * FROM advisories ORDER BY fetched_at DESC")
        return [_row_to_advisory(row) for row in cursor.fetchall()]

    def get_by_id(self, advisory_id: str) -> ParsedAdvisory | None:
        """Return a single advisory by ID, or None if not found."""
        cursor = self._conn.execute(
            "SELECT * FROM advisories WHERE advisory_id = ?", (advisory_id,)
        )
        row = cursor.fetchone()
        return _row_to_advisory(row) if row else None

    def prune_older_than_months(self, months: int = 12) -> int:
        """Delete rows where fetched_at is older than `months`. Returns count deleted."""
        cutoff = (datetime.now(timezone.utc) - timedelta(days=months * 30)).isoformat(
            timespec="seconds"
        )
        cursor = self._conn.execute(
            "DELETE FROM advisories WHERE fetched_at < ?", (cutoff,)
        )
        self._conn.commit()
        return cursor.rowcount

    def enforce_size_cap(self) -> None:
        """Delete oldest-fetched rows in batches of 50 until DB is under MAX_SIZE_BYTES."""
        while self.size_bytes() > MAX_SIZE_BYTES:
            self._conn.execute(
                """
                DELETE FROM advisories WHERE advisory_id IN (
                    SELECT advisory_id FROM advisories ORDER BY fetched_at ASC LIMIT 50
                )
                """
            )
            self._conn.commit()
            self._conn.execute("PRAGMA incremental_vacuum")
            self._conn.commit()
            if self.count() == 0:
                break

    def size_bytes(self) -> int:
        """Return current DB file size in bytes via PRAGMA (no stat call needed)."""
        cursor = self._conn.execute("PRAGMA page_count")
        page_count = cursor.fetchone()[0]
        cursor = self._conn.execute("PRAGMA page_size")
        page_size = cursor.fetchone()[0]
        return page_count * page_size

    def count(self) -> int:
        """Return number of stored advisories."""
        cursor = self._conn.execute("SELECT COUNT(*) FROM advisories")
        return cursor.fetchone()[0]

    def log_fetch(self, source_url: str, status: str, detail: str = "") -> None:
        """Append a row to fetch_log."""
        fetched_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self._conn.execute(
            "INSERT INTO fetch_log (fetched_at, source_url, status, detail) VALUES (?,?,?,?)",
            (fetched_at, source_url, status, detail),
        )
        self._conn.commit()

    def oldest_fetched_at(self) -> str | None:
        """Return oldest fetched_at timestamp, or None if empty."""
        cursor = self._conn.execute("SELECT MIN(fetched_at) FROM advisories")
        return cursor.fetchone()[0]

    def newest_fetched_at(self) -> str | None:
        """Return newest fetched_at timestamp, or None if empty."""
        cursor = self._conn.execute("SELECT MAX(fetched_at) FROM advisories")
        return cursor.fetchone()[0]

    def close(self) -> None:
        """Close the database connection."""
        self._conn.close()


def _advisory_to_row(advisory: ParsedAdvisory, fetched_at: str) -> tuple:
    """Serialize a ParsedAdvisory to a flat tuple for INSERT."""
    return (
        advisory.advisory_id,
        advisory.publish_date,
        advisory.vendor,
        advisory.product_family,
        json.dumps(advisory.affected_models),
        json.dumps({"vulnerable_below": advisory.firmware_range.vulnerable_below,
                    "fixed_in": advisory.firmware_range.fixed_in}),
        json.dumps(advisory.cve_ids),
        advisory.cvss_score,
        advisory.cvss_vector,
        advisory.attack_vector_summary,
        json.dumps(advisory.mitre_attack_ics),
        json.dumps(advisory.recommended_actions),
        advisory.plain_language_summary,
        advisory.source_url,
        fetched_at,
    )


def _row_to_advisory(row: sqlite3.Row) -> ParsedAdvisory:
    """Deserialize a DB row back to ParsedAdvisory via advisory_from_dict."""
    data = dict(row)
    data["affected_models"] = json.loads(data["affected_models"])
    data["firmware_range"] = json.loads(data["firmware_range"])
    data["cve_ids"] = json.loads(data["cve_ids"])
    data["mitre_attack_ics"] = json.loads(data["mitre_attack_ics"])
    data["recommended_actions"] = json.loads(data["recommended_actions"])
    return advisory_from_dict(data)
