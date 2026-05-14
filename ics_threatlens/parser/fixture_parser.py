"""Offline fixture parser for tests and demos."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ics_threatlens.models import FirmwareRange, ParsedAdvisory
from ics_threatlens.parser.base import AIParser


class FixtureParser(AIParser):
    """Read already-structured advisory fixtures without network access."""

    def __init__(self, session, fixture_dir: Path) -> None:
        super().__init__(session, max_calls=10**9, delay_seconds=0)
        self.fixture_dir = fixture_dir

    def parse(self, advisory_text: str, advisory_id: str = "unknown") -> ParsedAdvisory:
        """Return a parsed advisory from a fixture matching the advisory ID."""
        fixture_path = self.fixture_dir / f"parsed_{advisory_id}.json"
        if not fixture_path.exists():
            fixture_path = self.fixture_dir / "parsed_advisory_01.json"
        with fixture_path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        return advisory_from_dict(data)


def advisory_from_dict(data: dict[str, Any]) -> ParsedAdvisory:
    """Validate and convert dictionary data into ParsedAdvisory."""
    firmware = data.get("firmware_range", {})
    return ParsedAdvisory(
        advisory_id=str(data["advisory_id"]),
        publish_date=str(data.get("publish_date", "")),
        vendor=str(data["vendor"]),
        product_family=str(data["product_family"]),
        affected_models=[str(item) for item in data.get("affected_models", [])],
        firmware_range=FirmwareRange(
            vulnerable_below=firmware.get("vulnerable_below"),
            fixed_in=firmware.get("fixed_in"),
        ),
        cve_ids=[str(item) for item in data.get("cve_ids", [])],
        cvss_score=float(data.get("cvss_score", 0.0)),
        cvss_vector=str(data.get("cvss_vector", "")),
        attack_vector_summary=str(data.get("attack_vector_summary", "")),
        mitre_attack_ics=[str(item) for item in data.get("mitre_attack_ics", [])],
        recommended_actions=[str(item) for item in data.get("recommended_actions", [])],
        plain_language_summary=str(data.get("plain_language_summary", "")),
        source_url=str(data.get("source_url", "")),
    )
