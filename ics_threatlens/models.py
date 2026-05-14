"""Dataclasses shared across parsing, matching, and reporting."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Asset:
    """Local asset inventory item that never leaves the machine."""

    asset_id: str
    vendor: str
    product_family: str
    model: str
    firmware_version: str
    location: str
    criticality: str
    network_zone: str


@dataclass(frozen=True)
class FirmwareRange:
    """Firmware version boundaries extracted from a public advisory."""

    vulnerable_below: str | None = None
    fixed_in: str | None = None


@dataclass(frozen=True)
class ParsedAdvisory:
    """Structured advisory data parsed only from public text."""

    advisory_id: str
    publish_date: str
    vendor: str
    product_family: str
    affected_models: list[str]
    firmware_range: FirmwareRange
    cve_ids: list[str]
    cvss_score: float
    cvss_vector: str
    attack_vector_summary: str
    mitre_attack_ics: list[str]
    recommended_actions: list[str]
    plain_language_summary: str
    source_url: str = ""


@dataclass(frozen=True)
class PriorityScore:
    """Composite score used for local prioritization."""

    value: float
    cvss_score: float
    criticality_weight: int


@dataclass(frozen=True)
class AdvisoryMatch:
    """Local-only match between an asset and parsed public advisory data."""

    asset: Asset
    advisory: ParsedAdvisory
    priority: PriorityScore
    reasons: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Report:
    """Report data for Markdown rendering."""

    advisories: list[ParsedAdvisory]
    assets: list[Asset]
    matches: list[AdvisoryMatch]

    @property
    def unmatched_advisories(self) -> list[ParsedAdvisory]:
        """Advisories that produced no inventory match."""
        matched_ids = {m.advisory.advisory_id for m in self.matches}
        return [a for a in self.advisories if a.advisory_id not in matched_ids]

    @property
    def unaffected_asset_count(self) -> int:
        """Assets with no current advisory match."""
        matched_asset_ids = {m.asset.asset_id for m in self.matches}
        return sum(1 for a in self.assets if a.asset_id not in matched_asset_ids)
