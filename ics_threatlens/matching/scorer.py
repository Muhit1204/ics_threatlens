"""Composite priority scoring for local matches."""

from __future__ import annotations

from ics_threatlens.constants import CRITICALITY_WEIGHTS
from ics_threatlens.models import Asset, ParsedAdvisory, PriorityScore


def score_match(asset: Asset, advisory: ParsedAdvisory) -> PriorityScore:
    """Calculate priority as CVSS*10 plus criticality weight*10."""
    weight = CRITICALITY_WEIGHTS.get(asset.criticality.lower(), 1)
    return PriorityScore(
        value=(advisory.cvss_score * 10) + (weight * 10),
        cvss_score=advisory.cvss_score,
        criticality_weight=weight,
    )
