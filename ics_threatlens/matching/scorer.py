"""Composite priority scoring for local matches."""

from __future__ import annotations

from ics_threatlens.constants import CRITICALITY_WEIGHTS
from ics_threatlens.models import Asset, ParsedAdvisory, PriorityScore


def score_match(
    asset: Asset,
    advisory: ParsedAdvisory,
    cvss_multiplier: float = 10.0,
    criticality_multiplier: float = 10.0,
    criticality_weights: dict[str, int] | None = None,
) -> PriorityScore:
    """Calculate priority as CVSS*cvss_multiplier plus criticality_weight*criticality_multiplier."""
    weights = criticality_weights if criticality_weights is not None else CRITICALITY_WEIGHTS
    weight = weights.get(asset.criticality.lower(), 1)
    return PriorityScore(
        value=(advisory.cvss_score * cvss_multiplier) + (weight * criticality_multiplier),
        cvss_score=advisory.cvss_score,
        criticality_weight=weight,
    )
