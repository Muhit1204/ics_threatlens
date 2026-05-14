"""Deterministic local asset-to-advisory matching."""

from __future__ import annotations

import re

from ics_threatlens.models import AdvisoryMatch, Asset, ParsedAdvisory
from ics_threatlens.matching.scorer import score_match


def match_advisories(
    assets: list[Asset],
    advisories: list[ParsedAdvisory],
    scoring_config: dict | None = None,
) -> list[AdvisoryMatch]:
    """Return sorted local matches for assets and parsed advisories."""
    score_kwargs = _scoring_kwargs(scoring_config)
    matches: list[AdvisoryMatch] = []
    for advisory in advisories:
        for asset in assets:
            reasons = match_reasons(asset, advisory)
            if reasons:
                matches.append(
                    AdvisoryMatch(
                        asset=asset,
                        advisory=advisory,
                        priority=score_match(asset, advisory, **score_kwargs),
                        reasons=reasons,
                    )
                )
    return sorted(matches, key=lambda item: item.priority.value, reverse=True)


def _scoring_kwargs(scoring_config: dict | None) -> dict:
    """Extract scorer keyword arguments from optional config dict."""
    if not scoring_config:
        return {}
    kwargs = {}
    if "cvss_multiplier" in scoring_config:
        kwargs["cvss_multiplier"] = float(scoring_config["cvss_multiplier"])
    if "criticality_multiplier" in scoring_config:
        kwargs["criticality_multiplier"] = float(scoring_config["criticality_multiplier"])
    if "criticality_weights" in scoring_config:
        kwargs["criticality_weights"] = {
            k: int(v) for k, v in scoring_config["criticality_weights"].items()
        }
    return kwargs


def match_reasons(asset: Asset, advisory: ParsedAdvisory) -> list[str]:
    """Return match reasons, or an empty list when the asset is not affected."""
    reasons: list[str] = []
    if normalize(asset.vendor) not in normalize(advisory.vendor):
        return []
    reasons.append("vendor")
    if not text_overlap(asset.product_family, advisory.product_family):
        return []
    reasons.append("product_family")
    if advisory.affected_models and not any(text_overlap(asset.model, model) for model in advisory.affected_models):
        return []
    reasons.append("model")
    if not firmware_is_vulnerable(asset.firmware_version, advisory):
        return []
    reasons.append("firmware")
    return reasons


def normalize(value: str) -> str:
    """Normalize text for conservative exact/substring matching."""
    return re.sub(r"[^a-z0-9]+", " ", value.lower()).strip()


def text_overlap(left: str, right: str) -> bool:
    """Return true when normalized strings match by exact or substring logic."""
    left_norm = normalize(left)
    right_norm = normalize(right)
    return bool(left_norm and right_norm and (left_norm in right_norm or right_norm in left_norm))


def firmware_is_vulnerable(asset_version: str, advisory: ParsedAdvisory) -> bool:
    """Evaluate firmware against the vulnerable-below or fixed-in boundary."""
    boundary = advisory.firmware_range.vulnerable_below or advisory.firmware_range.fixed_in
    if not boundary:
        return True
    asset_tuple = version_tuple(asset_version)
    boundary_tuple = version_tuple(boundary)
    if not asset_tuple or not boundary_tuple:
        return asset_version.strip().lower() != boundary.strip().lower()
    return asset_tuple < boundary_tuple


def version_tuple(version: str) -> tuple[int, ...] | None:
    """Normalize firmware strings such as V3.1.2 to comparable tuples."""
    numbers = re.findall(r"\d+", version)
    if not numbers:
        return None
    return tuple(int(part) for part in numbers)
