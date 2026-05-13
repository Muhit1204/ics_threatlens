"""Load and validate local YAML asset inventory."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from ics_threatlens.models import Asset
from ics_threatlens.utils.error_handler import UserSafeError

REQUIRED_FIELDS = {
    "asset_id",
    "vendor",
    "product_family",
    "model",
    "firmware_version",
    "location",
    "criticality",
    "network_zone",
}


def load_inventory(path: Path) -> list[Asset]:
    """Load local inventory from YAML using safe_load."""
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
    except OSError as exc:
        raise UserSafeError("Inventory could not be read.") from exc
    return parse_inventory(data)


def parse_inventory(data: dict[str, Any]) -> list[Asset]:
    """Validate inventory data and return typed assets."""
    if not isinstance(data, dict) or not isinstance(data.get("assets"), list):
        raise UserSafeError("Inventory format is invalid.")
    assets: list[Asset] = []
    for item in data["assets"]:
        if not isinstance(item, dict) or not REQUIRED_FIELDS.issubset(item):
            raise UserSafeError("Inventory asset entry is invalid.")
        assets.append(
            Asset(
                asset_id=str(item["asset_id"]),
                vendor=str(item["vendor"]),
                product_family=str(item["product_family"]),
                model=str(item["model"]),
                firmware_version=str(item["firmware_version"]),
                location=str(item["location"]),
                criticality=str(item["criticality"]).lower(),
                network_zone=str(item["network_zone"]),
            )
        )
    return assets
