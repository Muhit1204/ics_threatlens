"""Tests for inventory loading."""

import unittest
from pathlib import Path

from ics_threatlens.matching.inventory_loader import load_inventory, parse_inventory
from ics_threatlens.utils.error_handler import UserSafeError


class InventoryTests(unittest.TestCase):
    def test_loads_yaml_inventory(self) -> None:
        assets = load_inventory(Path("tests/fixtures/sample_inventory.yaml"))
        self.assertEqual(len(assets), 3)
        self.assertEqual(assets[0].asset_id, "PLC-DOCK-01")

    def test_rejects_malformed_inventory(self) -> None:
        with self.assertRaises(UserSafeError):
            parse_inventory({"assets": [{"asset_id": "missing-fields"}]})


if __name__ == "__main__":
    unittest.main()
