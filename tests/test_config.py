"""Tests for provider selection configuration."""

import unittest
from pathlib import Path

import yaml


class ConfigTests(unittest.TestCase):
    def test_provider_selection_from_settings(self) -> None:
        with Path("config/settings.yaml").open("r", encoding="utf-8") as handle:
            settings = yaml.safe_load(handle)
        self.assertEqual(settings["ai"]["provider"], "gemini")


if __name__ == "__main__":
    unittest.main()
