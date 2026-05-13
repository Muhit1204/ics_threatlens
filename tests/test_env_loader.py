"""Tests for local .env loading."""

import os
import tempfile
import unittest
from pathlib import Path

from ics_threatlens.utils.env_loader import load_project_env


class EnvLoaderTests(unittest.TestCase):
    def test_loads_key_without_output(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / ".env"
            path.write_text("ICS_TEST_KEY=secret\n", encoding="utf-8")
            previous = os.environ.pop("ICS_TEST_KEY", None)
            try:
                load_project_env(path)
                self.assertEqual(os.environ["ICS_TEST_KEY"], "secret")
            finally:
                if previous is None:
                    os.environ.pop("ICS_TEST_KEY", None)
                else:
                    os.environ["ICS_TEST_KEY"] = previous


if __name__ == "__main__":
    unittest.main()
