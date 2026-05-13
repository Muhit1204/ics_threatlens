"""Tests for hash-only audit logging."""

import tempfile
import unittest
from pathlib import Path

from ics_threatlens.utils.audit_logger import log_api_call


class AuditLoggerTests(unittest.TestCase):
    def test_audit_log_omits_raw_payload(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            log_path = Path(temp_dir) / "api_audit.log"
            log_api_call(log_path, "ICSA-test", "raw public advisory payload", 200, 100)
            audit = log_path.read_text(encoding="utf-8")
            self.assertIn("payload_sha256", audit)
            self.assertNotIn("raw public advisory payload", audit)


if __name__ == "__main__":
    unittest.main()
