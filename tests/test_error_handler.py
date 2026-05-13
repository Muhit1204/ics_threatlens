"""Tests for generic terminal error messages."""

import unittest

from ics_threatlens.utils.error_handler import safe_error_message


class ErrorHandlerTests(unittest.TestCase):
    def test_message_is_one_line(self) -> None:
        self.assertEqual(safe_error_message("Failure\nwith detail"), "Failure with detail")


if __name__ == "__main__":
    unittest.main()
