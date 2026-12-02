import contextlib
import io
import sys
import unittest
from unittest.mock import patch

from lcsa.cli import main, parse_args


class CliTests(unittest.TestCase):
    def test_optional_network_checks_default_to_disabled(self):
        with patch.object(sys, "argv", ["lcsa", "--target", "203.0.113.10"]):
            args = parse_args()

        self.assertFalse(args.inspect_tls)
        self.assertFalse(args.verify_exposure)

    def test_tls_inspection_requires_both_mode(self):
        with patch.object(
            sys,
            "argv",
            ["lcsa", "--target", "203.0.113.10", "--mode", "nmap", "--inspect-tls"],
        ), contextlib.redirect_stdout(io.StringIO()):
            result = main()

        self.assertEqual(result, 2)

    def test_ssh_validation_requires_linux_profile(self):
        with patch.object(
            sys,
            "argv",
            ["lcsa", "--target", "203.0.113.10", "--verify-exposure"],
        ), contextlib.redirect_stdout(io.StringIO()):
            result = main()

        self.assertEqual(result, 2)


if __name__ == "__main__":
    unittest.main()
