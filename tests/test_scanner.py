import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lcsa.scanner import run_scan, validate_target


class ScannerTests(unittest.TestCase):
    def test_run_scan_stamps_new_snapshot_schema(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scans_dir = root / "scans"
            history_dir = root / "history"

            def fake_run(command, **_kwargs):
                output_prefix = Path(command[command.index("-oA") + 1])
                output_prefix.with_suffix(".xml").write_text(
                    '<nmaprun version="7.95"></nmaprun>',
                    encoding="utf-8",
                )
                return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

            with patch("lcsa.scanner.subprocess.run", side_effect=fake_run):
                snapshot = run_scan(
                    "203.0.113.10",
                    "linux",
                    scans_dir,
                    history_dir,
                    ports="22",
                )

        self.assertEqual(snapshot["schema_version"], 2)

    def test_accepts_any_literal_ip_without_requiring_private_range(self):
        self.assertEqual(validate_target("203.0.113.10"), "203.0.113.10")


if __name__ == "__main__":
    unittest.main()
