import json
import tempfile
import unittest
from pathlib import Path

from lcsa.host_evidence import HostEvidenceError, load_host_evidence


class HostEvidenceTests(unittest.TestCase):
    def _write(self, directory, target="192.168.77.20"):
        path = Path(directory) / "evidence.json"
        path.write_text(json.dumps({
            "schema_version": 1,
            "target": target,
            "interfaces": [],
            "listeners": [],
            "firewalld": {"state": "running", "active_zones": []},
            "services": {},
        }), encoding="utf-8")
        return path

    def test_loads_evidence_for_matching_target(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = load_host_evidence(self._write(directory), "192.168.77.20")
            self.assertEqual(evidence["target"], "192.168.77.20")

    def test_rejects_evidence_for_another_target(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(HostEvidenceError):
                load_host_evidence(self._write(directory, "192.168.77.21"), "192.168.77.20")

    def test_rejects_unknown_schema(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(directory)
            data = json.loads(path.read_text())
            data["schema_version"] = 99
            path.write_text(json.dumps(data))
            with self.assertRaises(HostEvidenceError):
                load_host_evidence(path, "192.168.77.20")


if __name__ == "__main__":
    unittest.main()
