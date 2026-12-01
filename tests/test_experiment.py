import json
import tempfile
import unittest
from pathlib import Path

from lcsa.experiment import ExperimentError, build_experiment, render_experiment_report


class ExperimentTests(unittest.TestCase):
    def _write(self, directory: Path, name: str, payload: dict) -> Path:
        path = directory / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def _evidence(self, listeners, ports=None):
        return {
            "schema_version": 1,
            "target": "192.168.77.20",
            "collected_at": "2026-12-01T20:00:00+00:00",
            "hostname": "lcsa-alma",
            "os": {"PRETTY_NAME": "AlmaLinux 10.3"},
            "interfaces": [],
            "listeners": listeners,
            "firewalld": {
                "state": "running",
                "active_zones": [{
                    "name": "public", "interfaces": ["enp1s0"],
                    "services": ["ssh"], "ports": ports or [],
                    "rich_rules": [], "target": "default", "masquerade": False,
                }],
            },
            "services": {"firewalld": "active", "sshd": "active"},
        }

    def _snapshot(self, state: str, service: str, evidence: dict, timestamp: str):
        return {
            "target": "192.168.77.20", "profile": "linux", "mode": "nmap",
            "timestamp": timestamp, "local_timestamp": timestamp,
            "scan_scope": {"ports": "22,8080", "top_ports": None},
            "hosts": [{"status": "up", "ports": [
                {"protocol": "tcp", "port": 22, "state": "open", "service": "ssh", "product": "OpenSSH", "version": "9.9"},
                {"protocol": "tcp", "port": 8080, "state": state, "service": service, "product": "", "version": ""},
            ]}],
            "host_evidence": evidence,
        }

    def test_builds_three_phase_firewall_experiment_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            listener = {"protocol": "tcp", "port": 8080, "address": "0.0.0.0", "process": "python3", "state": "LISTEN"}
            ev_a = self._evidence([listener])
            ev_b = self._evidence([listener], ["8080/tcp"])
            ev_c = self._evidence([listener])
            ev_clean = self._evidence([])
            a = self._write(root, "a.json", self._snapshot("filtered", "http-proxy", ev_a, "A"))
            b = self._write(root, "b.json", self._snapshot("open", "http", ev_b, "B"))
            c = self._write(root, "c.json", self._snapshot("filtered", "http-proxy", ev_c, "C"))
            clean = self._write(root, "cleanup.json", ev_clean)

            result = build_experiment("LCSA-FW-001", "Prueba de exposición TCP/8080", [
                ("A", a), ("B", b), ("C", c), ("Limpieza", clean),
            ])

            self.assertEqual(result["phase_count"], 4)
            self.assertEqual(result["target"], "192.168.77.20")
            self.assertEqual(result["transitions"][0]["changes_count"], 2)
            self.assertEqual(result["transitions"][1]["changes_count"], 2)
            self.assertTrue(any("8080" in change["item"] for change in result["transitions"][2]["changes"]))
            self.assertTrue(any(change["change"] == "Listener local eliminado" for change in result["transitions"][2]["changes"]))

    def test_rejects_mixed_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = self._write(root, "a.json", self._snapshot("filtered", "http-proxy", self._evidence([]), "A"))
            other = self._snapshot("open", "http", self._evidence([]), "B")
            other["target"] = "192.168.77.21"
            second = self._write(root, "b.json", other)
            with self.assertRaises(ExperimentError):
                build_experiment("LCSA-FW-002", "Targets distintos", [("A", first), ("B", second)])

    def test_report_escapes_untrusted_labels_and_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = self._write(root, "a.json", self._snapshot("open", "http", self._evidence([]), "A"))
            second = self._write(root, "b.json", self._snapshot("open", "http", self._evidence([]), "B"))
            result = build_experiment("LCSA-FW-003", "Informe <prueba>", [("A", source), ("B", second)])
            rendered = render_experiment_report(result)
            self.assertIn("Informe &lt;prueba&gt;", rendered)
            self.assertNotIn("Informe <prueba>", rendered)


if __name__ == "__main__":
    unittest.main()
