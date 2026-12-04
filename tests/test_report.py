import tempfile
import unittest
from pathlib import Path

from lcsa.report import generate_report


class ReportTests(unittest.TestCase):
    def test_generates_report_for_legacy_snapshot_without_schema_version(self):
        snapshot = {
            "target": "127.0.0.1",
            "profile": "web",
            "local_timestamp": "2026-01-01T00:00:00",
            "hosts": [],
            "findings": [],
        }
        with tempfile.TemporaryDirectory() as directory:
            report_path = generate_report(snapshot, [], Path(directory))
            report = report_path.read_text(encoding="utf-8")

        self.assertIn("127.0.0.1", report)
        self.assertIn("No se generaron observaciones.", report)

    def test_renders_executive_summary_without_optional_validation(self):
        snapshot = {
            "target": "127.0.0.1",
            "profile": "linux",
            "local_timestamp": "2026-01-01T00:00:00",
            "hosts": [],
            "findings": [{
                "id": "test-high",
                "severity": "alto",
                "title": "Servicio expuesto",
                "evidence": "TCP/22 open",
                "interpretation": "Requiere revisión contextual.",
            }],
        }
        with tempfile.TemporaryDirectory() as directory:
            report_path = generate_report(snapshot, [], Path(directory))
            report = report_path.read_text(encoding="utf-8")

        self.assertIn("Resumen ejecutivo", report)
        self.assertIn("Diagnóstico", report)
        self.assertIn("Servicio expuesto", report)
        self.assertIn("Remediación sugerida", report)
        self.assertNotIn("Validaciones protocolares opcionales", report)

    def test_renders_optional_ssh_validation_result(self):
        snapshot = {
            "target": "127.0.0.1",
            "profile": "linux",
            "local_timestamp": "2026-01-01T00:00:00",
            "hosts": [],
            "findings": [],
            "safe_validation": {
                "checks": [{
                    "probe": "ssh-banner",
                    "port": 22,
                    "banner": "SSH-2.0-test",
                    "note": "Solo banner SSH inicial.",
                }],
                "ports_skipped_after_limit": 0,
            },
        }
        with tempfile.TemporaryDirectory() as directory:
            report_path = generate_report(snapshot, [], Path(directory))
            report = report_path.read_text(encoding="utf-8")

        self.assertIn("Validaciones protocolares opcionales", report)
        self.assertIn("SSH-2.0-test", report)
        self.assertIn("22", report)


if __name__ == "__main__":
    unittest.main()
