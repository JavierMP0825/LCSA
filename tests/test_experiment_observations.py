from __future__ import annotations

import csv
import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path

from tools.analyze_experiment_observations import build_analysis, render_markdown
from tools.build_experiment_final_report import build_report
from tools.experiment_http_probe import build_parser, validate_private_ipv4
from tools.experiment_firewalld_gate import allow_rule, block_rule, parse_ports


class ExperimentObservationTests(unittest.TestCase):
    def write_phase(self, root: Path, label: str, client_ip: str, rows: list[dict]) -> Path:
        csv_path = root / f"{label}.csv"
        fields = [
            "attempted_at_utc", "phase", "phase_started_utc", "phase_duration_seconds",
            "target", "scheme", "port", "method", "path", "http_status",
            "latency_ms", "outcome", "error",
        ]
        with csv_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)
        start = "2026-12-04T10:00:00Z" if label == "SIN_PROTECCION" else "2026-12-04T10:10:00Z"
        end = "2026-12-04T10:10:00Z" if label == "SIN_PROTECCION" else "2026-12-04T10:20:00Z"
        metadata = {
            "schema_version": 1,
            "phase": label,
            "target": "192.168.77.20",
            "client_ip": client_ip,
            "started_at_utc": start,
            "ended_at_utc": end,
            "requested_duration_seconds": 600,
            "actual_duration_seconds": 600,
            "interrupted": False,
        }
        csv_path.with_suffix(csv_path.suffix + ".meta.json").write_text(json.dumps(metadata), encoding="utf-8")
        return csv_path

    def test_probe_rejects_public_or_non_ipv4_targets(self):
        with self.assertRaises(Exception):
            validate_private_ipv4("8.8.8.8")
        with self.assertRaises(Exception):
            validate_private_ipv4("2001:db8::1")
        self.assertEqual(validate_private_ipv4("192.168.77.20"), "192.168.77.20")

    def test_firewalld_rules_are_source_specific_and_block_has_precedence(self):
        allow = allow_rule("192.168.77.45", 80)
        block = block_rule("192.168.77.45", 80)
        self.assertIn('source address="192.168.77.45"', allow)
        self.assertIn('port port="80" protocol="tcp" accept', allow)
        self.assertIn('priority="-100"', block)
        self.assertTrue(block.endswith("reject"))
        self.assertEqual(parse_ports("80,443,80"), [80, 443])

    def test_probe_cli_parser_accepts_http_only_phase(self):
        args = build_parser().parse_args([
            "--target", "192.168.77.20", "--client-ip", "192.168.77.45",
            "--phase", "SIN_PROTECCION", "--http-port", "3000", "--https-port", "0",
            "--output", "probe.csv",
        ])
        self.assertEqual(args.http_port, 3000)
        self.assertEqual(args.https_port, 0)
        self.assertEqual(args.client_ip, "192.168.77.45")

    def test_analyzes_probe_eve_and_pcap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rows_a = [
                {"attempted_at_utc": "2026-12-04T10:00:01Z", "phase": "SIN_PROTECCION", "phase_started_utc": "2026-12-04T10:00:00Z", "phase_duration_seconds": 600, "target": "192.168.77.20", "scheme": "http", "port": 80, "method": "GET", "path": "/", "http_status": 200, "latency_ms": 12.0, "outcome": "http_response", "error": ""},
                {"attempted_at_utc": "2026-12-04T10:00:01Z", "phase": "SIN_PROTECCION", "phase_started_utc": "2026-12-04T10:00:00Z", "phase_duration_seconds": 600, "target": "192.168.77.20", "scheme": "https", "port": 443, "method": "GET", "path": "/", "http_status": 200, "latency_ms": 20.0, "outcome": "http_response", "error": ""},
            ]
            rows_b = [
                {"attempted_at_utc": "2026-12-04T10:10:01Z", "phase": "PROTEGIDO", "phase_started_utc": "2026-12-04T10:10:00Z", "phase_duration_seconds": 600, "target": "192.168.77.20", "scheme": "http", "port": 80, "method": "GET", "path": "/", "http_status": "", "latency_ms": 2.0, "outcome": "connection_error", "error": "OSError"},
            ]
            a = self.write_phase(root, "SIN_PROTECCION", "192.168.77.45", rows_a)
            b = self.write_phase(root, "PROTEGIDO", "192.168.77.45", rows_b)
            eve = root / "eve.json"
            events = [
                {"timestamp": "2026-12-04T10:00:02+0000", "event_type": "http", "src_ip": "192.168.77.45", "dest_ip": "192.168.77.20", "http": {"status": 200, "http_method": "GET", "http_user_agent": "LCSA-10x10-Lab-Probe/1.0"}},
                {"timestamp": "2026-12-04T10:10:02+0000", "event_type": "alert", "src_ip": "192.168.77.45", "dest_ip": "192.168.77.20", "alert": {"signature_id": 123, "signature": "Test signature"}},
                {"timestamp": "2026-12-04T10:10:03+0000", "event_type": "http", "src_ip": "192.168.77.88", "dest_ip": "192.168.77.20", "http": {"status": 200, "http_method": "GET"}},
            ]
            eve.write_text("\n".join(json.dumps(event) for event in events) + "\n", encoding="utf-8")
            pcap_a = root / "a.pcap"
            pcap_a.write_bytes(b"test-pcap-content")

            analysis = build_analysis(
                [("SIN_PROTECCION", a), ("PROTEGIDO", b)],
                eve,
                [("SIN_PROTECCION", pcap_a)],
            )
            self.assertEqual(analysis["phases"][0]["total_attempts"], 2)
            self.assertEqual(analysis["phases"][0]["reachability_pct"], 100.0)
            self.assertEqual(analysis["phases"][1]["reachability_pct"], 0.0)
            self.assertEqual(analysis["suricata"]["PROTEGIDO"]["correlated_events"], 1)
            self.assertEqual(analysis["suricata"]["PROTEGIDO"]["alerts"]["SID 123: Test signature"], 1)
            self.assertEqual(
                analysis["suricata"]["SIN_PROTECCION"]["http_user_agents"]["LCSA-10x10-Lab-Probe/1.0"],
                1,
            )
            self.assertNotIn("192.168.77.88", json.dumps(analysis["suricata"]))
            self.assertEqual(len(analysis["pcaps"]["SIN_PROTECCION"]["sha256"]), 64)
            self.assertIn("Resumen de sondas", render_markdown(analysis))

    def test_final_report_requires_same_target(self):
        experiment = {"experiment_id": "TEST", "target": "192.168.77.20", "phases": [], "transitions": []}
        analysis = {"target": "192.168.77.21", "phases": [], "suricata": {}, "pcaps": {}}
        with self.assertRaises(ValueError):
            build_report(experiment, analysis)

    def test_final_report_combines_comparisons(self):
        experiment = {
            "experiment_id": "LCSA-AB-001", "title": "A/B test", "target": "192.168.77.20",
            "created_at": "2026-12-04T10:00:00Z",
            "phases": [{"label": "PROTEGIDO", "timestamp": "now", "port_summary": {"open": 1, "filtered": 1, "closed": 0}, "host_evidence": {"listeners": [], "firewalld_state": "running"}}],
            "transitions": [{"from_phase": "SIN_PROTECCION", "to_phase": "PROTEGIDO", "changes_count": 1, "changes": [{"item": "tcp/80", "change": "Estado TCP", "before": "open", "after": "filtered"}]}],
        }
        analysis = {
            "target": "192.168.77.20", "created_at_utc": "2026-12-04T10:20:00Z",
            "phases": [{"label": "SIN_PROTECCION", "started_at_utc": "10:00", "ended_at_utc": "10:10", "total_attempts": 40, "http_responses": 40, "network_errors": 0, "reachability_pct": 100.0, "http_2xx_pct_of_attempts": 100.0, "response_latency_ms": {"median": 10, "p95": 15}},
                       {"label": "PROTEGIDO", "started_at_utc": "10:10", "ended_at_utc": "10:20", "total_attempts": 40, "http_responses": 0, "network_errors": 40, "reachability_pct": 0.0, "http_2xx_pct_of_attempts": 0.0, "response_latency_ms": {"median": None, "p95": None}}],
            "suricata": {
                "SIN_PROTECCION": {
                    "available": True,
                    "correlated_events": 1,
                    "event_types": {"http": 1},
                    "http_statuses": {"200": 1},
                    "http_user_agents": {"LCSA-10x10-Lab-Probe/1.0": 1},
                    "tls_versions": {},
                    "alerts": {},
                }
            },
            "pcaps": {},
        }
        rendered = build_report(experiment, analysis)
        self.assertIn("LCSA-10x10-Lab-Probe/1.0", rendered)
        self.assertIn("-100.00 puntos porcentuales", rendered)
        self.assertIn("LCSA-AB-001", rendered)
        self.assertIn("tcp/80", rendered)


if __name__ == "__main__":
    unittest.main()
