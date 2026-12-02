import json
import tempfile
import unittest
from pathlib import Path

from lcsa.compare import compare_snapshots, find_previous_snapshot


class CompareHotfixTests(unittest.TestCase):
    def test_ignores_volatile_date_and_connection_in_nse_output(self):
        base_port = {
            "protocol": "tcp", "port": 3000, "state": "open", "service": "http",
            "scripts": {"http-headers": "HTTP/1.1 200 OK\nDate: Mon, 30 Nov 2026 15:37:50 GMT\nConnection: close\nX-Frame-Options: SAMEORIGIN"},
        }
        changed_volatile_port = {
            **base_port,
            "scripts": {"http-headers": "HTTP/1.1 200 OK\nDate: Mon, 30 Nov 2026 15:39:02 GMT\nConnection: close\nX-Frame-Options: SAMEORIGIN"},
        }
        previous = {"hosts": [{"status": "up", "ports": [base_port]}]}
        current = {"hosts": [{"status": "up", "ports": [changed_volatile_port]}]}
        self.assertEqual(compare_snapshots(previous, current), [])

    def test_keeps_real_nse_changes(self):
        previous = {"hosts": [{"status": "up", "ports": [{"protocol": "tcp", "port": 3000, "state": "open", "scripts": {"http-title": "Old title"}}]}]}
        current = {"hosts": [{"status": "up", "ports": [{"protocol": "tcp", "port": 3000, "state": "open", "scripts": {"http-title": "New title"}}]}]}
        changes = compare_snapshots(previous, current)
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["change"], "Cambio en resultado NSE")

    def test_schema_version_does_not_change_snapshot_comparability(self):
        previous = {
            "schema_version": 1,
            "hosts": [{"ports": [{"protocol": "tcp", "port": 22, "state": "closed"}]}],
        }
        current = {
            "schema_version": 2,
            "hosts": [{"ports": [{"protocol": "tcp", "port": 22, "state": "open"}]}],
        }

        changes = compare_snapshots(previous, current)

        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["change"], "Cambio de estado")

    def test_previous_snapshot_must_have_same_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            history = Path(directory)
            legacy = {"target": "127.0.0.1", "profile": "web", "timestamp": "legacy"}
            nmap = {"target": "127.0.0.1", "profile": "web", "mode": "nmap", "timestamp": "nmap"}
            both = {"target": "127.0.0.1", "profile": "web", "mode": "both", "timestamp": "both"}
            for name, data in (("snapshot_1.json", legacy), ("snapshot_2.json", nmap), ("snapshot_3.json", both)):
                (history / name).write_text(json.dumps(data), encoding="utf-8")
            current = {"target": "127.0.0.1", "profile": "web", "mode": "both", "timestamp": "current"}
            previous = find_previous_snapshot(history, current)
            self.assertEqual(previous["timestamp"], "both")

    def test_previous_snapshot_must_have_same_scan_scope_when_scope_is_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            history = Path(directory)
            old_scope = {"ports": "22,80", "top_ports": None}
            new_scope = {"ports": "22,8080", "top_ports": None}
            old = {"target": "192.0.2.10", "profile": "linux", "mode": "nmap", "scan_scope": old_scope, "timestamp": "old"}
            (history / "snapshot_old.json").write_text(json.dumps(old), encoding="utf-8")
            current = {"target": "192.0.2.10", "profile": "linux", "mode": "nmap", "scan_scope": new_scope, "timestamp": "current"}
            self.assertIsNone(find_previous_snapshot(history, current))

    def test_compares_internal_listeners_and_firewalld_ports(self):
        previous = {
            "services": {"sshd": "active"},
            "listeners": [{"protocol": "tcp", "port": 22, "address": "0.0.0.0", "process": "sshd", "state": "LISTEN"}],
            "firewalld": {"state": "running", "active_zones": [{"name": "public", "services": ["ssh"], "ports": [], "rich_rules": [], "target": "default"}]},
            "schema_version": 1,
        }
        current = {
            "services": {"sshd": "active"},
            "listeners": [
                {"protocol": "tcp", "port": 22, "address": "0.0.0.0", "process": "sshd", "state": "LISTEN"},
                {"protocol": "tcp", "port": 8080, "address": "0.0.0.0", "process": "python3", "state": "LISTEN"},
            ],
            "firewalld": {"state": "running", "active_zones": [{"name": "public", "services": ["ssh"], "ports": ["8080/tcp"], "rich_rules": [], "target": "default"}]},
            "schema_version": 1,
        }
        changes = compare_snapshots(
            {"hosts": [], "host_evidence": previous},
            {"hosts": [], "host_evidence": current},
        )
        self.assertTrue(any(change["change"] == "Listener local añadido" for change in changes))
        self.assertTrue(any("puertos configurados" in change["change"] for change in changes))


if __name__ == "__main__":
    unittest.main()
