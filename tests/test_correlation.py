import unittest

from lcsa.correlation import correlate_host_evidence


class CorrelationTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = {
            "target": "192.168.77.20",
            "hosts": [{"ports": [
                {"protocol": "tcp", "port": 22, "state": "open", "service": "ssh"},
                {"protocol": "tcp", "port": 8080, "state": "filtered", "service": "http-proxy"},
                {"protocol": "tcp", "port": 9090, "state": "closed", "service": "zeus-admin"},
            ]}],
        }
        self.evidence = {
            "schema_version": 1,
            "collected_at": "2026-12-01T20:00:00+00:00",
            "hostname": "lcsa-alma",
            "os": {"pretty_name": "AlmaLinux 10.3"},
            "interfaces": [{"name": "enp1s0", "addresses": ["192.168.77.20/24"]}],
            "listeners": [
                {"protocol": "tcp", "port": 22, "address": "0.0.0.0", "state": "LISTEN", "process": "sshd", "bind_scope": "wildcard"},
                {"protocol": "tcp", "port": 8080, "address": "0.0.0.0", "state": "LISTEN", "process": "python3", "bind_scope": "wildcard"},
            ],
            "firewalld": {"state": "running", "active_zones": [{
                "name": "public", "interfaces": ["enp1s0"], "services": ["ssh", "cockpit"], "ports": [], "target": "default", "rich_rules": [],
            }]},
            "services": {"firewalld": "active", "sshd": "active"},
        }

    def test_correlates_listening_but_filtered_port(self):
        result = correlate_host_evidence(self.snapshot, self.evidence)
        item = next(row for row in result["ports"] if row["port"] == 8080)
        self.assertEqual(item["relation"], "listening_but_filtered")
        self.assertEqual(item["listeners"][0]["process"], "python3")
        self.assertFalse(item["firewalld"]["listed_as_allowed"])

    def test_identifies_firewalld_service_rule_without_listener(self):
        result = correlate_host_evidence(self.snapshot, self.evidence)
        item = next(row for row in result["ports"] if row["port"] == 9090)
        self.assertEqual(item["relation"], "closed_no_listener_observed")
        self.assertTrue(item["firewalld"]["listed_as_allowed"])

    def test_correlates_open_ssh_listener(self):
        result = correlate_host_evidence(self.snapshot, self.evidence)
        item = next(row for row in result["ports"] if row["port"] == 22)
        self.assertEqual(item["relation"], "open_and_listening")


if __name__ == "__main__":
    unittest.main()
