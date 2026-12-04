import unittest

from lcsa.findings import build_findings
from lcsa.linux_assessment import assess_linux


class LinuxAssessmentTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = {
            "target": "192.0.2.10",
            "hosts": [{
                "ports": [
                    {"protocol": "tcp", "port": 22, "state": "open", "service": "ssh", "product": "OpenSSH", "version": "9.2"},
                    {"protocol": "tcp", "port": 3306, "state": "open", "service": "mysql", "product": "MariaDB", "version": "11.0"},
                    {"protocol": "tcp", "port": 445, "state": "filtered", "service": "microsoft-ds"},
                    {"protocol": "tcp", "port": 8080, "state": "open", "service": "unknown"},
                    {"protocol": "udp", "port": 161, "state": "open", "service": "snmp"},
                ]
            }],
        }

    def test_classifies_open_and_filtered_tcp_ports(self):
        result = assess_linux(self.snapshot)
        self.assertEqual(result["summary"]["tcp_ports_observed"], 4)
        self.assertEqual(result["summary"]["open"], 3)
        self.assertEqual(result["summary"]["filtered"], 1)
        self.assertEqual(result["ports_observed"][0]["family"], "remote_admin")
        self.assertEqual(result["ports_observed"][1]["family"], "file_sharing")

    def test_port_number_is_fallback_when_service_is_unknown(self):
        result = assess_linux(self.snapshot)
        item = next(item for item in result["ports_observed"] if item["port"] == 8080)
        self.assertEqual(item["family"], "web")

    def test_only_open_reviewable_services_generate_findings(self):
        self.snapshot["linux_assessment"] = assess_linux(self.snapshot)
        findings = build_findings(self.snapshot)
        ids = {finding["id"] for finding in findings}
        self.assertIn("linux-network-service-22", ids)
        self.assertIn("linux-network-service-3306", ids)
        self.assertNotIn("linux-network-service-445", ids)
        self.assertNotIn("linux-network-service-8080", ids)

    def test_assessment_disclaims_internal_host_visibility(self):
        result = assess_linux(self.snapshot)
        joined_notes = " ".join(result["notes"])
        self.assertIn("SELinux", joined_notes)
        self.assertIn("firewalld", joined_notes)

    def test_includes_closed_tcp_ports_in_inventory(self):
        self.snapshot["hosts"][0]["ports"].append(
            {"protocol": "tcp", "port": 9090, "state": "closed", "service": "zeus-admin"}
        )
        result = assess_linux(self.snapshot)
        self.assertEqual(result["summary"]["closed"], 1)
        item = next(item for item in result["ports_observed"] if item["port"] == 9090)
        self.assertEqual(item["state"], "closed")
        self.assertEqual(item["family"], "remote_admin")

    def test_classifies_wildcard_cockpit_listener_as_admin_interface(self):
        self.snapshot["hosts"][0]["ports"].append(
            {"protocol": "tcp", "port": 9090, "state": "open", "service": "zeus-admin"}
        )
        self.snapshot["host_evidence"] = {
            "listeners": [{
                "protocol": "tcp",
                "port": 9090,
                "address": "0.0.0.0",
                "bind_scope": "wildcard",
                "state": "LISTEN",
            }]
        }

        result = assess_linux(self.snapshot)
        item = next(item for item in result["ports_observed"] if item["port"] == 9090)
        self.snapshot["linux_assessment"] = result
        finding = next(
            finding for finding in build_findings(self.snapshot)
            if finding["id"] == "linux-network-service-9090"
        )

        self.assertEqual(item["family"], "admin_interface")
        self.assertEqual(finding["severity"], "bajo")

    def test_does_not_infer_wildcard_binding_without_matching_listener(self):
        self.snapshot["hosts"][0]["ports"].append(
            {"protocol": "tcp", "port": 9090, "state": "open", "service": "zeus-admin"}
        )
        self.snapshot["host_evidence"] = {
            "listeners": [{
                "protocol": "tcp",
                "port": 9090,
                "address": "127.0.0.1",
                "state": "LISTEN",
            }]
        }

        result = assess_linux(self.snapshot)
        item = next(item for item in result["ports_observed"] if item["port"] == 9090)

        self.assertEqual(item["family"], "remote_admin")


if __name__ == "__main__":
    unittest.main()
