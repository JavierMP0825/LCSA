import unittest
from unittest.mock import call, patch

from tools.collect_linux_evidence import collect_firewalld, parse_active_zones


class ActiveZoneParserTests(unittest.TestCase):
    def test_removes_default_annotation_from_zone_name(self):
        zones = parse_active_zones("public (default)\n  interfaces: enp1s0\n")
        self.assertEqual(len(zones), 1)
        self.assertEqual(zones[0]["name"], "public")
        self.assertEqual(zones[0]["interfaces"], ["enp1s0"])

    def test_parses_multiple_zones_and_sources(self):
        raw = (
            "public (default)\n  interfaces: enp1s0\n"
            "trusted\n  interfaces: virbr1\n  sources: 192.168.77.0/24\n"
        )
        zones = parse_active_zones(raw)
        self.assertEqual([z["name"] for z in zones], ["public", "trusted"])
        self.assertEqual(zones[1]["interfaces"], ["virbr1"])
        self.assertEqual(zones[1]["sources"], ["192.168.77.0/24"])


class CollectFirewalldTests(unittest.TestCase):
    @patch("tools.collect_linux_evidence.run")
    def test_queries_services_ports_target_and_masquerade_correctly(self, mocked_run):
        mocked_run.side_effect = [
            ("running", 0),
            ("public (default)\n  interfaces: enp1s0", 0),
            ("cockpit dhcpv6-client ssh", 0),
            ("", 0),
            ("default", 0),
            ("", 0),
            ("no", 1),
        ]
        result = collect_firewalld()
        zone = result["active_zones"][0]
        self.assertEqual(zone["name"], "public")
        self.assertEqual(zone["services"], ["cockpit", "dhcpv6-client", "ssh"])
        self.assertEqual(zone["ports"], [])
        self.assertEqual(zone["target"], "default")
        self.assertEqual(zone["target_scope"], "permanent")
        self.assertFalse(zone["masquerade"])
        self.assertEqual(zone["query_status"]["masquerade"], "ok")
        self.assertEqual(zone["query_errors"], {})

        commands = [item.args[0] for item in mocked_run.call_args_list]
        self.assertIn("--permanent", commands[4])
        self.assertIn("--zone=public", commands[4])
        self.assertNotIn("--zone=public (default)", commands[2])

    @patch("tools.collect_linux_evidence.run")
    def test_does_not_store_command_errors_as_service_names(self, mocked_run):
        mocked_run.side_effect = [
            ("running", 0),
            ("public (default)\n  interfaces: enp1s0", 0),
            ("Error: INVALID_ZONE: public (default)", 2),
            ("", 0),
            ("default", 0),
            ("", 0),
            ("no", 1),
        ]
        result = collect_firewalld()
        zone = result["active_zones"][0]
        self.assertEqual(zone["services"], [])
        self.assertEqual(zone["query_status"]["services"], "error")
        self.assertIn("services", zone["query_errors"])
        self.assertNotIn("Error:", zone["services"])
        self.assertFalse(zone["masquerade"])
        self.assertEqual(zone["query_status"]["masquerade"], "ok")

    @patch("tools.collect_linux_evidence.run")
    def test_records_real_masquerade_query_errors(self, mocked_run):
        mocked_run.side_effect = [
            ("running", 0),
            ("public\n  interfaces: enp1s0", 0),
            ("ssh", 0),
            ("", 0),
            ("default", 0),
            ("", 0),
            ("Error: INVALID_ZONE", 2),
        ]
        zone = collect_firewalld()["active_zones"][0]
        self.assertEqual(zone["masquerade"], "unknown")
        self.assertEqual(zone["query_status"]["masquerade"], "error")
        self.assertIn("masquerade", zone["query_errors"])


if __name__ == "__main__":
    unittest.main()
