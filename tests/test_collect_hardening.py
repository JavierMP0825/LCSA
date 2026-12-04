import json
import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.collect_linux_evidence import (
    collect_hardening_services,
    collect_iptables,
    collect_kernel_network_params,
    collect_mac_status,
    collect_nftables,
    main,
    parse_sshd_config,
)


class ExtendedCollectorTests(unittest.TestCase):
    @patch("tools.collect_linux_evidence.run")
    def test_collects_nftables_json_and_reports_command_errors(self, mocked_run):
        mocked_run.return_value = (json.dumps({"nftables": []}), 0)
        self.assertEqual(collect_nftables(), {"available": True, "ruleset": {"nftables": []}})
        mocked_run.assert_called_with(["nft", "-j", "list", "ruleset"], timeout=4)

        mocked_run.return_value = ("nft unavailable", 127)
        self.assertEqual(
            collect_nftables(),
            {"available": False, "error": "nft unavailable"},
        )

    @patch("tools.collect_linux_evidence.run")
    def test_collects_iptables_rules_and_reports_oversized_output(self, mocked_run):
        mocked_run.return_value = ("*filter\nCOMMIT\n", 0)
        self.assertEqual(
            collect_iptables(),
            {"available": True, "rules": ["*filter", "COMMIT"]},
        )

        mocked_run.return_value = ("x" * 1_000_001, 0)
        self.assertFalse(collect_iptables()["available"])

    @patch("tools.collect_linux_evidence.run")
    def test_collects_hardening_service_states_and_errors(self, mocked_run):
        mocked_run.side_effect = [("active", 0), ("systemctl unavailable", 127)]

        services, errors = collect_hardening_services()

        self.assertEqual(services, {"fail2ban": "active", "sshguard": "unknown"})
        self.assertEqual(errors["sshguard"]["return_code"], 127)

    @patch("tools.collect_linux_evidence.run")
    def test_mac_status_distinguishes_disabled_from_unavailable(self, mocked_run):
        mocked_run.side_effect = [("Enforcing", 0), ("", 1)]
        status = collect_mac_status()
        self.assertEqual(status["selinux_mode"], "Enforcing")
        self.assertFalse(status["apparmor_enabled"])
        self.assertEqual(status["collection_errors"], {})

        mocked_run.side_effect = [("getenforce missing", 127), ("aa-status missing", 127)]
        status = collect_mac_status()
        self.assertEqual(status["selinux_mode"], "unavailable")
        self.assertIsNone(status["apparmor_enabled"])
        self.assertIn("apparmor", status["collection_errors"])

    def test_parses_only_global_sshd_directives_and_keeps_defaults_unknown(self):
        config = parse_sshd_config(
            """
            # PasswordAuthentication yes
            PermitRootLogin no # comment
            PasswordAuthentication no
            Match User test
                PubkeyAuthentication no
            """
        )

        self.assertEqual(config["PermitRootLogin"], "no")
        self.assertEqual(config["PasswordAuthentication"], "no")
        self.assertEqual(config["PubkeyAuthentication"], "unknown")
        self.assertEqual(config["MaxAuthTries"], "unknown")

    @patch.object(Path, "read_text", autospec=True)
    def test_kernel_params_use_unknown_for_unreadable_values(self, mocked_read):
        def read_value(path, encoding=None):
            if str(path).endswith("ip_forward"):
                return "1\n"
            raise OSError("permission denied")

        mocked_read.side_effect = read_value

        self.assertEqual(
            collect_kernel_network_params(),
            {"ip_forward": "1", "tcp_syncookies": "unknown"},
        )

    def test_main_writes_extended_evidence_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "evidence.json"
            patchers = (
                patch.object(
                    sys,
                    "argv",
                    ["collector", "--target", "203.0.113.10", "--output", str(output_path)],
                ),
                patch("tools.collect_linux_evidence.os.geteuid", return_value=0),
                patch("tools.collect_linux_evidence.read_os_release", return_value={}),
                patch("tools.collect_linux_evidence.collect_interfaces", return_value=[]),
                patch("tools.collect_linux_evidence.collect_listeners", return_value=[]),
                patch("tools.collect_linux_evidence.collect_firewalld", return_value={
                    "state": "running", "active_zones": [], "collection_errors": {},
                }),
                patch("tools.collect_linux_evidence.collect_service_states", return_value={}),
                patch("tools.collect_linux_evidence.collect_nftables", return_value={"available": True, "ruleset": {}}),
                patch("tools.collect_linux_evidence.collect_iptables", return_value={"available": True, "rules": []}),
                patch("tools.collect_linux_evidence.collect_hardening_services", return_value=({}, {})),
                patch("tools.collect_linux_evidence.collect_mac_status", return_value={
                    "selinux_mode": "Enforcing", "apparmor_enabled": True, "collection_errors": {},
                }),
                patch("tools.collect_linux_evidence.collect_sshd_config", return_value={}),
                patch("tools.collect_linux_evidence.collect_kernel_network_params", return_value={}),
            )
            with contextlib.ExitStack() as stack:
                for patcher in patchers:
                    stack.enter_context(patcher)
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                result = main()

            evidence = json.loads(output_path.read_text(encoding="utf-8"))

        self.assertEqual(result, 0)
        self.assertEqual(evidence["schema_version"], 1)
        self.assertEqual(evidence["target"], "203.0.113.10")
        self.assertIn("firewall_nftables", evidence)
        self.assertIn("hardening_services", evidence)
        self.assertIn("sshd_config", evidence)


if __name__ == "__main__":
    unittest.main()
