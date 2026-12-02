import unittest

from lcsa.findings import build_findings


class FindingsTests(unittest.TestCase):
    def test_creates_cautious_observations(self):
        snapshot = {"http_assessment": {"ports_assessed": [{
            "port": 3000, "scheme": "http", "methods": {
                "GET": {"status": 200, "headers": {"server": "example"}},
                "OPTIONS": {"status": 204, "headers": {"allow": "GET, HEAD"}},
            }
        }]}}
        findings = build_findings(snapshot)
        self.assertTrue(any("Content-Security-Policy" in item["title"] for item in findings))
        self.assertTrue(any(item["severity"] == "informativo" for item in findings))
        self.assertTrue(all("no confirma" in item["interpretation"] or "no demuestra" in item["interpretation"] or "no prueba" in item["interpretation"] or "no" in item["interpretation"].lower() for item in findings))

    def test_warns_when_all_linux_ports_are_filtered_without_local_evidence(self):
        snapshot = {
            "profile": "linux",
            "hosts": [{"ports": [
                {"protocol": "tcp", "port": 22, "state": "filtered", "reason": "no-response"},
                {"protocol": "tcp", "port": 443, "state": "filtered", "reason": "no-response"},
            ]}],
        }

        findings = build_findings(snapshot)

        self.assertIn(
            "linux-all-ports-filtered-no-response",
            {finding["id"] for finding in findings},
        )

    def test_does_not_warn_about_all_filtered_when_local_evidence_is_present(self):
        snapshot = {
            "profile": "linux",
            "hosts": [{"ports": [
                {"protocol": "tcp", "port": 22, "state": "filtered", "reason": "no-response"},
            ]}],
            "host_evidence": {"listeners": []},
        }

        findings = build_findings(snapshot)

        self.assertNotIn(
            "linux-all-ports-filtered-no-response",
            {finding["id"] for finding in findings},
        )

    def test_reports_observed_ssh_directives_as_contextual_informational_findings(self):
        snapshot = {
            "profile": "linux",
            "host_evidence": {
                "sshd_config": {
                    "PermitRootLogin": "yes",
                    "PasswordAuthentication": "no",
                    "PubkeyAuthentication": "unknown",
                    "MaxAuthTries": "unknown",
                }
            },
        }

        findings = build_findings(snapshot)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["id"], "linux-sshd-config-permitrootlogin")
        self.assertEqual(findings[0]["severity"], "informativo")
        self.assertIn("representa necesariamente", findings[0]["interpretation"])

    def test_tls_findings_use_certificate_dates_and_legacy_versions(self):
        snapshot = {
            "profile": "web",
            "http_assessment": {"ports_assessed": [
                {
                    "port": 443,
                    "tls_certificate": {
                        "expires_in_days": -1,
                        "not_after": "Jan 01 00:00:00 2000 GMT",
                        "tls_version": "TLSv1.3",
                    },
                },
                {
                    "port": 8443,
                    "tls_certificate": {"tls_version": "TLSv1.1"},
                },
            ]},
        }

        findings = build_findings(snapshot)

        by_id = {finding["id"]: finding for finding in findings}
        self.assertEqual(by_id["tls-certificate-expiring-443"]["severity"], "alto")
        self.assertEqual(by_id["tls-legacy-version-8443"]["severity"], "medio")


if __name__ == "__main__":
    unittest.main()
