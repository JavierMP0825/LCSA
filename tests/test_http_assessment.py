import unittest
from unittest.mock import patch

from lcsa.http_assessment import assess_http


class HttpAssessmentTests(unittest.TestCase):
    @patch("lcsa.http_assessment._request")
    def test_only_assesses_open_http_like_tcp_ports(self, request_mock):
        request_mock.return_value = {"status": 200, "headers": {}}
        snapshot = {
            "target": "127.0.0.1",
            "hosts": [{"ports": [
                {"protocol": "tcp", "port": 3000, "state": "open", "service": "unknown"},
                {"protocol": "tcp", "port": 22, "state": "open", "service": "ssh"},
                {"protocol": "tcp", "port": 8080, "state": "closed", "service": "http"},
            ]}],
        }
        result = assess_http(snapshot)
        self.assertEqual(len(result["ports_assessed"]), 1)
        self.assertEqual(result["ports_assessed"][0]["port"], 3000)
        self.assertEqual(set(result["ports_assessed"][0]["methods"]), {"HEAD", "OPTIONS", "GET"})
        self.assertEqual(request_mock.call_count, 3)

    @patch("lcsa.http_assessment.inspect_tls_certificate")
    @patch("lcsa.http_assessment._request")
    def test_tls_inspection_is_explicit_and_limited_to_https_ports(self, request_mock, tls_mock):
        request_mock.return_value = {"status": 200, "headers": {}}
        tls_mock.return_value = {"tls_version": "TLSv1.3"}
        snapshot = {
            "target": "127.0.0.1",
            "hosts": [{"ports": [
                {"protocol": "tcp", "port": 443, "state": "open", "service": "https"},
                {"protocol": "tcp", "port": 3000, "state": "open", "service": "http"},
            ]}],
        }

        without_inspection = assess_http(snapshot)
        self.assertNotIn("tls_certificate", without_inspection["ports_assessed"][0])
        tls_mock.assert_not_called()

        with_inspection = assess_http(snapshot, inspect_tls=True)
        https_result = next(
            item for item in with_inspection["ports_assessed"] if item["port"] == 443
        )
        self.assertEqual(https_result["tls_certificate"]["tls_version"], "TLSv1.3")
        tls_mock.assert_called_once_with("127.0.0.1", 443, timeout=3.0)

    @patch("lcsa.http_assessment.inspect_tls_certificate")
    @patch("lcsa.http_assessment._request")
    def test_tls_inspection_has_a_per_cycle_port_limit(self, request_mock, tls_mock):
        request_mock.return_value = {"status": 200, "headers": {}}
        tls_mock.return_value = {"tls_version": "TLSv1.3"}
        snapshot = {
            "target": "127.0.0.1",
            "hosts": [{"ports": [
                {"protocol": "tcp", "port": port, "state": "open", "service": "https"}
                for port in range(443, 450)
            ]}],
        }

        result = assess_http(snapshot, inspect_tls=True)

        self.assertEqual(tls_mock.call_count, 5)
        self.assertEqual(result["tls_ports_skipped_after_limit"], 2)


if __name__ == "__main__":
    unittest.main()
