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


if __name__ == "__main__":
    unittest.main()
