import unittest

from lcsa.compare import compare_snapshots


class CompareTests(unittest.TestCase):
    def test_detects_http_header_and_status_changes(self):
        old = {
            "hosts": [{"status": "up", "ports": [{"protocol": "tcp", "port": 3000, "state": "open", "service": "http", "scripts": {"http-title": "old"}}]}],
            "http_assessment": {"ports_assessed": [{"scheme": "http", "protocol": "tcp", "port": 3000, "methods": {"GET": {"status": 200, "headers": {"server": "A"}}, "OPTIONS": {"status": 204, "headers": {"allow": "GET, HEAD"}}}}]},
        }
        new = {
            "hosts": [{"status": "up", "ports": [{"protocol": "tcp", "port": 3000, "state": "open", "service": "http", "scripts": {"http-title": "new"}}]}],
            "http_assessment": {"ports_assessed": [{"scheme": "http", "protocol": "tcp", "port": 3000, "methods": {"GET": {"status": 403, "headers": {"server": "B"}}, "OPTIONS": {"status": 204, "headers": {"allow": "GET, HEAD, OPTIONS"}}}}]},
        }
        changes = compare_snapshots(old, new)
        change_names = {item["change"] for item in changes}
        self.assertIn("Cambio en resultado NSE", change_names)
        self.assertIn("Cambio en respuesta HTTP", change_names)
        self.assertIn("Cambio en cabecera HTTP", change_names)


if __name__ == "__main__":
    unittest.main()
