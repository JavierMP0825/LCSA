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


if __name__ == "__main__":
    unittest.main()
