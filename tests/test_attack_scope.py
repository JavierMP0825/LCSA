import json
import tempfile
import unittest

from datetime import datetime
from pathlib import Path

from lcsa.attack.scope import ScopeError, load_scope


NOW = datetime.fromisoformat("2026-12-01T21:00:00-06:00")


def valid_scope():
    return {
        "schema_version": 1,
        "scope_id": "LCSA-LAB-JS-001",
        "expires_at": "2026-12-02T23:59:59-06:00",
        "targets": [
            {
                "ip": "10.10.10.10",
                "ports": [3000],
            }
        ],
        "allowed_modules": [
            "web.juiceshop.login_sqli",
        ],
        "limits": {
            "max_requests": 10,
            "timeout_seconds": 5,
        },
    }


class AttackScopeTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "scope.json"
        self.payload = valid_scope()

    def write_scope(self):
        self.path.write_text(
            json.dumps(self.payload),
            encoding="utf-8",
        )
        return load_scope(self.path, now=NOW)

    def test_authorizes_exact_lab_target(self):
        scope = self.write_scope()

        scope.authorize(
            "10.10.10.10",
            3000,
            "web.juiceshop.login_sqli",
            now=NOW,
        )

    def test_rejects_different_target(self):
        scope = self.write_scope()

        with self.assertRaises(ScopeError):
            scope.authorize(
                "192.168.77.20",
                3000,
                "web.juiceshop.login_sqli",
                now=NOW,
            )

    def test_rejects_unauthorized_port(self):
        scope = self.write_scope()

        with self.assertRaises(ScopeError):
            scope.authorize(
                "10.10.10.10",
                22,
                "web.juiceshop.login_sqli",
                now=NOW,
            )

    def test_rejects_unauthorized_module(self):
        scope = self.write_scope()

        with self.assertRaises(ScopeError):
            scope.authorize(
                "10.10.10.10",
                3000,
                "web.arbitrary.module",
                now=NOW,
            )

    def test_rejects_public_ip(self):
        self.payload["targets"][0]["ip"] = "8.8.8.8"

        with self.assertRaises(ScopeError):
            self.write_scope()

    def test_rejects_expired_scope(self):
        self.payload["expires_at"] = "2026-12-01T20:00:00-06:00"

        with self.assertRaises(ScopeError):
            self.write_scope()

    def test_rejects_timezone_naive_expiration(self):
        self.payload["expires_at"] = "2026-12-02T23:59:59"

        with self.assertRaises(ScopeError):
            self.write_scope()

    def test_rejects_cidr(self):
        self.payload["targets"][0]["ip"] = "192.168.77.0/24"

        with self.assertRaises(ScopeError):
            self.write_scope()

    def test_rejects_wildcard_module(self):
        self.payload["allowed_modules"] = ["*"]

        with self.assertRaises(ScopeError):
            self.write_scope()

    def test_rejects_excessive_limits(self):
        self.payload["limits"]["max_requests"] = 1000

        with self.assertRaises(ScopeError):
            self.write_scope()

    def test_rejects_unknown_fields(self):
        self.payload["allow_all"] = True

        with self.assertRaises(ScopeError):
            self.write_scope()


if __name__ == "__main__":
    unittest.main()
