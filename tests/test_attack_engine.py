import json
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from lcsa.attack.engine import AttackEngine
from lcsa.attack.models import (
    AttackRequest,
    ExecutionStatus,
    ModuleOutcome,
)
from lcsa.attack.registry import (
    AttackModule,
    AttackRegistry,
)
from lcsa.attack.scope import load_scope


def scope_data():
    return {
        "schema_version": 1,
        "scope_id": "LCSA-ENGINE-001",
        "expires_at": "2099-12-31T23:59:59-06:00",
        "targets": [
            {
                "ip": "10.10.10.10",
                "ports": [3000],
            }
        ],
        "allowed_modules": [
            "web.http.baseline",
            "web.http.missing",
        ],
        "limits": {
            "max_requests": 1,
            "timeout_seconds": 5,
        },
    }


class FakeResponse:

    status = 200

    def getheaders(self):
        return [("Content-Type", "text/html")]

    def read(self, amount):
        return b"Juice Shop test response"


class FakeConnection:

    calls = []

    def __init__(self, host, port, timeout):
        self.host = host
        self.port = port
        self.timeout = timeout
        FakeConnection.calls.append(self)

    def request(self, method, path, body=None, headers=None):
        self.method = method
        self.path = path

    def getresponse(self):
        return FakeResponse()

    def close(self):
        pass


class AttackEngineTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

        self.scope_path = Path(self.tmp.name) / "scope.json"
        self.scope_path.write_text(
            json.dumps(scope_data()),
            encoding="utf-8",
        )

        self.scope = load_scope(self.scope_path)

        self.registry = AttackRegistry()
        self.engine = AttackEngine(self.scope, self.registry)

        FakeConnection.calls.clear()

    def test_executes_registered_module(self):
        called = []

        def handler(context):
            called.append(context)

            return ModuleOutcome(
                summary="Módulo simulado ejecutado.",
                verified=True,
            )

        self.registry.register(
            AttackModule(
                module_id="web.http.baseline",
                description="Prueba simulada de referencia.",
                handler=handler,
            )
        )

        result = self.engine.execute(
            AttackRequest(
                target="10.10.10.10",
                port=3000,
                module_id="web.http.baseline",
            )
        )

        self.assertEqual(result.status, ExecutionStatus.COMPLETED)
        self.assertTrue(result.verified)
        self.assertEqual(result.requests_made, 0)
        self.assertEqual(len(called), 1)

    def test_rejects_out_of_scope_without_invoking_handler(self):
        called = []

        self.registry.register(
            AttackModule(
                module_id="web.http.baseline",
                description="Prueba simulada de referencia.",
                handler=lambda context: called.append(context),
            )
        )

        result = self.engine.execute(
            AttackRequest(
                target="192.168.77.20",
                port=3000,
                module_id="web.http.baseline",
            )
        )

        self.assertEqual(result.status, ExecutionStatus.REJECTED)
        self.assertEqual(called, [])
        self.assertEqual(result.requests_made, 0)

    def test_rejects_unregistered_module(self):
        result = self.engine.execute(
            AttackRequest(
                target="10.10.10.10",
                port=3000,
                module_id="web.http.missing",
            )
        )

        self.assertEqual(result.status, ExecutionStatus.REJECTED)

    def test_records_handler_error(self):
        def handler(context):
            raise RuntimeError("Error simulado.")

        self.registry.register(
            AttackModule(
                module_id="web.http.baseline",
                description="Prueba simulada de error.",
                handler=handler,
            )
        )

        result = self.engine.execute(
            AttackRequest(
                target="10.10.10.10",
                port=3000,
                module_id="web.http.baseline",
            )
        )

        self.assertEqual(result.status, ExecutionStatus.ERROR)
        self.assertIn("RuntimeError", result.error)

    def test_counts_real_transport_requests_and_enforces_limit(self):
        def handler(context):
            first = context.http.request("GET", "/")
            self.assertEqual(first.status_code, 200)

            # El límite autorizado es de una solicitud.
            context.http.request("GET", "/")

            return ModuleOutcome(
                summary="Esta línea no debería ejecutarse.",
                verified=None,
            )

        self.registry.register(
            AttackModule(
                module_id="web.http.baseline",
                description="Prueba del límite de solicitudes.",
                handler=handler,
            )
        )

        with patch(
            "lcsa.attack.transport.http.client.HTTPConnection",
            FakeConnection,
        ):
            result = self.engine.execute(
                AttackRequest(
                    target="10.10.10.10",
                    port=3000,
                    module_id="web.http.baseline",
                )
            )

        self.assertEqual(result.status, ExecutionStatus.ERROR)
        self.assertEqual(result.requests_made, 1)
        self.assertEqual(len(FakeConnection.calls), 1)

    def test_rejects_write_methods(self):
        def handler(context):
            context.http.request("POST", "/")

            return ModuleOutcome(
                summary="No debería completarse.",
                verified=None,
            )

        self.registry.register(
            AttackModule(
                module_id="web.http.baseline",
                description="Prueba de métodos HTTP.",
                handler=handler,
            )
        )

        result = self.engine.execute(
            AttackRequest(
                target="10.10.10.10",
                port=3000,
                module_id="web.http.baseline",
            )
        )

        self.assertEqual(result.status, ExecutionStatus.ERROR)
        self.assertEqual(result.requests_made, 0)

    def test_records_response_metadata_without_full_body(self):
        def handler(context):
            response = context.http.request("GET", "/")

            return ModuleOutcome(
                summary="Respuesta HTTP recibida.",
                verified=response.status_code == 200,
                evidence=(
                    {
                        "status_code": response.status_code,
                        "sample_bytes": len(response.body_sample),
                        "truncated": response.body_truncated,
                    },
                ),
            )

        self.registry.register(
            AttackModule(
                module_id="web.http.baseline",
                description="Comprobación HTTP simulada.",
                handler=handler,
            )
        )

        with patch(
            "lcsa.attack.transport.http.client.HTTPConnection",
            FakeConnection,
        ):
            result = self.engine.execute(
                AttackRequest(
                    target="10.10.10.10",
                    port=3000,
                    module_id="web.http.baseline",
                )
            )

        self.assertEqual(result.status, ExecutionStatus.COMPLETED)
        self.assertTrue(result.verified)
        self.assertEqual(result.requests_made, 1)
        self.assertEqual(result.evidence[0]["status_code"], 200)


if __name__ == "__main__":
    unittest.main()
