import unittest

from lcsa.attack.models import AttackContext, ModuleOutcome
from lcsa.attack.registry import (
    AttackModule,
    AttackRegistry,
    RegistryError,
)


def dummy_handler(context: AttackContext) -> ModuleOutcome:
    return ModuleOutcome(
        summary="Prueba simulada.",
        verified=None,
        requests_made=0,
    )


class AttackRegistryTests(unittest.TestCase):

    def setUp(self):
        self.registry = AttackRegistry()
        self.module = AttackModule(
            module_id="web.http.baseline",
            description="Comprobación HTTP de referencia.",
            handler=dummy_handler,
        )

    def test_registers_and_retrieves_module(self):
        self.registry.register(self.module)

        result = self.registry.get("web.http.baseline")

        self.assertEqual(result, self.module)

    def test_rejects_duplicate_module(self):
        self.registry.register(self.module)

        with self.assertRaises(RegistryError):
            self.registry.register(self.module)

    def test_rejects_invalid_identifier(self):
        invalid = AttackModule(
            module_id="*",
            description="Módulo inválido.",
            handler=dummy_handler,
        )

        with self.assertRaises(RegistryError):
            self.registry.register(invalid)

    def test_rejects_short_description(self):
        invalid = AttackModule(
            module_id="web.http.invalid",
            description="  ",
            handler=dummy_handler,
        )

        with self.assertRaises(RegistryError):
            self.registry.register(invalid)

    def test_rejects_non_callable_handler(self):
        invalid = AttackModule(
            module_id="web.http.invalid",
            description="Handler inválido.",
            handler="no-es-una-funcion",
        )

        with self.assertRaises(RegistryError):
            self.registry.register(invalid)

    def test_rejects_unregistered_module_lookup(self):
        with self.assertRaises(RegistryError):
            self.registry.get("web.unknown.module")

    def test_contains_and_lists_modules(self):
        self.registry.register(self.module)

        self.assertTrue(
            self.registry.contains("web.http.baseline")
        )
        self.assertFalse(
            self.registry.contains("web.unknown.module")
        )
        self.assertEqual(
            [item.module_id for item in self.registry.list_modules()],
            ["web.http.baseline"],
        )

    def test_rejects_non_attack_module_object(self):
        with self.assertRaises(RegistryError):
            self.registry.register("web.http.baseline")


if __name__ == "__main__":
    unittest.main()
