"""Registro de módulos incorporados y revisados de LCSA."""

from __future__ import annotations

from .modules.web.baseline import MODULE_ID, run
from .registry import AttackModule, AttackRegistry


def register_builtin_modules(registry: AttackRegistry) -> None:
    """Registra los módulos incluidos expresamente en el paquete de LCSA."""
    registry.register(
        AttackModule(
            module_id=MODULE_ID,
            description="GET / de solo lectura para identificar la línea base HTTP de Juice Shop.",
            handler=run,
        )
    )
