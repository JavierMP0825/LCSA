"""Registro explícito de módulos de pruebas autorizados."""

from __future__ import annotations

import re

from dataclasses import dataclass
from typing import Callable

from .models import AttackContext, ModuleOutcome


MODULE_ID_PATTERN = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")


class RegistryError(ValueError):
    """Error relacionado con el registro de módulos."""


ModuleHandler = Callable[[AttackContext], ModuleOutcome]


@dataclass(frozen=True)
class AttackModule:
    """Definición de un módulo incorporado al código de LCSA."""

    module_id: str
    description: str
    handler: ModuleHandler


class AttackRegistry:
    """Registro en memoria de módulos explícitamente incorporados."""

    def __init__(self) -> None:
        self._modules: dict[str, AttackModule] = {}

    def register(self, module: AttackModule) -> None:
        """Registra un módulo después de validar su definición."""

        if not isinstance(module, AttackModule):
            raise RegistryError(
                "Solo se pueden registrar objetos AttackModule."
            )

        if (
            not isinstance(module.module_id, str)
            or not MODULE_ID_PATTERN.fullmatch(module.module_id)
        ):
            raise RegistryError("El identificador del módulo no es válido.")

        if (
            not isinstance(module.description, str)
            or not 3 <= len(module.description.strip()) <= 240
        ):
            raise RegistryError(
                "La descripción debe contener entre 3 y 240 caracteres."
            )

        if not callable(module.handler):
            raise RegistryError("El handler del módulo debe ser invocable.")

        if module.module_id in self._modules:
            raise RegistryError(
                f"El módulo ya está registrado: {module.module_id}"
            )

        self._modules[module.module_id] = module

    def get(self, module_id: str) -> AttackModule:
        """Obtiene un módulo registrado por su identificador."""

        try:
            return self._modules[module_id]
        except KeyError as exc:
            raise RegistryError(
                f"Módulo no registrado: {module_id}"
            ) from exc

    def contains(self, module_id: str) -> bool:
        """Indica si existe un módulo con ese identificador."""

        return module_id in self._modules

    def list_modules(self) -> tuple[AttackModule, ...]:
        """Devuelve los módulos registrados en orden determinista."""

        return tuple(
            self._modules[module_id]
            for module_id in sorted(self._modules)
        )
