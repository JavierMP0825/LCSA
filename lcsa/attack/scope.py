from __future__ import annotations

import ipaddress
import json
import re

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class ScopeError(ValueError):
    """Error de validación del alcance autorizado."""


_SCOPE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_MODULE_ID = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")

_ROOT_KEYS = {
    "schema_version",
    "scope_id",
    "expires_at",
    "targets",
    "allowed_modules",
    "limits",
}

_TARGET_KEYS = {"ip", "ports"}
_LIMIT_KEYS = {"max_requests", "timeout_seconds"}


@dataclass(frozen=True)
class ScopedTarget:
    """Objetivo y puertos TCP expresamente autorizados."""

    ip: str
    ports: frozenset[int]


@dataclass(frozen=True)
class AttackScope:
    """Alcance explícito de una ejecución del motor ofensivo."""

    scope_id: str
    expires_at: datetime
    targets: tuple[ScopedTarget, ...]
    allowed_modules: frozenset[str]
    max_requests: int
    timeout_seconds: int

    def authorize(
        self,
        target: str,
        port: int,
        module_id: str,
        *,
        now: datetime | None = None,
    ) -> None:
        """Rechaza cualquier combinación fuera del alcance autorizado."""

        current = now or datetime.now(timezone.utc)

        if current.tzinfo is None or current.utcoffset() is None:
            raise ScopeError("La fecha de validación debe incluir zona horaria.")

        if current.astimezone(timezone.utc) >= self.expires_at:
            raise ScopeError("El alcance autorizado ha expirado.")

        try:
            normalized_ip = str(ipaddress.ip_address(target))
        except ValueError as exc:
            raise ScopeError("El objetivo debe ser una IP literal válida.") from exc

        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ScopeError("El puerto TCP no es válido.")

        if not isinstance(module_id, str) or not _MODULE_ID.fullmatch(module_id):
            raise ScopeError("El identificador del módulo no es válido.")

        if module_id not in self.allowed_modules:
            raise ScopeError(f"Módulo no autorizado: {module_id}")

        for entry in self.targets:
            if entry.ip == normalized_ip and port in entry.ports:
                return

        raise ScopeError(
            f"Objetivo o puerto fuera del alcance autorizado: "
            f"{normalized_ip}:{port}"
        )


def _require_keys(
    data: dict[str, Any],
    expected: set[str],
    context: str,
) -> None:
    missing = expected - data.keys()
    unknown = data.keys() - expected

    if missing:
        raise ScopeError(
            f"Faltan campos en {context}: {', '.join(sorted(missing))}"
        )

    if unknown:
        raise ScopeError(
            f"Campos desconocidos en {context}: {', '.join(sorted(unknown))}"
        )


def _private_ip(value: Any) -> str:
    if not isinstance(value, str):
        raise ScopeError("La dirección IP debe ser una cadena de texto.")

    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ScopeError(f"Dirección IP no válida: {value}") from exc

    if (
        not address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
    ):
        raise ScopeError(
            f"Solo se permiten direcciones IP privadas unicast: {value}"
        )

    return str(address)


def _parse_expiration(value: Any) -> datetime:
    if not isinstance(value, str):
        raise ScopeError("'expires_at' debe ser una fecha ISO 8601.")

    try:
        expiration = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ScopeError("'expires_at' no contiene una fecha válida.") from exc

    if expiration.tzinfo is None or expiration.utcoffset() is None:
        raise ScopeError("'expires_at' debe incluir una zona horaria.")

    return expiration.astimezone(timezone.utc)


def _positive_integer(
    value: Any,
    name: str,
    minimum: int,
    maximum: int,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ScopeError(f"'{name}' debe ser un entero.")

    if not minimum <= value <= maximum:
        raise ScopeError(
            f"'{name}' debe estar entre {minimum} y {maximum}."
        )

    return value


def load_scope(
    path: Path,
    *,
    now: datetime | None = None,
) -> AttackScope:
    """Carga y valida un archivo JSON de alcance autorizado."""

    path = Path(path).expanduser()

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ScopeError(f"No se pudo leer el archivo de alcance: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ScopeError(f"JSON de alcance inválido: {exc}") from exc

    if not isinstance(data, dict):
        raise ScopeError("El alcance debe ser un objeto JSON.")

    _require_keys(data, _ROOT_KEYS, "el alcance")

    if data["schema_version"] != 1:
        raise ScopeError("Versión de esquema de alcance no compatible.")

    scope_id = data["scope_id"]
    if not isinstance(scope_id, str) or not _SCOPE_ID.fullmatch(scope_id):
        raise ScopeError("scope_id no es válido.")

    expires_at = _parse_expiration(data["expires_at"])

    targets_data = data["targets"]
    if not isinstance(targets_data, list) or not targets_data:
        raise ScopeError("Debe existir al menos un objetivo autorizado.")

    targets: list[ScopedTarget] = []
    seen_ips: set[str] = set()

    for item in targets_data:
        if not isinstance(item, dict):
            raise ScopeError("Cada objetivo debe ser un objeto JSON.")

        _require_keys(item, _TARGET_KEYS, "un objetivo")

        ip = _private_ip(item["ip"])

        if ip in seen_ips:
            raise ScopeError(f"Objetivo duplicado: {ip}")

        seen_ips.add(ip)

        ports_data = item["ports"]
        if not isinstance(ports_data, list) or not ports_data:
            raise ScopeError(f"El objetivo {ip} necesita puertos autorizados.")

        ports = frozenset(
            _positive_integer(port, "ports", 1, 65535)
            for port in ports_data
        )

        if len(ports) != len(ports_data):
            raise ScopeError(f"Hay puertos duplicados en el objetivo {ip}.")

        targets.append(ScopedTarget(ip=ip, ports=ports))

    modules_data = data["allowed_modules"]

    if not isinstance(modules_data, list) or not modules_data:
        raise ScopeError("Debe autorizarse al menos un módulo.")

    for module_id in modules_data:
        if not isinstance(module_id, str) or not _MODULE_ID.fullmatch(module_id):
            raise ScopeError(f"Identificador de módulo inválido: {module_id}")

    if len(set(modules_data)) != len(modules_data):
        raise ScopeError("Hay identificadores de módulos duplicados.")

    limits = data["limits"]

    if not isinstance(limits, dict):
        raise ScopeError("'limits' debe ser un objeto JSON.")

    _require_keys(limits, _LIMIT_KEYS, "limits")

    max_requests = _positive_integer(
        limits["max_requests"], "max_requests", 1, 50
    )
    timeout_seconds = _positive_integer(
        limits["timeout_seconds"], "timeout_seconds", 1, 10
    )

    scope = AttackScope(
        scope_id=scope_id,
        expires_at=expires_at,
        targets=tuple(targets),
        allowed_modules=frozenset(modules_data),
        max_requests=max_requests,
        timeout_seconds=timeout_seconds,
    )

    current = now or datetime.now(timezone.utc)

    if current.tzinfo is None or current.utcoffset() is None:
        raise ScopeError("La fecha de validación debe incluir zona horaria.")

    if current.astimezone(timezone.utc) >= scope.expires_at:
        raise ScopeError("El alcance autorizado ya ha expirado.")

    return scope
