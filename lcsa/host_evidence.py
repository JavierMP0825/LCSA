from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any


class HostEvidenceError(ValueError):
    """Invalid or mismatched evidence exported by the authorized target host."""


def load_host_evidence(path: Path, expected_target: str) -> dict[str, Any]:
    """Load a collector JSON file and bind it to the requested target IP."""
    try:
        data = json.loads(path.expanduser().read_text(encoding="utf-8"))
    except OSError as exc:
        raise HostEvidenceError(f"No se pudo leer la evidencia interna: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise HostEvidenceError(f"El archivo de evidencia no contiene JSON válido: {exc}") from exc

    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise HostEvidenceError("Formato de evidencia no compatible (se requiere schema_version=1).")
    try:
        evidence_target = str(ipaddress.ip_address(str(data.get("target", ""))))
        requested_target = str(ipaddress.ip_address(expected_target))
    except ValueError as exc:
        raise HostEvidenceError("La evidencia y el objetivo deben utilizar direcciones IP válidas.") from exc
    if evidence_target != requested_target:
        raise HostEvidenceError(
            f"La evidencia pertenece a {evidence_target}, pero el objetivo del escaneo es {requested_target}."
        )

    for key in ("interfaces", "listeners"):
        if not isinstance(data.get(key), list):
            raise HostEvidenceError(f"La evidencia no contiene una lista válida '{key}'.")
    if not isinstance(data.get("firewalld"), dict):
        raise HostEvidenceError("La evidencia no contiene el objeto 'firewalld'.")
    if not isinstance(data.get("services"), dict):
        raise HostEvidenceError("La evidencia no contiene el objeto 'services'.")
    data["target"] = evidence_target
    return data
