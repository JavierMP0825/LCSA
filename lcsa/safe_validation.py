from __future__ import annotations

import socket
from typing import Any

MAX_SSH_BANNER_CHECKS = 5


def check_ssh_auth_methods(target: str, port: int, timeout: float = 5.0) -> dict[str, Any]:
    """Read only the initial SSH server banner; do not negotiate or authenticate."""
    try:
        with socket.create_connection((target, port), timeout=timeout) as connection:
            banner = connection.recv(256).decode("utf-8", errors="replace").strip()
    except OSError as exc:
        return {"error": type(exc).__name__, "detail": str(exc)[:240]}
    return {
        "banner": banner,
        "note": "Solo banner SSH inicial; no se negoció autenticación.",
    }


def summarize(target: str, port: int, probe: str) -> dict[str, Any]:
    if probe != "ssh-banner":
        raise ValueError(f"Comprobación no soportada: {probe}")
    return {
        "probe": probe,
        "port": port,
        **check_ssh_auth_methods(target, port),
    }
