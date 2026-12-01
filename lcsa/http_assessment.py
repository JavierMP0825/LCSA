from __future__ import annotations

import http.client
import socket
import ssl
from typing import Any


# Puertos habituales como indicio, no como prueba concluyente de HTTP.
_HTTP_PORT_HINTS = {80, 443, 3000, 5000, 8000, 8080, 8081, 8443, 8888}
_PROBES = ("HEAD", "OPTIONS", "GET")
_CAPTURE_HEADERS = {
    "allow",
    "access-control-allow-origin",
    "access-control-allow-methods",
    "cache-control",
    "content-security-policy",
    "content-type",
    "permissions-policy",
    "referrer-policy",
    "server",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "x-powered-by",
}


def _looks_like_http(port: dict[str, Any]) -> bool:
    service = str(port.get("service", "")).lower()
    tunnel = str(port.get("tunnel", "")).lower()
    return (
        "http" in service
        or (tunnel == "ssl" and port.get("port") in _HTTP_PORT_HINTS)
        or port.get("port") in _HTTP_PORT_HINTS
    )


def _request(target: str, port: int, scheme: str, method: str, timeout: float) -> dict[str, Any]:
    connection: http.client.HTTPConnection | http.client.HTTPSConnection
    if scheme == "https":
        connection = http.client.HTTPSConnection(
            target, port, timeout=timeout, context=ssl.create_default_context()
        )
    else:
        connection = http.client.HTTPConnection(target, port, timeout=timeout)

    try:
        connection.request(
            method,
            "/",
            headers={
                "User-Agent": "LCSA/0.2 (authorized lab assessment)",
                "Accept": "*/*",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        # GET is limited to a small sample; the response body is not stored.
        body_sample_bytes_read = 0
        if method == "GET":
            body_sample_bytes_read = len(response.read(1024))
        headers = {
            name.lower(): value.strip()
            for name, value in response.getheaders()
            if name.lower() in _CAPTURE_HEADERS
        }
        return {
            "status": response.status,
            "reason": str(response.reason)[:120],
            "headers": headers,
            "body_sample_bytes_read": body_sample_bytes_read,
        }
    except (OSError, http.client.HTTPException, ssl.SSLError, socket.timeout) as exc:
        return {
            "error": type(exc).__name__,
            "detail": str(exc)[:240],
        }
    finally:
        connection.close()


def assess_http(snapshot: dict[str, Any], timeout: float = 4.0, max_ports: int = 20) -> dict[str, Any]:
    """Send bounded, read-oriented HTTP requests to discovered open TCP ports.

    Redirects are not followed, no credentials are sent, and only HEAD, OPTIONS
    and GET / are used. The GET response body is sampled but never retained.
    """
    target = str(snapshot.get("target", ""))
    results: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    for host in snapshot.get("hosts", []):
        for port in host.get("ports", []):
            if port.get("protocol") == "tcp" and port.get("state") == "open" and _looks_like_http(port):
                candidates.append(port)

    for port_data in sorted(candidates, key=lambda item: int(item.get("port", 0)))[:max_ports]:
        port = int(port_data["port"])
        service = str(port_data.get("service", "")).lower()
        tunnel = str(port_data.get("tunnel", "")).lower()
        scheme = "https" if port in {443, 8443} or service == "https" or tunnel == "ssl" else "http"
        method_results = {
            method: _request(target, port, scheme, method, timeout)
            for method in _PROBES
        }
        results.append({
            "protocol": "tcp",
            "port": port,
            "scheme": scheme,
            "methods": method_results,
        })

    notes = [
        "Nmap realiza reconocimiento de red; estos son sondeos HTTP activos adicionales.",
        "Solo se consultó / con HEAD, OPTIONS y GET; no se siguieron redirecciones.",
        "El cuerpo de GET no se conserva; solo se lee una muestra máxima de 1024 bytes.",
        "Allow y Access-Control-Allow-Methods son declaraciones del servidor, no prueba de que cada método funcione.",
    ]
    return {
        "mode": "both",
        "probes": list(_PROBES),
        "ports_assessed": results,
        "notes": notes,
        "ports_skipped_after_limit": max(0, len(candidates) - max_ports),
    }
