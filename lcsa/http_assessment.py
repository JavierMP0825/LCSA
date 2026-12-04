from __future__ import annotations

import http.client
import hashlib
import socket
import ssl
import subprocess
from datetime import datetime, timezone
from typing import Any


# Puertos habituales como indicio, no como prueba concluyente de HTTP.
_HTTP_PORT_HINTS = {80, 443, 3000, 5000, 8000, 8080, 8081, 8443, 8888}
_PROBES = ("HEAD", "OPTIONS", "GET")
_MAX_TLS_PORTS = 5
_TLS_HANDSHAKE_TIMEOUT = 3.0
_CERT_DECODE_TIMEOUT = 2.0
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


def _decode_certificate_metadata(certificate_der: bytes) -> dict[str, Any]:
    try:
        completed = subprocess.run(
            [
                "openssl", "x509", "-inform", "DER", "-noout",
                "-subject", "-issuer", "-enddate", "-nameopt", "RFC2253",
            ],
            input=certificate_der,
            capture_output=True,
            check=False,
            timeout=_CERT_DECODE_TIMEOUT,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "certificate_metadata_error": type(exc).__name__,
            "certificate_metadata_detail": str(exc)[:240],
        }

    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or b"sin detalles").decode(
            "utf-8", errors="replace"
        ).strip()
        return {
            "certificate_metadata_error": "CertificateDecodeError",
            "certificate_metadata_detail": detail[:240],
        }

    fields: dict[str, str] = {}
    for line in completed.stdout.decode("utf-8", errors="replace").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            fields[key.strip().lower()] = value.strip()

    not_after = fields.get("notafter")
    expires_in_days = None
    if not_after:
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            expires_in_days = (expiry.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days
        except ValueError:
            return {
                "certificate_metadata_error": "CertificateDateParseError",
                "certificate_metadata_detail": "No se pudo interpretar la fecha de expiración del certificado.",
            }

    return {
        "subject": fields.get("subject"),
        "issuer": fields.get("issuer"),
        "not_after": not_after,
        "expires_in_days": expires_in_days,
    }


def inspect_tls_certificate(target: str, port: int, timeout: float = 5.0) -> dict[str, Any]:
    """Read certificate metadata with one bounded TLS handshake; trust is not validated."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((target, port), timeout=timeout) as connection:
            with context.wrap_socket(connection, server_hostname=target) as tls_connection:
                certificate_der = tls_connection.getpeercert(binary_form=True)
                cipher = tls_connection.cipher()
                tls_version = tls_connection.version()
    except (OSError, ssl.SSLError) as exc:
        return {"error": type(exc).__name__, "detail": str(exc)[:240]}

    result: dict[str, Any] = {
        "tls_version": tls_version,
        "cipher": cipher[0] if cipher else None,
        "trust_validation": "not_performed",
    }
    if not certificate_der:
        return {
            **result,
            "certificate_metadata_error": "NoPeerCertificate",
            "certificate_metadata_detail": "El servidor no presentó un certificado.",
        }
    result["certificate_sha256"] = hashlib.sha256(certificate_der).hexdigest()
    result.update(_decode_certificate_metadata(certificate_der))
    return result


def assess_http(
    snapshot: dict[str, Any],
    timeout: float = 4.0,
    max_ports: int = 20,
    inspect_tls: bool = False,
) -> dict[str, Any]:
    """Send bounded, read-oriented HTTP requests to discovered open TCP ports.

    Redirects are not followed, no credentials are sent, and only HEAD, OPTIONS
    and GET / are used. The GET response body is sampled but never retained.
    """
    target = str(snapshot.get("target", ""))
    results: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    tls_inspections = 0
    tls_ports_skipped = 0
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
        port_result = {
            "protocol": "tcp",
            "port": port,
            "scheme": scheme,
            "methods": method_results,
        }
        if inspect_tls and scheme == "https":
            if tls_inspections < _MAX_TLS_PORTS:
                port_result["tls_certificate"] = inspect_tls_certificate(
                    target,
                    port,
                    timeout=min(timeout, _TLS_HANDSHAKE_TIMEOUT),
                )
                tls_inspections += 1
            else:
                tls_ports_skipped += 1
        results.append(port_result)

    notes = [
        "Nmap realiza reconocimiento de red; estos son sondeos HTTP activos adicionales.",
        "Solo se consultó / con HEAD, OPTIONS y GET; no se siguieron redirecciones.",
        "El cuerpo de GET no se conserva; solo se lee una muestra máxima de 1024 bytes.",
        "Allow y Access-Control-Allow-Methods son declaraciones del servidor, no prueba de que cada método funcione.",
    ]
    if inspect_tls:
        notes.append(
            "La inspección TLS realiza un handshake de solo lectura y no valida la confianza del certificado; "
            f"se inspeccionan como máximo {_MAX_TLS_PORTS} puertos por ciclo. "
            "OpenSSL CLI se usa opcionalmente para decodificar sus metadatos."
        )
    result = {
        "mode": "both",
        "probes": list(_PROBES),
        "ports_assessed": results,
        "notes": notes,
        "ports_skipped_after_limit": max(0, len(candidates) - max_ports),
    }
    if inspect_tls:
        result["tls_ports_skipped_after_limit"] = tls_ports_skipped
    return result
