"""Transporte HTTP limitado para módulos de LCSA."""

from __future__ import annotations

import http.client

from collections.abc import Mapping
from urllib.parse import urlsplit

from .models import HTTPResult


class RequestLimitExceeded(RuntimeError):
    """El módulo agotó su presupuesto de solicitudes."""


class SafeHTTPTransport:
    """Cliente HTTP ligado a una IP y puerto ya autorizados."""

    ALLOWED_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
    ALLOWED_HEADERS = frozenset({"accept", "content-type"})
    MAX_BODY_SAMPLE = 4096

    def __init__(
        self,
        target: str,
        port: int,
        timeout_seconds: int,
        max_requests: int,
    ) -> None:
        self.target = target
        self.port = port
        self.timeout_seconds = timeout_seconds
        self.max_requests = max_requests
        self.requests_made = 0

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
    ) -> HTTPResult:
        if not isinstance(method, str):
            raise ValueError("El método HTTP debe ser texto.")

        method = method.upper()

        if method not in self.ALLOWED_METHODS:
            raise ValueError(f"Método HTTP no permitido: {method}")

        if not isinstance(path, str) or not path.startswith("/"):
            raise ValueError("La ruta debe ser relativa al origen y comenzar con '/'.")

        parsed = urlsplit(path)

        if (
            parsed.scheme
            or parsed.netloc
            or path.startswith("//")
            or parsed.fragment
            or "\\" in path
            or any(ord(char) < 32 or ord(char) == 127 for char in path)
        ):
            raise ValueError("La ruta HTTP no es válida.")

        if body is not None:
            raise ValueError("El transporte actual solo admite solicitudes sin cuerpo.")

        clean_headers: dict[str, str] = {}

        if headers is not None:
            if not isinstance(headers, Mapping):
                raise ValueError("Los encabezados deben ser un mapa.")

            for name, value in headers.items():
                if not isinstance(name, str) or not isinstance(value, str):
                    raise ValueError("Los encabezados deben ser cadenas.")

                normalized_name = name.lower()

                if normalized_name not in self.ALLOWED_HEADERS:
                    raise ValueError(f"Encabezado no permitido: {name}")

                if "\r" in value or "\n" in value or len(value) > 512:
                    raise ValueError("Valor de encabezado no válido.")

                clean_headers[normalized_name] = value

        if self.requests_made >= self.max_requests:
            raise RequestLimitExceeded(
                "El módulo agotó el límite de solicitudes autorizado."
            )

        # Se cuenta incluso si la conexión falla.
        self.requests_made += 1

        connection = http.client.HTTPConnection(
            self.target,
            self.port,
            timeout=self.timeout_seconds,
        )

        try:
            connection.request(
                method,
                path,
                body=None,
                headers=clean_headers,
            )

            response = connection.getresponse()
            raw_body = response.read(self.MAX_BODY_SAMPLE + 1)

            truncated = len(raw_body) > self.MAX_BODY_SAMPLE
            body_sample = raw_body[:self.MAX_BODY_SAMPLE]

            response_headers = tuple(
                (str(name)[:100], str(value)[:500])
                for name, value in response.getheaders()[:40]
            )

            return HTTPResult(
                status_code=response.status,
                headers=response_headers,
                body_sample=body_sample,
                body_truncated=truncated,
            )
        finally:
            connection.close()
