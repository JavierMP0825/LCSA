"""Comprobación HTTP de referencia, de solo lectura, para OWASP Juice Shop."""

from __future__ import annotations

from ...models import AttackContext, ModuleOutcome

MODULE_ID = "web.http.baseline"
APPLICATION_MARKER = b"owasp juice shop"


def run(context: AttackContext) -> ModuleOutcome:
    """Realiza exactamente un GET a / y verifica la respuesta de Juice Shop."""
    response = context.http.request("GET", "/", headers={"Accept": "text/html"})

    headers = {name.lower(): value for name, value in response.headers}
    marker_found = APPLICATION_MARKER in response.body_sample.lower()
    http_ok = response.status_code == 200
    verified = http_ok and marker_found

    if verified:
        summary = "Juice Shop respondió HTTP 200 y se identificó su marca en el HTML."
    elif not http_ok:
        summary = f"El objetivo respondió HTTP {response.status_code}; no se confirmó la línea base esperada."
    else:
        summary = "HTTP 200 recibido, pero no se encontró la marca de Juice Shop en la muestra HTML."

    evidence = ({
        "method": "GET",
        "path": "/",
        "status_code": response.status_code,
        "content_type": headers.get("content-type", "unknown")[:200],
        "server": headers.get("server", "unknown")[:200],
        "application_marker_found": marker_found,
        "body_sample_bytes": len(response.body_sample),
        "body_truncated": response.body_truncated,
        "response_body_stored": False,
    },)

    return ModuleOutcome(
        summary=summary,
        verified=verified,
        requests_made=1,
        evidence=evidence,
    )
