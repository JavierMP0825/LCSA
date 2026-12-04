from __future__ import annotations

from typing import Any, Callable

from .risk import normalize_severity, risk_summary


_LINUX_TITLES = {
    "admin_interface": "Interfaz de administración accesible en todas las interfaces",
    "remote_admin": "Servicio de administración remota accesible",
    "database": "Servicio de datos accesible desde el origen del escaneo",
    "file_sharing": "Servicio de compartición de archivos accesible",
    "directory": "Servicio de directorio accesible",
    "container_api": "API de contenedores u orquestación accesible",
    "legacy_protocol": "Servicio de protocolo heredado accesible",
    "network_management": "Servicio de administración de red accesible",
}


def _http_findings(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for assessed_port in snapshot.get("http_assessment", {}).get("ports_assessed", []):
        methods = assessed_port.get("methods", {})
        get_result = methods.get("GET", {})
        if "error" in get_result:
            continue
        headers = get_result.get("headers", {})
        port = assessed_port.get("port")
        scheme = assessed_port.get("scheme", "http")

        recommendations = [
            ("content-security-policy", "Cabecera Content-Security-Policy no observada"),
            ("x-content-type-options", "Cabecera X-Content-Type-Options no observada"),
            ("x-frame-options", "Cabecera X-Frame-Options no observada"),
            ("referrer-policy", "Cabecera Referrer-Policy no observada"),
            ("permissions-policy", "Cabecera Permissions-Policy no observada"),
        ]
        if scheme == "https":
            recommendations.append(("strict-transport-security", "Cabecera Strict-Transport-Security no observada"))

        for header, title in recommendations:
            if not headers.get(header):
                findings.append({
                    "id": f"http-header-missing-{header}-{port}",
                    "source": "HTTP GET /",
                    "severity": "bajo",
                    "title": title,
                    "evidence": f"No apareció {header} en las cabeceras capturadas de {scheme.upper()} TCP/{port}.",
                    "interpretation": "Es una observación de configuración. Por sí sola no confirma una vulnerabilidad; su relevancia depende del contenido y del contexto de la aplicación.",
                })

        for header in ("server", "x-powered-by"):
            if headers.get(header):
                findings.append({
                    "id": f"http-disclosure-{header}-{port}",
                    "source": "HTTP GET /",
                    "severity": "informativo",
                    "title": f"Divulgación de tecnología mediante {header}",
                    "evidence": f"{header}: {headers[header]}",
                    "interpretation": "La cabecera revela información tecnológica. Esto no demuestra por sí mismo una debilidad explotable.",
                })

        allow = methods.get("OPTIONS", {}).get("headers", {}).get("allow")
        cors_methods = methods.get("OPTIONS", {}).get("headers", {}).get("access-control-allow-methods")
        if allow or cors_methods:
            findings.append({
                "id": f"http-methods-advertised-{port}",
                "source": "HTTP OPTIONS /",
                "severity": "informativo",
                "title": "Métodos HTTP anunciados por el servidor",
                "evidence": "; ".join(part for part in (f"Allow: {allow}" if allow else "", f"Access-Control-Allow-Methods: {cors_methods}" if cors_methods else "") if part),
                "interpretation": "Las cabeceras anuncian métodos permitidos; LCSA no prueba métodos de escritura ni concluye que estén habilitados en todos los recursos.",
            })
    return findings


def _linux_findings(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    assessment = snapshot.get("linux_assessment", {})
    for item in assessment.get("ports_observed", []):
        if item.get("state") != "open" or item.get("family") not in _LINUX_TITLES:
            continue

        port = item.get("port")
        product = " ".join(part for part in (item.get("product", ""), item.get("version", ""), item.get("extra_info", "")) if part).strip()
        service = item.get("service") or item.get("label") or "servicio no identificado"
        evidence = f"TCP/{port} open; servicio: {service}; clasificación: {item.get('label', item.get('family', ''))}"
        if product:
            evidence += f"; producto/versión: {product}"

        findings.append({
            "id": f"linux-network-service-{port}",
            "source": "Inventario TCP derivado de Nmap",
            "severity": "bajo" if item.get("family") == "admin_interface" else "informativo",
            "title": _LINUX_TITLES[item["family"]],
            "evidence": evidence,
            "remediation": "Confirma que la interfaz administrativa debe estar expuesta y restringe su enlace o acceso de red si no es necesario." if item.get("family") == "admin_interface" else "",
            "interpretation": (
                "El servicio respondió como accesible desde el origen del escaneo. Verifica si su exposición está permitida por la política del laboratorio. "
                "Este resultado no determina la exposición a Internet ni valida autenticación, cifrado, parches o configuración interna del host."
            ),
        })
    return findings



def _correlation_findings(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    correlation = snapshot.get("linux_correlation", {})
    for item in correlation.get("ports", []):
        relation = item.get("relation")
        port = item.get("port")
        protocol = str(item.get("protocol", "tcp")).upper()
        listeners = item.get("listeners", [])
        listener_text = ", ".join(
            f"{entry.get('process', 'proceso desconocido')} en {entry.get('address', '?')}:{port}"
            for entry in listeners
        ) or "sin listener compatible en la captura local"
        firewall = item.get("firewalld", {})
        zone = firewall.get("zone") or "zona no determinada"
        rule_state = firewall.get("listed_as_allowed")
        rule_text = "listado" if rule_state is True else "no listado" if rule_state is False else "desconocido"

        if relation == "listening_but_filtered":
            findings.append({
                "id": f"correlation-listener-filtered-{protocol.lower()}-{port}",
                "source": "Correlación Nmap + evidencia local exportada",
                "severity": "informativo",
                "title": "Servicio local escuchando, pero filtrado desde el origen del escaneo",
                "evidence": f"Nmap: {item.get('nmap_state')}; listener: {listener_text}; firewalld ({zone}): regla de servicio/puerto {rule_text}.",
                "interpretation": "El host reportó un socket compatible, mientras Nmap no pudo alcanzar el puerto desde el origen de evaluación. La causa puede incluir firewalld u otras capas de filtrado; la lista de zona no calcula por sí sola el veredicto efectivo.",
            })
        elif relation == "open_without_listener_evidence":
            findings.append({
                "id": f"correlation-open-no-listener-{protocol.lower()}-{port}",
                "source": "Correlación Nmap + evidencia local exportada",
                "severity": "informativo",
                "title": "Puerto alcanzable sin listener coincidente en la evidencia local",
                "evidence": f"Nmap observó {protocol.upper()}/{port} open; {listener_text}.",
                "interpretation": "Las capturas pueden corresponder a momentos distintos o a una dirección/namespace diferente. Verifica el alcance y la hora de ambas fuentes antes de concluir que existe una inconsistencia.",
            })
        elif relation == "closed_no_listener_observed" and rule_state is True:
            findings.append({
                "id": f"correlation-firewalld-rule-no-listener-{protocol.lower()}-{port}",
                "source": "Correlación Nmap + evidencia local exportada",
                "severity": "informativo",
                "title": "Regla de servicio/puerto listada sin listener observado",
                "evidence": f"Nmap: {protocol.upper()}/{port} closed; zona firewalld {zone}: regla asociada listada; {listener_text}.",
                "interpretation": "La zona contiene un servicio o puerto asociado, pero no se observó un proceso escuchando en la captura local. Una regla permisiva no implica que exista un servicio activo.",
            })
    return findings


def _all_ports_filtered_findings(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    if snapshot.get("profile") != "linux" or snapshot.get("host_evidence"):
        return []

    ports = [
        port
        for host in snapshot.get("hosts", [])
        for port in host.get("ports", [])
    ]
    if not ports or not all(
        str(port.get("state", "")).lower() == "filtered"
        and str(port.get("reason", "")).lower() == "no-response"
        for port in ports
    ):
        return []

    return [{
        "id": "linux-all-ports-filtered-no-response",
        "source": "Inventario de puertos derivado de Nmap",
        "severity": "informativo",
        "title": "Todos los puertos analizados aparecen filtrados sin respuesta",
        "evidence": f"Nmap observó {len(ports)} puertos filtrados con razón no-response; no se adjuntó evidencia local.",
        "interpretation": "Esto es indistinguible entre un host protegido por firewall, inalcanzable o apagado. Confirma la conectividad o adjunta evidencia local antes de concluir que el host está protegido.",
        "remediation": "Verifica la IP, la ruta y el estado del host; si tienes acceso autorizado, adjunta evidencia local para contextualizar el resultado.",
    }]


def _tls_findings(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for assessed_port in snapshot.get("http_assessment", {}).get("ports_assessed", []):
        certificate = assessed_port.get("tls_certificate", {})
        if not isinstance(certificate, dict):
            continue
        try:
            expires_in_days = int(certificate["expires_in_days"])
        except (KeyError, TypeError, ValueError):
            expires_in_days = None

        port = assessed_port.get("port")
        version = str(certificate.get("tls_version", ""))
        if expires_in_days is not None and expires_in_days < 15:
            findings.append({
                "id": f"tls-certificate-expiring-{port}",
                "source": "Handshake TLS de solo lectura",
                "severity": "alto",
                "title": "Certificado TLS vencido o próximo a vencer",
                "evidence": f"TCP/{port}: vence en {expires_in_days} días ({certificate.get('not_after', 'fecha no disponible')}).",
                "interpretation": "La fecha observada requiere revisión; LCSA no valida la cadena de confianza ni la identidad del certificado.",
                "remediation": "Revisa la vigencia y renueva el certificado mediante el proceso autorizado del servicio.",
            })
        elif version in {"TLSv1", "TLSv1.1"}:
            findings.append({
                "id": f"tls-legacy-version-{port}",
                "source": "Handshake TLS de solo lectura",
                "severity": "medio",
                "title": f"Versión TLS heredada negociada: {version}",
                "evidence": f"TCP/{port} negoció {version}.",
                "interpretation": "La versión observada es antigua; el impacto depende de clientes y configuración compatibles.",
                "remediation": "Revisa la configuración TLS y deshabilita versiones heredadas si la compatibilidad lo permite.",
            })
    return findings


def _ssh_config_findings(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    if snapshot.get("profile") != "linux":
        return []
    evidence = snapshot.get("host_evidence", {})
    config = evidence.get("sshd_config", {}) if isinstance(evidence, dict) else {}
    if not isinstance(config, dict):
        return []

    checks = (
        ("PermitRootLogin", "yes", "Acceso SSH directo de root configurado", "Revisa si el acceso SSH directo de root es necesario y aplica la política aprobada."),
        ("PasswordAuthentication", "yes", "Autenticación SSH por contraseña configurada", "Confirma que la autenticación por contraseña está permitida por la política del entorno."),
        ("PubkeyAuthentication", "no", "Autenticación SSH por clave pública deshabilitada", "Revisa si se requiere autenticación por clave pública según la política del entorno."),
    )
    findings = []
    for directive, observed_value, title, remediation in checks:
        value = str(config.get(directive, "unknown")).strip().lower()
        if value != observed_value:
            continue
        findings.append({
            "id": f"linux-sshd-config-{directive.lower()}",
            "source": "Directivas observadas en el archivo principal sshd_config",
            "severity": "informativo",
            "title": title,
            "evidence": f"{directive} {config.get(directive)}",
            "interpretation": "La evidencia solo refleja directivas globales observadas en el archivo principal; no resuelve Include ni representa necesariamente la configuración efectiva.",
            "remediation": remediation,
        })
    return findings


Evaluator = Callable[[dict[str, Any]], list[dict[str, Any]]]
_COMMON_EVALUATORS: tuple[Evaluator, ...] = (
    _http_findings, _linux_findings, _correlation_findings, _tls_findings,
)
EVALUATORS: dict[str, tuple[Evaluator, ...]] = {
    "web": _COMMON_EVALUATORS,
    "linux": _COMMON_EVALUATORS + (_all_ports_filtered_findings, _ssh_config_findings),
}


def build_findings(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    """Create cautious observations from HTTP and Nmap-derived Linux evidence."""
    evaluators = EVALUATORS.get(str(snapshot.get("profile", "web")), EVALUATORS["web"])
    findings = [
        finding
        for evaluator in evaluators
        for finding in evaluator(snapshot)
    ]

    for finding in findings:
        finding["severity"] = normalize_severity(str(finding.get("severity", "informativo")))
    findings.sort(key=lambda item: (-{"crítico": 4, "alto": 3, "medio": 2, "bajo": 1, "informativo": 0}[item["severity"]], item["id"]))
    return findings


def summarize_findings(findings: list[dict[str, Any]]) -> dict[str, int]:
    return risk_summary(findings)
