from __future__ import annotations

from collections import Counter
from typing import Any


# Port numbers are classification hints only. Nmap's service identification
# takes precedence when it provides a recognizable service name.
_PORT_HINTS: dict[int, tuple[str, str]] = {
    21: ("legacy_protocol", "FTP"),
    22: ("remote_admin", "SSH"),
    23: ("legacy_protocol", "Telnet"),
    25: ("mail", "SMTP"),
    53: ("dns", "DNS"),
    80: ("web", "HTTP"),
    110: ("mail", "POP3"),
    111: ("file_sharing", "RPC bind"),
    139: ("file_sharing", "NetBIOS"),
    143: ("mail", "IMAP"),
    161: ("network_management", "SNMP"),
    389: ("directory", "LDAP"),
    443: ("web", "HTTPS"),
    445: ("file_sharing", "SMB"),
    465: ("mail", "SMTPS"),
    587: ("mail", "SMTP submission"),
    636: ("directory", "LDAPS"),
    873: ("file_sharing", "rsync"),
    993: ("mail", "IMAPS"),
    995: ("mail", "POP3S"),
    1433: ("database", "Microsoft SQL Server"),
    1521: ("database", "Oracle Database"),
    2049: ("file_sharing", "NFS"),
    2375: ("container_api", "Docker API"),
    2376: ("container_api", "Docker API TLS"),
    3000: ("web", "HTTP (puerto alternativo)"),
    3306: ("database", "MySQL/MariaDB"),
    3389: ("remote_admin", "RDP"),
    5432: ("database", "PostgreSQL"),
    5900: ("remote_admin", "VNC"),
    5985: ("remote_admin", "WinRM"),
    5986: ("remote_admin", "WinRM TLS"),
    6379: ("database", "Redis"),
    6443: ("container_api", "Kubernetes API"),
    8000: ("web", "HTTP alternativo"),
    8080: ("web", "HTTP alternativo"),
    8081: ("web", "HTTP alternativo"),
    8443: ("web", "HTTPS alternativo"),
    8888: ("web", "HTTP alternativo"),
    9090: ("remote_admin", "Cockpit"),
    9200: ("database", "Elasticsearch API"),
    10250: ("container_api", "Kubernetes kubelet API"),
}

_SERVICE_HINTS: dict[str, tuple[str, str]] = {
    "ssh": ("remote_admin", "SSH"),
    "telnet": ("legacy_protocol", "Telnet"),
    "ftp": ("legacy_protocol", "FTP"),
    "microsoft-ds": ("file_sharing", "SMB"),
    "netbios-ssn": ("file_sharing", "NetBIOS"),
    "nfs": ("file_sharing", "NFS"),
    "rsync": ("file_sharing", "rsync"),
    "ldap": ("directory", "LDAP"),
    "ldaps": ("directory", "LDAPS"),
    "mysql": ("database", "MySQL/MariaDB"),
    "postgresql": ("database", "PostgreSQL"),
    "ms-sql-s": ("database", "Microsoft SQL Server"),
    "oracle": ("database", "Oracle Database"),
    "redis": ("database", "Redis"),
    "elasticsearch": ("database", "Elasticsearch API"),
    "docker": ("container_api", "Docker API"),
    "http": ("web", "HTTP"),
    "https": ("web", "HTTPS"),
    "http-proxy": ("web", "HTTP proxy"),
    "smtp": ("mail", "SMTP"),
    "pop3": ("mail", "POP3"),
    "imap": ("mail", "IMAP"),
    "domain": ("dns", "DNS"),
    "snmp": ("network_management", "SNMP"),
    "ms-wbt-server": ("remote_admin", "RDP"),
    "vnc": ("remote_admin", "VNC"),
    "zeus-admin": ("remote_admin", "Cockpit / servicio administrativo en TCP/9090"),
}


_FAMILIES_WORTH_REVIEW = {
    "remote_admin",
    "database",
    "file_sharing",
    "directory",
    "container_api",
    "legacy_protocol",
    "network_management",
}


def _has_wildcard_listener(snapshot: dict[str, Any], port_number: int) -> bool:
    wildcard_addresses = {"*", "0.0.0.0", "::"}
    evidence = snapshot.get("host_evidence")
    listeners = evidence.get("listeners", []) if isinstance(evidence, dict) else []
    for listener in listeners:
        if not isinstance(listener, dict):
            continue
        if str(listener.get("protocol", "")).lower() != "tcp":
            continue
        if str(listener.get("state", "")).upper() != "LISTEN":
            continue
        try:
            if int(listener.get("port", 0)) != port_number:
                continue
        except (TypeError, ValueError):
            continue
        if listener.get("bind_scope") == "wildcard" or str(listener.get("address", "")) in wildcard_addresses:
            return True
    return False


def _classify(port: dict[str, Any]) -> tuple[str, str]:
    service = str(port.get("service", "")).strip().lower()
    if service in _SERVICE_HINTS:
        return _SERVICE_HINTS[service]

    # Some Nmap service names contain a recognizable prefix or suffix.
    for name, classification in _SERVICE_HINTS.items():
        if service and (service.startswith(name + "-") or service.endswith("-" + name)):
            return classification

    port_number = int(port.get("port", 0))
    return _PORT_HINTS.get(port_number, ("other", service or "Servicio no identificado"))


def assess_linux(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Classify TCP ports observed by Nmap from the scanner's network position.

    Local evidence only refines the TCP/9090 classification when it includes a
    matching wildcard listener. This is not an authenticated host audit.
    """
    observed: list[dict[str, Any]] = []
    for host in snapshot.get("hosts", []):
        for port in host.get("ports", []):
            if str(port.get("protocol", "")).lower() != "tcp":
                continue
            state = str(port.get("state", "unknown")).lower()
            if state not in {"open", "filtered", "open|filtered", "closed"}:
                continue

            family, label = _classify(port)
            port_number = int(port.get("port", 0))
            if port_number == 9090 and _has_wildcard_listener(snapshot, port_number):
                family, label = "admin_interface", "Interfaz de administración Cockpit"
            observed.append({
                "protocol": "tcp",
                "port": port_number,
                "state": state,
                "service": str(port.get("service", "")),
                "product": str(port.get("product", "")),
                "version": str(port.get("version", "")),
                "extra_info": str(port.get("extra_info", "")),
                "family": family,
                "label": label,
            })

    observed.sort(key=lambda item: (item["port"], item["state"]))
    state_counts = Counter(item["state"] for item in observed)
    family_counts = Counter(item["family"] for item in observed if item["state"] == "open")

    return {
        "method": "nmap_output_classification",
        "ports_observed": observed,
        "summary": {
            "tcp_ports_observed": len(observed),
            "open": state_counts.get("open", 0),
            "filtered": state_counts.get("filtered", 0),
            "closed": state_counts.get("closed", 0),
            "open_or_filtered": state_counts.get("open|filtered", 0),
            "open_service_families": dict(sorted(family_counts.items())),
        },
        "notes": [
            "El inventario se deriva de los resultados de Nmap desde el origen del escaneo.",
            "Un puerto open es alcanzable desde ese origen; no significa que esté expuesto a Internet.",
            "La clasificación por número de puerto es orientativa cuando Nmap no identifica el servicio.",
            "La clasificación administrativa de TCP/9090 requiere evidencia local de un listener wildcard.",
            "Esta evaluación no consulta la configuración interna de SELinux, firewalld, SSH ni las políticas de cuentas.",
            "Un servicio observado no constituye por sí solo una vulnerabilidad confirmada.",
        ],
    }
