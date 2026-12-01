from __future__ import annotations

from collections import Counter
from typing import Any


# Small, explicit map for common firewalld service names. An absent mapping is
# not treated as proof that a port is blocked: rich rules, policies, direct
# rules, and other nftables rules may affect the effective result.
_FIREWALL_SERVICE_PORTS: dict[str, set[tuple[str, int]]] = {
    "ssh": {("tcp", 22)},
    "cockpit": {("tcp", 9090)},
    "http": {("tcp", 80)},
    "https": {("tcp", 443)},
    "dhcpv6-client": {("udp", 546)},
    "dns": {("tcp", 53), ("udp", 53)},
    "ntp": {("udp", 123)},
    "mysql": {("tcp", 3306)},
    "postgresql": {("tcp", 5432)},
    "redis": {("tcp", 6379)},
    "nfs": {("tcp", 2049), ("udp", 2049)},
    "samba": {("tcp", 139), ("tcp", 445), ("udp", 137), ("udp", 138)},
}


def _nmap_ports(snapshot: dict[str, Any]) -> dict[tuple[str, int], dict[str, Any]]:
    result: dict[tuple[str, int], dict[str, Any]] = {}
    for host in snapshot.get("hosts", []):
        for port in host.get("ports", []):
            protocol = str(port.get("protocol", "")).lower()
            try:
                number = int(port.get("port", 0))
            except (TypeError, ValueError):
                continue
            if protocol and 1 <= number <= 65535:
                result[(protocol, number)] = port
    return result


def _host_addresses(evidence: dict[str, Any]) -> set[str]:
    addresses: set[str] = set()
    for interface in evidence.get("interfaces", []):
        for value in interface.get("addresses", []):
            try:
                addresses.add(str(value).split("/", 1)[0])
            except (AttributeError, TypeError):
                continue
    return addresses


def _listener_scope(listener: dict[str, Any]) -> str:
    address = str(listener.get("address", "")).strip().lower()
    if address in {"*", "0.0.0.0", "::"}:
        return "wildcard"
    if address == "::1" or address == "localhost" or address.startswith("127."):
        return "loopback"
    return "specific"


def _listener_matches_target(listener: dict[str, Any], host_addresses: set[str]) -> bool:
    scope = _listener_scope(listener)
    if scope == "wildcard":
        return True
    if scope == "loopback":
        return False
    return str(listener.get("address", "")) in host_addresses


def _active_zone_for_target(evidence: dict[str, Any], host_addresses: set[str]) -> dict[str, Any] | None:
    interfaces = {
        str(address).split("/", 1)[0]: str(interface.get("name", ""))
        for interface in evidence.get("interfaces", [])
        for address in interface.get("addresses", [])
    }
    active_zones = evidence.get("firewalld", {}).get("active_zones", [])
    for zone in active_zones:
        zone_interfaces = {str(name) for name in zone.get("interfaces", [])}
        if any(interfaces.get(address) in zone_interfaces for address in host_addresses):
            return zone
    if len(active_zones) == 1:
        return active_zones[0]
    return None


def _zone_lists_port(zone: dict[str, Any], protocol: str, port: int) -> bool:
    explicit = set(str(item).lower() for item in zone.get("ports", []))
    if f"{port}/{protocol}" in explicit:
        return True
    services = {str(item).lower() for item in zone.get("services", [])}
    return any((protocol, port) in _FIREWALL_SERVICE_PORTS.get(service, set()) for service in services)


def correlate_host_evidence(snapshot: dict[str, Any], evidence: dict[str, Any]) -> dict[str, Any]:
    """Correlate Nmap's remote view with a read-only local evidence export.

    A listed firewalld service/port is configuration evidence, not a computed
    firewall verdict. Rich rules, policies, direct rules, nftables, and timing
    differences can affect the effective result.
    """
    host_addresses = _host_addresses(evidence)
    zone = _active_zone_for_target(evidence, host_addresses)
    listeners = evidence.get("listeners", [])
    listener_map: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for listener in listeners:
        try:
            key = (str(listener.get("protocol", "")).lower(), int(listener.get("port", 0)))
        except (TypeError, ValueError):
            continue
        listener_map.setdefault(key, []).append(listener)

    correlations: list[dict[str, Any]] = []
    scanned_keys = _nmap_ports(snapshot)
    for (protocol, port), nmap_port in sorted(scanned_keys.items()):
        matching = [
            item for item in listener_map.get((protocol, port), [])
            if _listener_matches_target(item, host_addresses)
        ]
        state = str(nmap_port.get("state", "unknown")).lower()
        firewalld_state = str(evidence.get("firewalld", {}).get("state", "unknown"))
        if zone is not None and firewalld_state == "running":
            rule_match: bool | None = _zone_lists_port(zone, protocol, port)
            rule_note = "servicio/puerto listado en la zona activa" if rule_match else "no figura en la lista de servicios/puertos de la zona activa"
        else:
            rule_match = None
            rule_note = "no se pudo asociar una zona activa al objetivo"

        if state == "open" and matching:
            relation = "open_and_listening"
            interpretation = "Nmap alcanzó el puerto y la evidencia local muestra un listener compatible."
        elif state == "open" and not matching:
            relation = "open_without_listener_evidence"
            interpretation = "Nmap observó el puerto abierto, pero la captura local no contiene un listener coincidente; comprueba tiempos, dirección y alcance de la evidencia."
        elif state == "filtered" and matching:
            relation = "listening_but_filtered"
            interpretation = "El host tiene un listener compatible, pero Nmap no pudo alcanzar el puerto desde el origen del escaneo."
        elif state == "filtered":
            relation = "filtered_no_listener_observed"
            interpretation = "El puerto está filtrado desde el origen y no se registró un listener compatible en la captura local."
        elif state == "closed" and matching:
            relation = "listener_but_nmap_closed"
            interpretation = "La captura local muestra un listener, pero Nmap recibió un resultado cerrado; revisa la interfaz de enlace y los tiempos de captura."
        elif state == "closed":
            relation = "closed_no_listener_observed"
            interpretation = "Nmap recibió una respuesta de puerto cerrado y la captura local no muestra un listener compatible."
        else:
            relation = "state_not_conclusive"
            interpretation = "El estado observado no permite una correlación concluyente."

        correlations.append({
            "protocol": protocol,
            "port": port,
            "nmap_state": state,
            "relation": relation,
            "listeners": matching,
            "listener_count": len(matching),
            "firewalld": {
                "state": firewalld_state,
                "zone": zone.get("name") if zone else None,
                "listed_as_allowed": rule_match,
                "note": rule_note,
            },
            "interpretation": interpretation,
        })

    unscanned_listeners = []
    for (protocol, port), entries in sorted(listener_map.items()):
        if (protocol, port) in scanned_keys:
            continue
        for entry in entries:
            if _listener_matches_target(entry, host_addresses):
                unscanned_listeners.append(entry)

    counts = Counter(item["relation"] for item in correlations)
    return {
        "method": "nmap_and_local_host_evidence_correlation",
        "host": {
            "hostname": evidence.get("hostname", "unknown"),
            "os_pretty_name": evidence.get("os", {}).get("pretty_name", "unknown"),
            "collected_at": evidence.get("collected_at", "unknown"),
        },
        "firewalld": {
            "state": evidence.get("firewalld", {}).get("state", "unknown"),
            "zone": zone.get("name") if zone else None,
            "services": list(zone.get("services", [])) if zone else [],
            "ports": list(zone.get("ports", [])) if zone else [],
            "warning": "La lista de servicios/puertos no calcula el veredicto efectivo de firewalld; pueden existir rich rules, policies, reglas directas o nftables.",
        },
        "ports": correlations,
        "unscanned_listeners": unscanned_listeners,
        "summary": {
            "ports_correlated": len(correlations),
            "open_and_listening": counts.get("open_and_listening", 0),
            "listening_but_filtered": counts.get("listening_but_filtered", 0),
            "open_without_listener_evidence": counts.get("open_without_listener_evidence", 0),
            "unscanned_local_listeners": len(unscanned_listeners),
        },
        "notes": [
            "La correlación compara Nmap desde el origen del escaneo con una captura local exportada por el administrador del host.",
            "Las capturas se realizan en momentos distintos y pueden existir diferencias temporales.",
            "Una regla listada en firewalld no equivale a una prueba del resultado efectivo de todas las reglas de filtrado.",
            "No se infiere el estado de SELinux, parches, autenticación ni vulnerabilidades a partir de esta correlación.",
        ],
    }
