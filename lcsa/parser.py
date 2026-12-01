from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any


class ParseError(RuntimeError):
    """Raised when an Nmap XML file cannot be parsed."""


def parse_nmap_xml(xml_path: Path) -> dict[str, Any]:
    try:
        root = ET.parse(xml_path).getroot()
    except (ET.ParseError, OSError) as exc:
        raise ParseError(f"No se pudo leer el XML de Nmap: {exc}") from exc

    hosts: list[dict[str, Any]] = []
    for host in root.findall("host"):
        status_element = host.find("status")
        addresses = [
            {"addr": item.get("addr", ""), "type": item.get("addrtype", "")}
            for item in host.findall("address")
        ]
        ports: list[dict[str, Any]] = []
        ports_element = host.find("ports")
        if ports_element is not None:
            for port in ports_element.findall("port"):
                state_element = port.find("state")
                service_element = port.find("service")
                scripts = {
                    script.get("id", "unknown"): script.get("output", "")
                    for script in port.findall("script")
                }
                ports.append({
                    "protocol": port.get("protocol", ""),
                    "port": int(port.get("portid", "0")),
                    "state": state_element.get("state", "unknown") if state_element is not None else "unknown",
                    "reason": state_element.get("reason", "") if state_element is not None else "",
                    "service": service_element.get("name", "") if service_element is not None else "",
                    "product": service_element.get("product", "") if service_element is not None else "",
                    "version": service_element.get("version", "") if service_element is not None else "",
                    "extra_info": service_element.get("extrainfo", "") if service_element is not None else "",
                    "tunnel": service_element.get("tunnel", "") if service_element is not None else "",
                    "method": service_element.get("method", "") if service_element is not None else "",
                    "confidence": service_element.get("conf", "") if service_element is not None else "",
                    "scripts": scripts,
                })

        hosts.append({
            "status": status_element.get("state", "unknown") if status_element is not None else "unknown",
            "addresses": addresses,
            "ports": sorted(ports, key=lambda item: (item["protocol"], item["port"])),
        })

    return {"hosts": hosts, "nmap_version": root.get("version", "unknown")}
