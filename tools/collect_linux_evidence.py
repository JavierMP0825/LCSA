#!/usr/bin/env python3
"""Read-only Linux host evidence collector for the authorized LCSA lab."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import socket
import subprocess
from pathlib import Path
from typing import Any, Callable

COLLECTOR_VERSION = "1.0.2"


def run(command: list[str], timeout: int = 8) -> tuple[str, int]:
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout, check=False
        )
        # Keep stdout for successful/boolean queries; on command failure retain
        # stderr so diagnostics are not silently lost.
        output = completed.stdout if completed.returncode == 0 else (completed.stderr or completed.stdout)
        return output.strip(), completed.returncode
    except (OSError, subprocess.TimeoutExpired) as exc:
        return str(exc), 127


def read_os_release() -> dict[str, str]:
    data: dict[str, str] = {}
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            data[key] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return {key: data.get(key, "") for key in ("ID", "VERSION_ID", "PRETTY_NAME")}


def collect_interfaces() -> list[dict[str, Any]]:
    output, code = run(["ip", "-j", "address", "show"])
    if code != 0:
        return []
    try:
        raw = json.loads(output)
    except json.JSONDecodeError:
        return []
    interfaces = []
    for item in raw:
        addresses = []
        for info in item.get("addr_info", []):
            local = info.get("local")
            prefix = info.get("prefixlen")
            if local and prefix is not None:
                addresses.append(f"{local}/{prefix}")
        interfaces.append({
            "name": item.get("ifname", ""),
            "addresses": addresses,
            "state": item.get("operstate", "unknown"),
        })
    return interfaces


def collect_listeners() -> list[dict[str, Any]]:
    output, code = run(["ss", "-H", "-lntup"])
    if code != 0:
        return []
    listeners = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        protocol = fields[0].lower()
        if protocol not in {"tcp", "udp"}:
            continue
        local = fields[4]
        try:
            address, port_text = local.rsplit(":", 1)
            port = int(port_text)
        except (ValueError, TypeError):
            continue
        address = address.strip("[]")
        process_match = re.search(r'users:\(\("([^\"]+)"(?:,pid=(\d+))?', line)
        process = process_match.group(1) if process_match else "unknown"
        pid = int(process_match.group(2)) if process_match and process_match.group(2) else None
        if address in {"*", "0.0.0.0", "::"}:
            bind_scope = "wildcard"
        elif address == "::1" or address.startswith("127."):
            bind_scope = "loopback"
        else:
            bind_scope = "specific"
        listeners.append({
            "protocol": protocol,
            "state": fields[1].upper(),
            "address": address,
            "port": port,
            "bind_scope": bind_scope,
            "process": process,
            "pid": pid,
        })
    listeners.sort(key=lambda item: (item["protocol"], item["port"], item["address"], item["process"]))
    return listeners


def parse_active_zones(active_raw: str) -> list[dict[str, Any]]:
    """Parse `firewall-cmd --get-active-zones` output, dropping display annotations."""
    zones: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in active_raw.splitlines():
        if not line.strip():
            continue
        if not line[0].isspace() and ":" not in line:
            name = re.split(r"\s+\(", line.strip(), maxsplit=1)[0]
            if name:
                current = {
                    "name": name,
                    "interfaces": [],
                    "sources": [],
                    "query_status": {},
                    "query_errors": {},
                }
                zones.append(current)
            continue
        if current is not None and ":" in line:
            label, value = line.strip().split(":", 1)
            values = value.split()
            if label == "interfaces":
                current["interfaces"] = values
            elif label == "sources":
                current["sources"] = values
    return zones


def _record_query_error(zone: dict[str, Any], field: str, output: str, code: int) -> None:
    zone.setdefault("query_status", {})[field] = "error"
    zone.setdefault("query_errors", {})[field] = {
        "return_code": code,
        "message": output[:500],
    }


def _query_zone_field(
    zone: dict[str, Any], field: str, command: list[str], transform: Callable[[str], Any]
) -> None:
    output, code = run(command)
    if code == 0:
        zone[field] = transform(output)
        zone.setdefault("query_status", {})[field] = "ok"
    else:
        zone[field] = [] if field in {"services", "ports", "rich_rules"} else "unknown"
        _record_query_error(zone, field, output, code)


def _query_masquerade(zone: dict[str, Any], command: list[str]) -> None:
    """Treat firewalld's normal `no`/exit-1 query result as False, not an error."""
    output, code = run(command)
    value = output.strip().lower()
    if code == 0 and value in {"yes", "no"}:
        zone["masquerade"] = value == "yes"
        zone.setdefault("query_status", {})["masquerade"] = "ok"
        return
    if code == 1 and value == "no":
        # firewall-cmd boolean queries return 1 when the queried feature is off.
        zone["masquerade"] = False
        zone.setdefault("query_status", {})["masquerade"] = "ok"
        return
    zone["masquerade"] = "unknown"
    _record_query_error(zone, "masquerade", output, code)


def collect_firewalld() -> dict[str, Any]:
    state, state_code = run(["firewall-cmd", "--state"])
    active_raw, active_code = run(["firewall-cmd", "--get-active-zones"])
    zones = parse_active_zones(active_raw) if active_code == 0 else []
    collection_errors: dict[str, Any] = {}
    if state_code != 0:
        collection_errors["state"] = {"return_code": state_code, "message": state[:500]}
    if active_code != 0:
        collection_errors["active_zones"] = {
            "return_code": active_code,
            "message": active_raw[:500],
        }

    for zone in zones:
        name = str(zone["name"])
        prefix = ["firewall-cmd", f"--zone={name}"]
        _query_zone_field(zone, "services", prefix + ["--list-services"], lambda value: value.split())
        _query_zone_field(zone, "ports", prefix + ["--list-ports"], lambda value: value.split())

        # firewalld documents --get-target as a permanent-configuration query.
        # Keep that scope explicit instead of pretending it is runtime state.
        target_command = ["firewall-cmd", "--permanent", f"--zone={name}", "--get-target"]
        _query_zone_field(zone, "target", target_command, lambda value: value or "unknown")
        zone["target_scope"] = "permanent"

        _query_zone_field(
            zone, "rich_rules", prefix + ["--list-rich-rules"],
            lambda value: [line for line in value.splitlines() if line.strip()],
        )
        _query_masquerade(zone, prefix + ["--query-masquerade"])

    return {
        "state": state if state_code == 0 else "unavailable",
        "active_zones": zones,
        "active_zones_raw": active_raw,
        "collection_errors": collection_errors,
    }


def collect_service_states() -> dict[str, str]:
    result = {}
    for service in ("firewalld", "sshd", "cockpit", "chronyd", "NetworkManager"):
        value, code = run(["systemctl", "is-active", service])
        result[service] = value if code in (0, 3) else "unknown"
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Recolector local, de solo lectura, para evidencia de LCSA.")
    parser.add_argument("--target", required=True, help="IP de esta máquina virtual, por ejemplo 192.168.77.20")
    parser.add_argument("--output", type=Path, default=Path("/tmp/lcsa-host-evidence.json"))
    args = parser.parse_args()

    if os.geteuid() != 0:
        parser.error("Ejecuta el recolector con sudo para obtener nombres de procesos y estado completo de sockets.")

    output = {
        "schema_version": 1,
        "collector_version": COLLECTOR_VERSION,
        "collected_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "target": args.target,
        "hostname": socket.gethostname(),
        "os": read_os_release(),
        "interfaces": collect_interfaces(),
        "listeners": collect_listeners(),
        "firewalld": collect_firewalld(),
        "services": collect_service_states(),
        "scope": "Solo lectura: interfaces, sockets en escucha, estado de unidades systemd y configuración visible de zonas firewalld.",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    args.output.chmod(0o644)
    print(f"Evidencia LCSA guardada: {args.output}")
    print(f"Host: {output['hostname']} · Objetivo: {output['target']}")
    print(f"Interfaces: {len(output['interfaces'])} · Listeners: {len(output['listeners'])}")
    print(f"Estado firewalld: {output['firewalld']['state']}")
    errors = output["firewalld"].get("collection_errors", {})
    for zone in output["firewalld"].get("active_zones", []):
        errors = {**errors, **zone.get("query_errors", {})}
    if errors:
        print(f"Advertencia: errores al recopilar firewalld: {len(errors)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
