#!/usr/bin/env python3
"""Apply/remove temporary source-specific firewalld rules for a lab A/B test.

Only runtime rules are changed. No --permanent operation is performed.
The state file records which rules this experiment actually created so cleanup
never removes an identical rule that was already present before the experiment.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ZONE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")


def parse_ports(value: str) -> list[int]:
    result: list[int] = []
    for item in value.split(","):
        try:
            port = int(item.strip())
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"puerto inválido: {item!r}") from exc
        if not 1 <= port <= 65535:
            raise argparse.ArgumentTypeError("los puertos deben estar entre 1 y 65535")
        if port not in result:
            result.append(port)
    if not result:
        raise argparse.ArgumentTypeError("indica al menos un puerto")
    return result


def validate_client(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("client-ip debe ser una IP literal") from exc
    if ip.version != 4 or not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        raise argparse.ArgumentTypeError("client-ip debe ser IPv4 privada unicast del laboratorio")
    return str(ip)


def allow_rule(client_ip: str, port: int) -> str:
    return (
        f'rule family="ipv4" source address="{client_ip}" '
        f'port port="{port}" protocol="tcp" accept'
    )


def block_rule(client_ip: str, port: int) -> str:
    # Negative priority runs before ordinary zone primitives/rules.
    return (
        f'rule family="ipv4" priority="-100" source address="{client_ip}" '
        f'port port="{port}" protocol="tcp" reject'
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Administra reglas runtime de allow/reject por IP para experimento LCSA.")
    parser.add_argument("--action", choices=("allow", "protect", "cleanup"), required=True)
    parser.add_argument("--client-ip", required=True, type=validate_client)
    parser.add_argument("--zone", required=True, help="Zona activa de firewalld, por ejemplo public")
    parser.add_argument("--ports", required=True, type=parse_ports, help="Puertos TCP separados por coma, por ejemplo 80,443")
    parser.add_argument("--state-file", type=Path, default=Path("/var/tmp/lcsa-10x10-firewalld-state.json"),
                        help="Registro local para limpiar solo reglas creadas por esta ejecución")
    return parser


def run_firewall(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, text=True, capture_output=True, check=False, timeout=10)


def query_rule(zone: str, rule: str) -> bool:
    result = run_firewall(["firewall-cmd", f"--zone={zone}", f"--query-rich-rule={rule}"])
    if result.returncode == 0:
        return True
    if result.returncode == 1:
        return False
    raise RuntimeError((result.stderr or result.stdout or "falló --query-rich-rule").strip())


def apply_rule(zone: str, action: str, rule: str) -> None:
    result = run_firewall(["firewall-cmd", f"--zone={zone}", f"--{action}-rich-rule={rule}"])
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or f"falló --{action}-rich-rule").strip())


def load_state(path: Path, identity: dict[str, Any], create: bool) -> dict[str, Any]:
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        for key, value in identity.items():
            if data.get(key) != value:
                raise ValueError(f"El state-file pertenece a otra ejecución ({key} no coincide). Usa otro --state-file.")
        return data
    if not create:
        raise ValueError(f"No existe el state-file {path}; primero ejecuta --action allow con este mismo state-file.")
    return {"schema_version": 1, **identity, "rules": {}}


def save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    path.chmod(0o600)


def main() -> int:
    args = build_parser().parse_args()
    if not ZONE_RE.fullmatch(args.zone):
        print("[ERROR] Nombre de zona inválido.", file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print("[ERROR] Ejecuta este programa con sudo en el servidor objetivo.", file=sys.stderr)
        return 2

    state_result = run_firewall(["firewall-cmd", "--state"])
    if state_result.returncode != 0 or state_result.stdout.strip() != "running":
        print("[ERROR] firewalld no está activo: " + (state_result.stderr or state_result.stdout).strip(), file=sys.stderr)
        return 2

    state_path = args.state_file.expanduser().resolve()
    identity = {"client_ip": args.client_ip, "zone": args.zone, "ports": args.ports}
    try:
        state = load_state(state_path, identity, create=args.action == "allow")
        if args.action == "allow":
            for port in args.ports:
                entry = state["rules"].setdefault(str(port), {})
                rule = allow_rule(args.client_ip, port)
                present_before = query_rule(args.zone, rule)
                created = bool(entry.get("allow_created", False))
                if not present_before:
                    apply_rule(args.zone, "add", rule)
                    created = True
                entry["allow_rule"] = rule
                entry["allow_created"] = created
                if not query_rule(args.zone, rule):
                    raise RuntimeError(f"No se pudo verificar la regla allow para TCP/{port}.")
                print(f"[OK] TCP/{port}: permiso runtime presente; creado por esta ejecución={created}")
                save_state(state_path, state)

        elif args.action == "protect":
            for port in args.ports:
                entry = state["rules"].setdefault(str(port), {})
                rule = block_rule(args.client_ip, port)
                present_before = query_rule(args.zone, rule)
                created = bool(entry.get("block_created", False))
                if not present_before:
                    apply_rule(args.zone, "add", rule)
                    created = True
                entry["block_rule"] = rule
                entry["block_created"] = created
                if not query_rule(args.zone, rule):
                    raise RuntimeError(f"No se pudo verificar la regla reject para TCP/{port}.")
                print(f"[OK] TCP/{port}: bloqueo runtime presente; creado por esta ejecución={created}")
                save_state(state_path, state)

        else:  # cleanup
            for port in args.ports:
                entry = state["rules"].get(str(port), {})
                for key, created_key in (("block_rule", "block_created"), ("allow_rule", "allow_created")):
                    rule = entry.get(key)
                    if not rule or not entry.get(created_key, False):
                        print(f"[INFO] TCP/{port}: regla {key} preexistente/no creada por este ensayo; se conserva.")
                        continue
                    if query_rule(args.zone, rule):
                        apply_rule(args.zone, "remove", rule)
                    if query_rule(args.zone, rule):
                        raise RuntimeError(f"No se pudo retirar la regla creada por el ensayo: {rule}")
                    print(f"[OK] TCP/{port}: regla temporal retirada ({key}).")
            state_path.unlink(missing_ok=True)
            print(f"[OK] Registro temporal eliminado: {state_path}")

    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    print("\nReglas runtime actuales de la zona:")
    listed = run_firewall(["firewall-cmd", f"--zone={args.zone}", "--list-rich-rules"])
    print(listed.stdout.strip() or "(ninguna)")
    if listed.returncode != 0:
        print(listed.stderr.strip(), file=sys.stderr)
        return 1

    if args.action == "allow":
        print("\nFase SIN_PROTECCION: no existe la regla de rechazo específica del cliente.")
    elif args.action == "protect":
        print("\nFase PROTEGIDO: se rechaza solo la IP cliente en los puertos indicados.")
    else:
        print("\nLIMPIEZA: reglas temporales creadas por este ensayo retiradas; las reglas preexistentes se conservaron.")
    print("Aviso: esta herramienta nunca utiliza --permanent.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
