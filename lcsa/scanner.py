from __future__ import annotations

import ipaddress
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .parser import ParseError, parse_nmap_xml


class ScanError(RuntimeError):
    pass


def validate_target(target: str) -> str:
    """Accept one literal IP address; reject hostnames and CIDRs."""
    try:
        return str(ipaddress.ip_address(target))
    except ValueError as exc:
        raise ValueError("El objetivo debe ser una única dirección IP (no CIDR ni hostname).") from exc


def build_command(
    target: str,
    profile: str,
    output_prefix: Path,
    ports: str | None = None,
    top_ports: int = 1000,
) -> list[str]:
    command = [
        "nmap", "-Pn", "-n", "-sT", "-sV", "--reason",
        "--max-retries", "2", "--host-timeout", "120s",
    ]
    if ports:
        command.extend(["-p", ports])
    else:
        command.extend(["--top-ports", str(top_ports)])

    if profile == "web":
        command.extend(["--script=+http-title,+http-headers,+http-methods"])

    command.extend(["-oA", str(output_prefix), target])
    return command


def save_snapshot(snapshot: dict[str, Any]) -> None:
    """Persist the complete snapshot after all assessment modules have run."""
    snapshot_path_value = snapshot.get("files", {}).get("snapshot")
    if not snapshot_path_value:
        raise ScanError("El snapshot no contiene la ruta de su archivo JSON.")
    snapshot_path = Path(snapshot_path_value)
    snapshot_path.parent.mkdir(parents=True, exist_ok=True)
    snapshot_path.write_text(
        json.dumps(snapshot, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def run_scan(
    target: str,
    profile: str,
    scans_dir: Path,
    history_dir: Path,
    ports: str | None = None,
    top_ports: int = 1000,
) -> dict[str, Any]:
    target = validate_target(target)
    if profile not in {"web", "linux"}:
        raise ValueError("Perfil no válido. Usa 'web' o 'linux'.")
    if not 1 <= top_ports <= 1000:
        raise ValueError("top_ports debe estar entre 1 y 1000.")

    scans_dir.mkdir(parents=True, exist_ok=True)
    history_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S_%f")
    output_prefix = scans_dir / f"scan_{timestamp}"
    command = build_command(target, profile, output_prefix, ports, top_ports)

    try:
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=180,
        )
    except FileNotFoundError as exc:
        raise ScanError("No se encontró Nmap. Instálalo y comprueba 'nmap --version'.") from exc
    except subprocess.TimeoutExpired as exc:
        raise ScanError("Nmap superó el límite de 180 segundos; se cancela este ciclo.") from exc

    xml_path = output_prefix.with_suffix(".xml")
    normal_path = output_prefix.with_suffix(".nmap")
    if not xml_path.exists():
        details = (completed.stderr or completed.stdout or "sin detalles").strip()
        raise ScanError(f"Nmap no generó XML (código {completed.returncode}): {details}")

    try:
        parsed = parse_nmap_xml(xml_path)
    except ParseError as exc:
        raise ScanError(str(exc)) from exc

    snapshot_path = history_dir / f"snapshot_{timestamp}.json"
    snapshot: dict[str, Any] = {
        "schema_version": 2,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "local_timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
        "target": target,
        "profile": profile,
        "command": command,
        "return_code": completed.returncode,
        "nmap_version": parsed["nmap_version"],
        "hosts": parsed["hosts"],
        "files": {
            "xml": str(xml_path),
            "normal": str(normal_path),
            "snapshot": str(snapshot_path),
        },
    }
    save_snapshot(snapshot)

    if normal_path.exists():
        print(normal_path.read_text(encoding="utf-8", errors="replace"))
    elif completed.stdout:
        print(completed.stdout)
    if completed.stderr:
        print(completed.stderr)
    if completed.returncode not in (0, 1):
        print(f"[!] Nmap terminó con código {completed.returncode}; revisa los archivos generados.")
    return snapshot
