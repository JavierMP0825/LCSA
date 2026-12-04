#!/usr/bin/env python3
"""Low-rate, read-only HTTP(S) probe for paired LCSA lab phases.

Sends GET / to explicitly supplied private IPv4 targets. It does not follow
redirects, submit credentials, or send request bodies. TLS certificate
verification is intentionally disabled for lab hosts with self-signed certs;
this probe measures reachability/response, not certificate identity.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import http.client
import ipaddress
import json
import re
import ssl
import sys
import time
from pathlib import Path
from typing import Any

PHASE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,48}$")
FIELDS = [
    "attempted_at_utc", "phase", "phase_started_utc", "phase_duration_seconds",
    "target", "scheme", "port", "method", "path", "http_status",
    "latency_ms", "outcome", "error",
]


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso_utc(value: dt.datetime | None = None) -> str:
    value = value or utc_now()
    return value.astimezone(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def validate_private_ipv4(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("target debe ser una dirección IP literal") from exc
    if ip.version != 4 or not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        raise argparse.ArgumentTypeError("target debe ser una IPv4 privada unicast del laboratorio")
    return str(ip)


def positive_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("el puerto debe ser un entero") from exc
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError("el puerto debe estar entre 0 y 65535; 0 desactiva el protocolo")
    return port


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Sonda HTTP(S) de solo lectura y baja frecuencia para experimento LCSA.")
    parser.add_argument("--target", required=True, type=validate_private_ipv4, help="IPv4 privada del servidor autorizado")
    parser.add_argument("--phase", required=True, help="Etiqueta, por ejemplo SIN_PROTECCION o PROTEGIDO")
    parser.add_argument("--client-ip", type=validate_private_ipv4, help="IPv4 privada del equipo que ejecuta la sonda; útil para filtrar EVE")
    parser.add_argument("--duration-seconds", type=int, default=600, help="Duración de fase; predeterminado: 600 s")
    parser.add_argument("--interval-seconds", type=int, default=15, help="Pausa entre rondas; predeterminado: 15 s")
    parser.add_argument("--timeout-seconds", type=float, default=4.0, help="Timeout por solicitud; predeterminado: 4 s")
    parser.add_argument("--http-port", type=positive_port, default=80, help="Puerto HTTP; 0 lo desactiva")
    parser.add_argument("--https-port", type=positive_port, default=443, help="Puerto HTTPS; 0 lo desactiva")
    parser.add_argument("--output", required=True, type=Path, help="CSV de salida")
    return parser


def probe_once(target: str, scheme: str, port: int, timeout: float) -> dict[str, Any]:
    started = time.monotonic()
    connection: http.client.HTTPConnection | http.client.HTTPSConnection | None = None
    status: int | None = None
    outcome = "connection_error"
    error = ""
    try:
        if scheme == "https":
            context = ssl._create_unverified_context()
            connection = http.client.HTTPSConnection(target, port, timeout=timeout, context=context)
        else:
            connection = http.client.HTTPConnection(target, port, timeout=timeout)
        connection.request(
            "GET", "/",
            body=None,
            headers={
                "User-Agent": "LCSA-10x10-Lab-Probe/1.0",
                "Accept": "*/*",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        status = int(response.status)
        # Drain at most 8 KiB; do not save or print response bodies.
        response.read(8192)
        outcome = "http_response"
    except (OSError, TimeoutError, ssl.SSLError, http.client.HTTPException) as exc:
        error = f"{type(exc).__name__}: {str(exc).replace(chr(10), ' ')[:220]}"
    finally:
        if connection is not None:
            connection.close()
    elapsed_ms = round((time.monotonic() - started) * 1000.0, 3)
    return {
        "http_status": status,
        "latency_ms": elapsed_ms,
        "outcome": outcome,
        "error": error,
    }


def run_probe(args: argparse.Namespace) -> tuple[Path, Path, dict[str, Any]]:
    if not PHASE_RE.fullmatch(args.phase):
        raise ValueError("phase solo admite letras, números, punto, guion y guion bajo (1-48 caracteres)")
    if not 60 <= args.duration_seconds <= 3600:
        raise ValueError("duration-seconds debe estar entre 60 y 3600")
    if not 5 <= args.interval_seconds <= 120:
        raise ValueError("interval-seconds debe estar entre 5 y 120")
    if not 1.0 <= args.timeout_seconds <= 15.0:
        raise ValueError("timeout-seconds debe estar entre 1 y 15")
    if args.http_port == 0 and args.https_port == 0:
        raise ValueError("habilita HTTP o HTTPS con un puerto distinto de 0")

    endpoints: list[tuple[str, int]] = []
    if args.http_port:
        endpoints.append(("http", args.http_port))
    if args.https_port:
        endpoints.append(("https", args.https_port))

    output = args.output.expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    metadata_path = output.with_suffix(output.suffix + ".meta.json")
    phase_start = utc_now()
    start_mono = time.monotonic()
    deadline = start_mono + args.duration_seconds
    rows_written = 0
    rounds = 0
    interrupted = False

    with output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        handle.flush()
        next_tick = start_mono
        try:
            while time.monotonic() < deadline:
                rounds += 1
                for scheme, port in endpoints:
                    if time.monotonic() >= deadline:
                        break
                    result = probe_once(args.target, scheme, port, args.timeout_seconds)
                    writer.writerow({
                        "attempted_at_utc": iso_utc(),
                        "phase": args.phase,
                        "phase_started_utc": iso_utc(phase_start),
                        "phase_duration_seconds": args.duration_seconds,
                        "target": args.target,
                        "scheme": scheme,
                        "port": port,
                        "method": "GET",
                        "path": "/",
                        **result,
                    })
                    rows_written += 1
                    handle.flush()
                if rounds % 4 == 0:
                    print(f"[{args.phase}] rondas={rounds}, solicitudes={rows_written}, transcurrido={int(time.monotonic()-start_mono)}s", flush=True)
                next_tick += args.interval_seconds
                sleep_for = min(max(0.0, next_tick - time.monotonic()), max(0.0, deadline - time.monotonic()))
                if sleep_for > 0:
                    time.sleep(sleep_for)
        except KeyboardInterrupt:
            interrupted = True
            print("\nInterrupción solicitada; se conserva el CSV parcial.", file=sys.stderr)

    phase_end = utc_now()
    metadata = {
        "schema_version": 1,
        "phase": args.phase,
        "target": args.target,
        "client_ip": args.client_ip,
        "started_at_utc": iso_utc(phase_start),
        "ended_at_utc": iso_utc(phase_end),
        "requested_duration_seconds": args.duration_seconds,
        "actual_duration_seconds": round(time.monotonic() - start_mono, 3),
        "interval_seconds": args.interval_seconds,
        "timeout_seconds": args.timeout_seconds,
        "endpoints": [{"scheme": scheme, "port": port, "method": "GET", "path": "/"} for scheme, port in endpoints],
        "rows_written": rows_written,
        "rounds_started": rounds,
        "interrupted": interrupted,
        "tls_certificate_verification": "disabled_for_lab_self_signed_certificates",
        "redirects_followed": False,
        "request_body_sent": False,
        "credentials_sent": False,
        "csv_file": str(output),
    }
    metadata_path.write_text(json.dumps(metadata, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return output, metadata_path, metadata


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        output, metadata_path, metadata = run_probe(args)
    except (ValueError, OSError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    print("\n===== FASE TERMINADA =====")
    print(f"Fase: {metadata['phase']}")
    print(f"Objetivo: {metadata['target']}")
    print(f"Duración real: {metadata['actual_duration_seconds']} s")
    print(f"Solicitudes: {metadata['rows_written']}")
    print(f"CSV: {output}")
    print(f"Metadatos: {metadata_path}")
    if metadata["interrupted"] or metadata["actual_duration_seconds"] < metadata["requested_duration_seconds"] * 0.95:
        print("[ADVERTENCIA] La fase no completó al menos el 95 % de la duración solicitada.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
