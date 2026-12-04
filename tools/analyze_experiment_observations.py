#!/usr/bin/env python3
"""Analyze paired HTTP probe CSVs, Suricata EVE JSONL and PCAP evidence."""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import math
import statistics
import sys
from collections import Counter
from pathlib import Path
from typing import Any


def parse_named_path(value: str) -> tuple[str, Path]:
    if "=" not in value:
        raise argparse.ArgumentTypeError("usa ETIQUETA=RUTA")
    label, raw_path = value.split("=", 1)
    label = label.strip()
    if not label or not raw_path.strip():
        raise argparse.ArgumentTypeError("etiqueta y ruta no pueden estar vacías")
    return label, Path(raw_path.strip()).expanduser().resolve()


def parse_timestamp(value: str) -> dt.datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    result = dt.datetime.fromisoformat(text)
    if result.tzinfo is None:
        raise ValueError("timestamp sin zona horaria")
    return result.astimezone(dt.timezone.utc)


def percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 3)
    position = (len(ordered) - 1) * fraction
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return round(ordered[lower], 3)
    value = ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)
    return round(value, 3)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_probe_phase(label: str, csv_path: Path) -> dict[str, Any]:
    if not csv_path.is_file():
        raise ValueError(f"No existe el CSV de la fase {label}: {csv_path}")
    metadata_path = csv_path.with_suffix(csv_path.suffix + ".meta.json")
    metadata: dict[str, Any] = {}
    if metadata_path.is_file():
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))

    statuses: Counter[str] = Counter()
    protocols: Counter[str] = Counter()
    outcomes: Counter[str] = Counter()
    all_latencies: list[float] = []
    response_latencies: list[float] = []
    rows = 0
    target = metadata.get("target")
    client_ip = metadata.get("client_ip")
    phase_start = metadata.get("started_at_utc")
    phase_end = metadata.get("ended_at_utc")

    with csv_path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            rows += 1
            target = target or row.get("target")
            protocols[row.get("scheme", "unknown").lower()] += 1
            outcomes[row.get("outcome", "unknown")] += 1
            raw_status = row.get("http_status", "").strip()
            if raw_status:
                statuses[raw_status] += 1
            raw_latency = row.get("latency_ms", "").strip()
            if raw_latency:
                try:
                    latency = float(raw_latency)
                    all_latencies.append(latency)
                    if row.get("outcome") == "http_response":
                        response_latencies.append(latency)
                except ValueError:
                    pass
            if not phase_start and row.get("phase_started_utc"):
                phase_start = row["phase_started_utc"]

    # Older/partial CSVs can still be analyzed, but EVE correlation needs a window.
    if phase_start and not phase_end and metadata.get("requested_duration_seconds"):
        phase_end = (
            parse_timestamp(phase_start) + dt.timedelta(seconds=float(metadata["requested_duration_seconds"]))
        ).isoformat().replace("+00:00", "Z")

    total = rows
    responses = sum(outcomes.get(key, 0) for key in ("http_response",))
    successful_2xx = sum(int(code) // 100 == 2 for code, count in statuses.items() for _ in range(count) if code.isdigit())
    success_2xx_pct = round(100.0 * successful_2xx / total, 2) if total else None
    reachability_pct = round(100.0 * responses / total, 2) if total else None
    return {
        "label": label,
        "target": target,
        "client_ip": client_ip,
        "csv_file": str(csv_path),
        "csv_sha256": sha256_file(csv_path),
        "metadata_file": str(metadata_path) if metadata_path.is_file() else None,
        "started_at_utc": phase_start,
        "ended_at_utc": phase_end,
        "requested_duration_seconds": metadata.get("requested_duration_seconds"),
        "actual_duration_seconds": metadata.get("actual_duration_seconds"),
        "interrupted": metadata.get("interrupted", False),
        "total_attempts": total,
        "http_responses": responses,
        "network_errors": outcomes.get("connection_error", 0),
        "reachability_pct": reachability_pct,
        "http_2xx": successful_2xx,
        "http_2xx_pct_of_attempts": success_2xx_pct,
        "status_codes": dict(sorted(statuses.items())),
        "protocol_attempts": dict(sorted(protocols.items())),
        "outcomes": dict(sorted(outcomes.items())),
        "response_latency_ms": {
            "mean": round(statistics.fmean(response_latencies), 3) if response_latencies else None,
            "median": round(statistics.median(response_latencies), 3) if response_latencies else None,
            "p95": percentile(response_latencies, 0.95),
            "samples": len(response_latencies),
        },
        "all_attempt_latency_ms": {
            "median": round(statistics.median(all_latencies), 3) if all_latencies else None,
            "p95": percentile(all_latencies, 0.95),
            "samples": len(all_latencies),
        },
    }


def analyze_eve(eve_path: Path, phases: list[dict[str, Any]]) -> dict[str, Any]:
    results: dict[str, Any] = {}
    windows: dict[str, tuple[dt.datetime, dt.datetime, str | None, str | None]] = {}
    for phase in phases:
        if not phase.get("started_at_utc") or not phase.get("ended_at_utc"):
            results[phase["label"]] = {"available": False, "reason": "faltan metadatos de inicio/fin para correlacionar EVE"}
            continue
        windows[phase["label"]] = (
            parse_timestamp(phase["started_at_utc"]),
            parse_timestamp(phase["ended_at_utc"]),
            phase.get("target"),
            phase.get("client_ip"),
        )
        results[phase["label"]] = {
            "available": True,
            "event_types": {},
            "alerts": {},
            "http_statuses": {},
            "http_methods": {},
            "http_user_agents": {},
            "tls_versions": {},
            "correlated_events": 0,
            "events_without_timestamp_or_ip_ignored": 0,
        }

    if not eve_path.is_file():
        for value in results.values():
            value["available"] = False
            value["reason"] = f"no existe {eve_path}"
        return results

    # Stream JSONL instead of loading the complete EVE file into memory.
    with eve_path.open(encoding="utf-8", errors="replace") as eve_handle:
        for line in eve_handle:
            try:
                event = json.loads(line)
                timestamp_raw = event.get("timestamp")
                timestamp = parse_timestamp(timestamp_raw) if timestamp_raw else None
            except (json.JSONDecodeError, TypeError, ValueError):
                continue
            if timestamp is None:
                continue
            src = event.get("src_ip")
            dst = event.get("dest_ip")
            for label, (start, end, target, client_ip) in windows.items():
                if timestamp < start or timestamp > end:
                    continue
                if not target or target not in (src, dst):
                    continue
                if client_ip and set((src, dst)) != set((target, client_ip)):
                    continue
                item = results[label]
                kind = str(event.get("event_type", "unknown"))
                event_types = Counter(item["event_types"])
                event_types[kind] += 1
                item["event_types"] = dict(event_types)
                item["correlated_events"] += 1
                if kind == "alert":
                    alert = event.get("alert", {})
                    name = f"SID {alert.get('signature_id', '?')}: {alert.get('signature', 'sin firma')}"
                    item_alerts = Counter(item["alerts"])
                    item_alerts[name] += 1
                    item["alerts"] = dict(item_alerts)
                elif kind == "http":
                    http = event.get("http", {})
                    if http.get("status") is not None:
                        key = str(http["status"])
                        counts = Counter(item["http_statuses"])
                        counts[key] += 1
                        item["http_statuses"] = dict(counts)
                    if http.get("http_method"):
                        key = str(http["http_method"])
                        counts = Counter(item["http_methods"])
                        counts[key] += 1
                        item["http_methods"] = dict(counts)
                    if http.get("http_user_agent"):
                        key = str(http["http_user_agent"])
                        counts = Counter(item["http_user_agents"])
                        counts[key] += 1
                        item["http_user_agents"] = dict(counts)
                elif kind == "tls":
                    tls = event.get("tls", {})
                    key = str(tls.get("version", "unknown"))
                    counts = Counter(item["tls_versions"])
                    counts[key] += 1
                    item["tls_versions"] = dict(counts)
    return results


def build_analysis(phase_specs: list[tuple[str, Path]], eve_path: Path | None, pcap_specs: list[tuple[str, Path]]) -> dict[str, Any]:
    if len(phase_specs) < 2:
        raise ValueError("se requieren al menos dos fases")
    labels = [label for label, _ in phase_specs]
    if len(labels) != len(set(labels)):
        raise ValueError("las etiquetas de fase deben ser únicas")
    phases = [load_probe_phase(label, path) for label, path in phase_specs]
    targets = {phase.get("target") for phase in phases if phase.get("target")}
    if len(targets) > 1:
        raise ValueError("los CSV de fases pertenecen a objetivos distintos")
    eves = analyze_eve(eve_path, phases) if eve_path else {}
    pcaps = {}
    for label, path in pcap_specs:
        if not path.is_file():
            raise ValueError(f"No existe PCAP de {label}: {path}")
        pcaps[label] = {"file": str(path), "size_bytes": path.stat().st_size, "sha256": sha256_file(path)}
    return {
        "schema_version": 1,
        "created_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "target": next(iter(targets), None),
        "phases": phases,
        "suricata_eve_file": str(eve_path) if eve_path else None,
        "suricata": eves,
        "pcaps": pcaps,
        "methodology_notes": [
            "La sonda envía únicamente GET / de baja frecuencia; no envía credenciales ni cuerpos y no sigue redirecciones.",
            "La verificación TLS está desactivada en la sonda para permitir certificados autofirmados; no se evalúa la identidad del certificado.",
            "EVE se correlaciona por ventana temporal y par IP; HTTP User-Agent ayuda a distinguir la sonda, pero los eventos del par también pueden incluir escaneos LCSA.",
            "Una alerta EVE es un evento de una regla; no equivale automáticamente a un ataque confirmado ni a un bloqueo.",
            "El bloqueo del firewall debe verificarse también con la regla runtime, los resultados de la sonda y el PCAP.",
            "Los PCAP se identifican con tamaño y SHA-256; su inspección detallada requiere tcpdump o Wireshark.",
        ],
    }


def render_markdown(analysis: dict[str, Any]) -> str:
    lines = [
        f"# Análisis de observaciones LCSA — {analysis.get('target') or 'objetivo no identificado'}",
        "",
        f"Generado: {analysis.get('created_at_utc')}",
        "",
        "## Resumen de sondas HTTP(S)",
        "",
        "| Fase | Intentos | Respuestas HTTP | Errores de conexión | Alcanzabilidad | HTTP 2xx | Latencia mediana (ms) | p95 (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for phase in analysis.get("phases", []):
        latency = phase.get("response_latency_ms", {})
        lines.append(
            f"| {phase['label']} | {phase['total_attempts']} | {phase['http_responses']} | "
            f"{phase['network_errors']} | {phase['reachability_pct']}% | "
            f"{phase['http_2xx_pct_of_attempts']}% | {latency.get('median')} | {latency.get('p95')} |"
        )
    lines += ["", "## Observaciones Suricata EVE", ""]
    if not analysis.get("suricata"):
        lines.append("No se proporcionó un archivo EVE para correlación.")
    else:
        for label, data in analysis["suricata"].items():
            lines += [f"### {label}", ""]
            if not data.get("available"):
                lines.append(f"No disponible: {data.get('reason')}")
            else:
                lines.append(f"Eventos correlacionados: **{data.get('correlated_events', 0)}**")
                lines.append(f"Tipos: `{json.dumps(data.get('event_types', {}), ensure_ascii=False)}`")
                lines.append(f"Estados HTTP EVE: `{json.dumps(data.get('http_statuses', {}), ensure_ascii=False)}`")
                lines.append(f"User-Agent HTTP EVE: `{json.dumps(data.get('http_user_agents', {}), ensure_ascii=False)}`")
                lines.append(f"Versiones TLS: `{json.dumps(data.get('tls_versions', {}), ensure_ascii=False)}`")
                lines.append("Alertas:")
                alerts = data.get("alerts", {})
                if alerts:
                    for signature, count in sorted(alerts.items()):
                        lines.append(f"- {count} × {signature}")
                else:
                    lines.append("- Ninguna alerta correlacionada en esta ventana.")
            lines.append("")
    lines += ["## Integridad de PCAP", ""]
    if analysis.get("pcaps"):
        lines += ["| Fase | Tamaño (bytes) | SHA-256 |", "|---|---:|---|"]
        for label, info in analysis["pcaps"].items():
            lines.append(f"| {label} | {info['size_bytes']} | `{info['sha256']}` |")
    else:
        lines.append("No se proporcionaron archivos PCAP.")
    lines += ["", "## Notas metodológicas", ""]
    lines.extend(f"- {note}" for note in analysis.get("methodology_notes", []))
    lines += ["", "## Interpretación", "", 
        "Una caída de respuestas HTTP en la fase protegida indica pérdida de alcanzabilidad desde el cliente medido; "
        "para atribuirla al firewall debe coincidir con la regla temporal activa y la evidencia de red. "
        "Una sonda fallida no prueba por sí sola que el servicio se haya detenido: el listener local y el estado de firewalld "
        "deben seguir presentes en la evidencia del servidor.", ""]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Compara CSV de fases y correlaciona Suricata EVE / hashes PCAP.")
    parser.add_argument("--phase", action="append", required=True, type=parse_named_path, metavar="ETIQUETA=CSV")
    parser.add_argument("--eve-json", type=Path, help="Archivo eve.json continuo, opcional")
    parser.add_argument("--pcap", action="append", default=[], type=parse_named_path, metavar="ETIQUETA=PCAP")
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    try:
        analysis = build_analysis(args.phase, args.eve_json.expanduser().resolve() if args.eve_json else None, args.pcap)
        output = args.output_dir.expanduser().resolve()
        output.mkdir(parents=True, exist_ok=True)
        json_path = output / "analysis.json"
        md_path = output / "analysis.md"
        json_path.write_text(json.dumps(analysis, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        md_path.write_text(render_markdown(analysis), encoding="utf-8")
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    print(f"[OK] Análisis JSON: {json_path}")
    print(f"[OK] Análisis Markdown: {md_path}")
    for phase in analysis["phases"]:
        print(f"[{phase['label']}] intentos={phase['total_attempts']} respuestas={phase['http_responses']} alcanzabilidad={phase['reachability_pct']}% HTTP_2xx={phase['http_2xx_pct_of_attempts']}%")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
