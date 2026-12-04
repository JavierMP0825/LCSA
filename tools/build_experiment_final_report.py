#!/usr/bin/env python3
"""Combine LCSA phase-comparison JSON and observation analysis into final Markdown."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ValueError(f"No existe: {path}")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"El archivo no contiene un objeto JSON: {path}")
    return value


def pct_delta(before: Any, after: Any) -> str:
    if before is None or after is None:
        return "no disponible"
    try:
        return f"{float(after) - float(before):+.2f} puntos porcentuales"
    except (TypeError, ValueError):
        return "no disponible"


def build_report(experiment: dict[str, Any], analysis: dict[str, Any]) -> str:
    target_a = experiment.get("target")
    target_b = analysis.get("target")
    if target_a and target_b and target_a != target_b:
        raise ValueError(f"Los informes pertenecen a objetivos distintos: {target_a} / {target_b}")
    phases = {phase.get("label"): phase for phase in analysis.get("phases", [])}
    lines = [
        f"# Informe final del experimento LCSA — {experiment.get('experiment_id', 'sin ID')}",
        "",
        f"**Título:** {experiment.get('title', '')}  ",
        f"**Objetivo:** {target_a or target_b or 'no identificado'}  ",
        f"**Generado:** {analysis.get('created_at_utc', experiment.get('created_at', ''))}",
        "",
        "## 1. Resumen ejecutivo", "",
        "Este documento combina la comparación de snapshots/evidencia local generada por `tools/create_experiment.py` "
        "con las métricas de solicitudes, eventos EVE y hashes PCAP de `tools/analyze_experiment_observations.py`. "
        "Las fases deben corresponder al mismo servidor y a ventanas de prueba documentadas.",
        "",
        "## 2. Ventanas y observaciones HTTP(S)", "",
        "| Fase | Inicio UTC | Fin UTC | Intentos | Respuestas | Errores | Alcanzabilidad | HTTP 2xx | Mediana ms | p95 ms |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for label, phase in phases.items():
        lat = phase.get("response_latency_ms", {})
        lines.append(
            f"| {label} | {phase.get('started_at_utc')} | {phase.get('ended_at_utc')} | "
            f"{phase.get('total_attempts')} | {phase.get('http_responses')} | {phase.get('network_errors')} | "
            f"{phase.get('reachability_pct')}% | {phase.get('http_2xx_pct_of_attempts')}% | "
            f"{lat.get('median')} | {lat.get('p95')} |"
        )
    if "SIN_PROTECCION" in phases and "PROTEGIDO" in phases:
        before = phases["SIN_PROTECCION"]
        after = phases["PROTEGIDO"]
        lines += ["", "**Cambio de alcanzabilidad SIN_PROTECCION → PROTEGIDO:** " +
                  pct_delta(before.get("reachability_pct"), after.get("reachability_pct")) + ".", ""]
    lines += ["", "## 3. Cambios observados por LCSA", ""]
    for phase in experiment.get("phases", []):
        summary = phase.get("port_summary", {})
        evidence = phase.get("host_evidence") or {}
        lines.append(
            f"- **{phase.get('label')}** ({phase.get('timestamp')}): "
            f"puertos open={summary.get('open', 0)}, filtered={summary.get('filtered', 0)}, "
            f"closed={summary.get('closed', 0)}; listeners locales={len(evidence.get('listeners', []))}; "
            f"firewalld={evidence.get('firewalld_state', 'no adjunto')}."
        )
    for transition in experiment.get("transitions", []):
        lines += ["", f"### {transition.get('from_phase')} → {transition.get('to_phase')} ({transition.get('changes_count', 0)} cambios)", ""]
        changes = transition.get("changes", [])
        if not changes:
            lines.append("No se detectaron diferencias en los campos comparables.")
        else:
            lines += ["| Elemento | Cambio | Antes | Después |", "|---|---|---|---|"]
            for change in changes:
                lines.append(
                    f"| {change.get('item')} | {change.get('change')} | "
                    f"{change.get('before')} | {change.get('after')} |"
                )
    lines += ["", "## 4. Eventos Suricata EVE", ""]
    suricata = analysis.get("suricata", {})
    if not suricata:
        lines.append("No se incorporó un EVE JSON para análisis.")
    else:
        for label, data in suricata.items():
            lines += [f"### {label}", ""]
            if not data.get("available"):
                lines.append(f"No disponible: {data.get('reason', 'sin razón registrada')}.")
                continue
            lines.append(f"Eventos correlacionados: **{data.get('correlated_events', 0)}**")
            lines.append(f"Tipos: `{json.dumps(data.get('event_types', {}), ensure_ascii=False)}`")
            lines.append(f"Estados HTTP: `{json.dumps(data.get('http_statuses', {}), ensure_ascii=False)}`")
            lines.append(f"User-Agent HTTP: `{json.dumps(data.get('http_user_agents', {}), ensure_ascii=False)}`")
            lines.append(f"Versiones TLS: `{json.dumps(data.get('tls_versions', {}), ensure_ascii=False)}`")
            alerts = data.get("alerts", {})
            if alerts:
                lines.append("Alertas:")
                lines.extend(f"- {count} × {signature}" for signature, count in sorted(alerts.items()))
            else:
                lines.append("Sin alertas correlacionadas en la ventana.")
            lines.append("")
    lines += ["## 5. Evidencia PCAP", ""]
    pcaps = analysis.get("pcaps", {})
    if pcaps:
        lines += ["| Fase | Archivo | Tamaño bytes | SHA-256 |", "|---|---|---:|---|"]
        for label, item in pcaps.items():
            lines.append(f"| {label} | `{item.get('file')}` | {item.get('size_bytes')} | `{item.get('sha256')}` |")
    else:
        lines.append("No se incorporaron PCAP.")
    lines += ["", "## 6. Interpretación y limitaciones", ""]
    lines += [
        "- La comparación solo es válida si el objetivo, la interfaz/puertos, la máquina cliente, la cadencia y la duración son iguales entre fases.",
        "- La fase SIN_PROTECCION representa la ausencia de la regla específica de bloqueo evaluada; no implica apagar firewalld, SELinux ni Suricata.",
        "- La fase PROTEGIDO aplica una regla runtime de firewalld para rechazar únicamente la IP del cliente en los puertos ensayados.",
        "- Suricata en modo IDS observa y registra; la aplicación del bloqueo se atribuye a firewalld si la regla está activa y el tráfico/sonda lo confirma.",
        "- Un puerto `filtered` desde Nmap no identifica por sí solo qué regla lo filtró; correlacionar con evidencia local y PCAP.",
        "- Las cabeceras HTTP, TLS, eventos EVE y alertas son observaciones; no equivalen automáticamente a una vulnerabilidad o compromiso.",
        "- Este experimento mide control de acceso por IP/puerto y disponibilidad observada desde el cliente; no mide resistencia a DDoS ni valida todos los módulos defensivos.",
    ]
    lines += ["", "## 7. Criterios para conclusiones", "", 
        "Declarar que la protección funcionó únicamente si: (1) la regla exacta está presente en firewalld durante PROTEGIDO; "
        "(2) las solicitudes de control funcionan en SIN_PROTECCION y dejan de llegar al servicio desde el cliente en PROTEGIDO; "
        "(3) el listener local continúa activo en el servidor; (4) el PCAP/EVE concuerda con las ventanas temporales; "
        "y (5) la fase de LIMPIEZA elimina las reglas temporales y recupera la respuesta normal.", ""]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Combina informe de fases LCSA y análisis de observaciones en Markdown.")
    parser.add_argument("--experiment-json", required=True, type=Path)
    parser.add_argument("--analysis-json", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        experiment = load_json(args.experiment_json.expanduser().resolve())
        analysis = load_json(args.analysis_json.expanduser().resolve())
        report = build_report(experiment, analysis)
        output = args.output.expanduser().resolve()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(report, encoding="utf-8")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    print(f"[OK] Informe final: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
