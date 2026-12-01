"""Import and report ordered LCSA experiment phases.

This module is intentionally additive: it does not run scans, change firewall
rules, or modify source evidence. It reads existing LCSA snapshots and local
host-evidence JSON files and creates a consolidated experiment manifest/report.
"""
from __future__ import annotations

import html
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_EXPERIMENT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class ExperimentError(ValueError):
    """Raised when experiment inputs are invalid or inconsistent."""


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ExperimentError(f"No se pudo leer {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ExperimentError(f"JSON inválido en {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ExperimentError(f"El archivo debe contener un objeto JSON: {path}")
    return value


def _target(value: Any, path: Path) -> str:
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError as exc:
        raise ExperimentError(f"El archivo {path} no contiene una IP válida en 'target'.") from exc


def parse_phase_spec(value: str) -> tuple[str, Path]:
    """Parse LABEL=JSON_PATH, splitting only at the first equals sign."""
    if "=" not in value:
        raise ExperimentError("Cada --phase debe tener el formato ETIQUETA=RUTA_JSON.")
    label, raw_path = value.split("=", 1)
    label = label.strip()
    raw_path = raw_path.strip()
    if not label or not raw_path:
        raise ExperimentError("La etiqueta y la ruta de cada fase son obligatorias.")
    if len(label) > 80 or any(ord(ch) < 32 for ch in label):
        raise ExperimentError("La etiqueta de fase no es válida (máximo 80 caracteres).")
    return label, Path(raw_path).expanduser().resolve()


def _snapshot_ports(data: dict[str, Any]) -> list[dict[str, Any]]:
    ports: list[dict[str, Any]] = []
    for host in data.get("hosts", []):
        for item in host.get("ports", []):
            ports.append({
                "protocol": str(item.get("protocol", "")).lower(),
                "port": item.get("port"),
                "state": str(item.get("state", "unknown")).lower(),
                "service": str(item.get("service", "")),
                "product": str(item.get("product", "")),
                "version": str(item.get("version", "")),
                "reason": str(item.get("reason", "")),
            })
    return sorted(ports, key=lambda p: (p["protocol"], int(p["port"] or 0)))


def _host_evidence_summary(evidence: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(evidence, dict):
        return None
    zones = []
    firewalld = evidence.get("firewalld", {})
    for zone in firewalld.get("active_zones", []):
        zones.append({
            "name": zone.get("name", "unknown"),
            "interfaces": list(zone.get("interfaces", [])),
            "services": list(zone.get("services", [])),
            "ports": list(zone.get("ports", [])),
            "rich_rules": list(zone.get("rich_rules", [])),
            "target": zone.get("target", "unknown"),
            "target_scope": zone.get("target_scope", "unknown"),
            "masquerade": zone.get("masquerade", "unknown"),
        })
    listeners = []
    for item in evidence.get("listeners", []):
        listeners.append({
            "protocol": item.get("protocol", ""),
            "port": item.get("port"),
            "address": item.get("address", ""),
            "process": item.get("process", "unknown"),
            "state": item.get("state", "unknown"),
        })
    return {
        "collected_at": evidence.get("collected_at", "unknown"),
        "hostname": evidence.get("hostname", "unknown"),
        "os_pretty_name": evidence.get("os", {}).get("PRETTY_NAME", evidence.get("os", {}).get("pretty_name", "unknown")),
        "firewalld_state": firewalld.get("state", "unknown"),
        "listeners": listeners,
        "zones": zones,
        "services": dict(evidence.get("services", {})),
    }


def _phase_record(label: str, path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    data = _read_json(path)
    target = _target(data.get("target"), path)

    is_host_evidence = (
        "schema_version" in data
        and isinstance(data.get("listeners"), list)
        and isinstance(data.get("firewalld"), dict)
        and "hosts" not in data
    )
    if is_host_evidence:
        evidence = data
        record = {
            "label": label,
            "kind": "host_evidence",
            "source_path": str(path),
            "target": target,
            "timestamp": data.get("collected_at", "unknown"),
            "hostname": data.get("hostname", "unknown"),
            "ports": [],
            "port_summary": {"open": 0, "filtered": 0, "closed": 0, "other": 0},
            "host_evidence": _host_evidence_summary(evidence),
        }
        return record, {"kind": "host_evidence", "raw": data}

    if not isinstance(data.get("hosts"), list):
        raise ExperimentError(f"El archivo {path} no parece un snapshot LCSA ni evidencia local compatible.")

    embedded = data.get("host_evidence")
    if embedded is not None:
        embedded_target = _target(embedded.get("target"), path)
        if embedded_target != target:
            raise ExperimentError(f"La evidencia local embebida en {path} pertenece a {embedded_target}, no a {target}.")
    ports = _snapshot_ports(data)
    counts = {"open": 0, "filtered": 0, "closed": 0, "other": 0}
    for item in ports:
        state = item["state"]
        counts[state if state in {"open", "filtered", "closed"} else "other"] += 1

    record = {
        "label": label,
        "kind": "scan_snapshot",
        "source_path": str(path),
        "target": target,
        "timestamp": data.get("local_timestamp", data.get("timestamp", "unknown")),
        "profile": data.get("profile", "unknown"),
        "mode": data.get("mode", "unknown"),
        "scan_scope": data.get("scan_scope", {}),
        "nmap_version": data.get("nmap_version", "unknown"),
        "ports": ports,
        "port_summary": counts,
        "host_evidence": _host_evidence_summary(embedded),
    }
    return record, {"kind": "scan_snapshot", "raw": data}


def _service_identity(port: dict[str, Any]) -> str:
    return " ".join(str(port.get(key, "")).strip() for key in ("service", "product", "version") if port.get(key)).strip()


def _port_map(data: dict[str, Any]) -> dict[tuple[str, int], dict[str, Any]]:
    result: dict[tuple[str, int], dict[str, Any]] = {}
    for host in data.get("hosts", []):
        for port in host.get("ports", []):
            try:
                result[(str(port.get("protocol", "")).lower(), int(port.get("port", 0)))] = port
            except (TypeError, ValueError):
                continue
    return result


def _compare_scan_phases(previous: dict[str, Any], current: dict[str, Any]) -> list[dict[str, Any]]:
    old_ports, new_ports = _port_map(previous), _port_map(current)
    details: dict[str, list[dict[str, str]]] = {}
    for key in sorted(set(old_ports) | set(new_ports)):
        old, new = old_ports.get(key), new_ports.get(key)
        item = f"{key[0]}/{key[1]}"
        if old is None or new is None:
            details.setdefault(item, []).append({
                "change": "Puerto añadido al alcance" if old is None else "Puerto eliminado del alcance",
                "before": "no registrado" if old is None else str(old.get("state", "unknown")),
                "after": str(new.get("state", "unknown")) if new is not None else "no registrado",
            })
            continue
        if old.get("state") != new.get("state"):
            details.setdefault(item, []).append({"change": "Estado TCP", "before": str(old.get("state")), "after": str(new.get("state"))})
        old_service, new_service = _service_identity(old), _service_identity(new)
        if old_service != new_service:
            details.setdefault(item, []).append({"change": "Identificación del servicio", "before": old_service or "sin identificar", "after": new_service or "sin identificar"})
    return [
        {
            "item": item,
            "change": "; ".join(detail["change"] for detail in entries),
            "before": " | ".join(detail["before"] for detail in entries),
            "after": " | ".join(detail["after"] for detail in entries),
            "details": entries,
        }
        for item, entries in details.items()
    ]


def _listener_map(evidence: dict[str, Any]) -> dict[tuple[str, int, str, str], dict[str, Any]]:
    result = {}
    for item in evidence.get("listeners", []):
        try:
            key = (str(item.get("protocol", "")).lower(), int(item.get("port", 0)), str(item.get("address", "")), str(item.get("process", "unknown")))
        except (TypeError, ValueError):
            continue
        result[key] = item
    return result


def _zone_map(evidence: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {str(zone.get("name", "unknown")): zone for zone in evidence.get("firewalld", {}).get("active_zones", [])}


def _compare_host_evidence(previous: dict[str, Any] | None, current: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not previous or not current or previous.get("schema_version") != current.get("schema_version"):
        return []
    changes: list[dict[str, Any]] = []
    old_listeners, new_listeners = _listener_map(previous), _listener_map(current)
    for key in sorted(set(old_listeners) | set(new_listeners)):
        before, after = old_listeners.get(key), new_listeners.get(key)
        label = f"{key[0]}/{key[1]} {key[2]} ({key[3]})"
        if before is None:
            changes.append({"item": label, "change": "Listener local añadido", "before": "no observado", "after": str(after.get("state", "unknown"))})
        elif after is None:
            changes.append({"item": label, "change": "Listener local eliminado", "before": str(before.get("state", "unknown")), "after": "no observado"})
        elif before.get("state") != after.get("state"):
            changes.append({"item": label, "change": "Estado del listener local", "before": str(before.get("state")), "after": str(after.get("state"))})

    old_zones, new_zones = _zone_map(previous), _zone_map(current)
    for name in sorted(set(old_zones) | set(new_zones)):
        old, new = old_zones.get(name, {}), new_zones.get(name, {})
        for field, label in (("services", "servicios firewalld"), ("ports", "puertos firewalld"), ("rich_rules", "rich rules firewalld")):
            before = sorted(str(x) for x in old.get(field, []))
            after = sorted(str(x) for x in new.get(field, []))
            if before != after:
                changes.append({"item": f"firewalld/{name}/{field}", "change": f"Cambio en {label}", "before": ", ".join(before) or "ninguno", "after": ", ".join(after) or "ninguno"})
        for field, label in (("target", "target firewalld"), ("masquerade", "masquerade firewalld")):
            if old.get(field) != new.get(field):
                changes.append({"item": f"firewalld/{name}/{field}", "change": f"Cambio en {label}", "before": str(old.get(field, "no registrado")), "after": str(new.get(field, "no registrado"))})

    old_fw = previous.get("firewalld", {}).get("state", "unknown")
    new_fw = current.get("firewalld", {}).get("state", "unknown")
    if old_fw != new_fw:
        changes.append({"item": "firewalld/state", "change": "Estado de firewalld", "before": str(old_fw), "after": str(new_fw)})
    return changes


def build_experiment(experiment_id: str, title: str, phase_specs: list[tuple[str, Path]]) -> dict[str, Any]:
    if not _EXPERIMENT_ID.fullmatch(experiment_id):
        raise ExperimentError("El ID debe contener 1-64 caracteres: letras, números, punto, guion o guion bajo.")
    if len(title.strip()) < 3:
        raise ExperimentError("El título debe tener al menos 3 caracteres.")
    if len(phase_specs) < 2:
        raise ExperimentError("Se necesitan al menos dos fases para crear un experimento.")

    labels = [label for label, _ in phase_specs]
    if len(set(labels)) != len(labels):
        raise ExperimentError("Las etiquetas de fase deben ser únicas.")

    records: list[dict[str, Any]] = []
    raw_phases: list[dict[str, Any]] = []
    expected_target: str | None = None
    for label, source in phase_specs:
        path = source.expanduser().resolve()
        if not path.is_file():
            raise ExperimentError(f"No existe el archivo de fase: {path}")
        record, raw = _phase_record(label, path)
        if expected_target is None:
            expected_target = record["target"]
        elif record["target"] != expected_target:
            raise ExperimentError(f"La fase '{label}' pertenece a {record['target']}; el experimento usa {expected_target}.")
        records.append(record)
        raw_phases.append(raw)

    transitions: list[dict[str, Any]] = []
    for index in range(1, len(records)):
        before_record, after_record = records[index - 1], records[index]
        before_raw, after_raw = raw_phases[index - 1], raw_phases[index]
        changes: list[dict[str, Any]] = []
        if before_raw["kind"] == "scan_snapshot" and after_raw["kind"] == "scan_snapshot":
            changes = _compare_scan_phases(before_raw["raw"], after_raw["raw"])
            previous_evidence = before_raw["raw"].get("host_evidence")
            current_evidence = after_raw["raw"].get("host_evidence")
            changes.extend(_compare_host_evidence(previous_evidence, current_evidence))
        else:
            previous_evidence = before_raw["raw"] if before_raw["kind"] == "host_evidence" else before_raw["raw"].get("host_evidence")
            current_evidence = after_raw["raw"] if after_raw["kind"] == "host_evidence" else after_raw["raw"].get("host_evidence")
            changes = _compare_host_evidence(previous_evidence, current_evidence)
        transitions.append({
            "from_phase": before_record["label"],
            "to_phase": after_record["label"],
            "changes_count": len(changes),
            "changes": changes,
        })

    return {
        "schema_version": 1,
        "experiment_id": experiment_id,
        "title": title.strip(),
        "target": expected_target,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "phase_count": len(records),
        "phases": records,
        "transitions": transitions,
        "methodology_notes": [
            "Las fases se presentan en el orden indicado por el operador mediante --phase.",
            "Los snapshots Nmap representan la perspectiva de red desde el origen del escaneo.",
            "La evidencia local procede del recolector de solo lectura ejecutado en el host autorizado.",
            "Las capturas pueden realizarse en momentos distintos; una correlación no sustituye una captura simultánea.",
            "Una regla listada en firewalld no demuestra por sí sola el resultado efectivo de todas las reglas de filtrado.",
        ],
    }


def write_experiment(experiment: dict[str, Any], output_root: Path) -> tuple[Path, Path]:
    directory = output_root.expanduser().resolve() / str(experiment["experiment_id"])
    if directory.exists():
        raise ExperimentError(f"El directorio del experimento ya existe: {directory}. Elige otro ID o conserva/mueve la carpeta anterior.")
    directory.mkdir(parents=True, exist_ok=False)
    manifest_path = directory / "experiment.json"
    report_path = directory / "report.html"
    manifest_path.write_text(json.dumps(experiment, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    report_path.write_text(render_experiment_report(experiment), encoding="utf-8")
    return manifest_path, report_path


def render_experiment_report(experiment: dict[str, Any]) -> str:
    esc = lambda value: html.escape(str(value if value is not None else ""))
    phase_rows = []
    for phase in experiment.get("phases", []):
        counts = phase.get("port_summary", {})
        ev = phase.get("host_evidence") or {}
        phase_rows.append(
            "<tr>"
            f"<td>{esc(phase.get('label'))}</td><td>{esc(phase.get('kind'))}</td>"
            f"<td>{esc(phase.get('timestamp'))}</td>"
            f"<td>{esc(counts.get('open', 0))}</td><td>{esc(counts.get('filtered', 0))}</td><td>{esc(counts.get('closed', 0))}</td>"
            f"<td>{esc(len(ev.get('listeners', [])))}</td><td>{esc(ev.get('firewalld_state', 'no adjunta'))}</td>"
            f"<td><code>{esc(phase.get('source_path'))}</code></td></tr>"
        )

    transition_sections = []
    for transition in experiment.get("transitions", []):
        rows = []
        for change in transition.get("changes", []):
            details = change.get("details", [])
            detail_html = ""
            if details:
                detail_html = "<ul>" + "".join(
                    f"<li>{esc(item.get('change'))}: {esc(item.get('before'))} → {esc(item.get('after'))}</li>"
                    for item in details
                ) + "</ul>"
            rows.append(
                f"<tr><td>{esc(change.get('item'))}</td><td>{esc(change.get('change'))}{detail_html}</td>"
                f"<td>{esc(change.get('before'))}</td><td>{esc(change.get('after'))}</td></tr>"
            )
        if not rows:
            rows.append('<tr><td colspan="4">No se detectaron diferencias en los datos comparables.</td></tr>')
        transition_sections.append(
            f"<h3>{esc(transition.get('from_phase'))} → {esc(transition.get('to_phase'))} "
            f"({esc(transition.get('changes_count'))} cambios)</h3>"
            "<table><thead><tr><th>Elemento</th><th>Cambio</th><th>Antes</th><th>Después</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
        )

    detail_sections = []
    for phase in experiment.get("phases", []):
        ports = phase.get("ports", [])
        port_rows = "".join(
            f"<tr><td>{esc(str(item.get('protocol', '')).upper())}/{esc(item.get('port'))}</td>"
            f"<td>{esc(item.get('state'))}</td><td>{esc(item.get('service'))}</td>"
            f"<td>{esc(' '.join(str(item.get(k, '')) for k in ('product', 'version')).strip())}</td></tr>"
            for item in ports
        ) or '<tr><td colspan="4">Fase sin escaneo Nmap asociado.</td></tr>'
        evidence = phase.get("host_evidence") or {}
        listener_rows = "".join(
            f"<tr><td>{esc(str(item.get('protocol', '')).upper())}/{esc(item.get('port'))}</td>"
            f"<td>{esc(item.get('address'))}</td><td>{esc(item.get('process'))}</td><td>{esc(item.get('state'))}</td></tr>"
            for item in evidence.get("listeners", [])
        ) or '<tr><td colspan="4">No se adjuntó evidencia local de listeners.</td></tr>'
        zone_rows = "".join(
            f"<tr><td>{esc(zone.get('name'))}</td><td>{esc(', '.join(zone.get('services', [])))}</td>"
            f"<td>{esc(', '.join(zone.get('ports', [])))}</td><td>{esc(zone.get('target'))}</td>"
            f"<td>{esc(zone.get('masquerade'))}</td></tr>"
            for zone in evidence.get("zones", [])
        ) or '<tr><td colspan="5">No se adjuntó información de zonas firewalld.</td></tr>'
        detail_sections.append(
            f"<details><summary>Detalle de fase: {esc(phase.get('label'))}</summary>"
            "<h4>Puertos observados por Nmap</h4>"
            f"<table><thead><tr><th>Puerto</th><th>Estado</th><th>Servicio</th><th>Producto/versión</th></tr></thead><tbody>{port_rows}</tbody></table>"
            "<h4>Listeners locales</h4>"
            f"<table><thead><tr><th>Puerto</th><th>Dirección</th><th>Proceso</th><th>Estado</th></tr></thead><tbody>{listener_rows}</tbody></table>"
            "<h4>Zonas firewalld</h4>"
            f"<table><thead><tr><th>Zona</th><th>Servicios</th><th>Puertos</th><th>Target</th><th>Masquerade</th></tr></thead><tbody>{zone_rows}</tbody></table>"
            "</details>"
        )

    notes = "".join(f"<li>{esc(note)}</li>" for note in experiment.get("methodology_notes", []))
    return f"""<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(experiment.get('experiment_id'))} — LCSA</title>
<style>
:root{{color-scheme:light dark;font-family:system-ui,sans-serif}}body{{max-width:1200px;margin:2rem auto;padding:0 1rem;line-height:1.5}}h1,h2{{line-height:1.2}}table{{width:100%;border-collapse:collapse;margin:1rem 0;font-size:.94rem}}th,td{{border:1px solid #8886;padding:.55rem;text-align:left;vertical-align:top}}th{{background:#8882}}code,pre{{overflow-wrap:anywhere}}details{{border:1px solid #8886;border-radius:8px;padding:.8rem;margin:1rem 0}}summary{{cursor:pointer;font-weight:650}}.meta{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:.7rem}}.meta div{{padding:.8rem;border:1px solid #8886;border-radius:8px}}li{{margin:.25rem 0}}footer{{margin-top:2rem;color:#888}}
</style></head><body>
<h1>{esc(experiment.get('title'))}</h1>
<p><strong>Informe consolidado LCSA</strong> · Experimento {esc(experiment.get('experiment_id'))}</p>
<section class="meta"><div><strong>Objetivo</strong><br>{esc(experiment.get('target'))}</div><div><strong>Fases</strong><br>{esc(experiment.get('phase_count'))}</div><div><strong>Creado</strong><br>{esc(experiment.get('created_at'))}</div></section>
<h2>Resumen de fases</h2>
<table><thead><tr><th>Fase</th><th>Tipo</th><th>Fecha</th><th>Open</th><th>Filtered</th><th>Closed</th><th>Listeners locales</th><th>firewalld</th><th>Fuente</th></tr></thead><tbody>{''.join(phase_rows)}</tbody></table>
<h2>Transiciones entre fases</h2>{''.join(transition_sections)}
<h2>Evidencia detallada por fase</h2>{''.join(detail_sections)}
<h2>Notas metodológicas</h2><ul>{notes}</ul>
<footer>Los snapshots y archivos de evidencia originales no se modifican. Este informe consolida referencias a esos archivos y comparaciones derivadas.</footer>
</body></html>"""
