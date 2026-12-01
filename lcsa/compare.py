from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


# These HTTP response fields commonly change between otherwise identical scans.
_VOLATILE_HEADERS = {"date", "content-length", "connection"}
_VOLATILE_NSE_LINES = (
    re.compile(r"(?im)^\s*Date:\s*[^\r\n]*(?:\r?\n|$)"),
    re.compile(r"(?im)^\s*Connection:\s*[^\r\n]*(?:\r?\n|$)"),
    re.compile(r"(?im)^\s*Keep-Alive:\s*[^\r\n]*(?:\r?\n|$)"),
)


def _normalize_nse_output(value: Any) -> str:
    """Remove volatile transport metadata while preserving useful NSE evidence."""
    output = str(value).replace("\r\n", "\n").replace("\r", "\n")
    for pattern in _VOLATILE_NSE_LINES:
        output = pattern.sub("", output)
    output = re.sub(r"\n{3,}", "\n\n", output)
    return output.strip()


def _port_map(snapshot: dict[str, Any]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for host in snapshot.get("hosts", []):
        for port in host.get("ports", []):
            key = f"{port.get('protocol', '')}/{port.get('port', '')}"
            result[key] = port
    return result


def _http_port_map(snapshot: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        f"{item.get('scheme', 'http')}/{item.get('protocol', 'tcp')}/{item.get('port', '')}": item
        for item in snapshot.get("http_assessment", {}).get("ports_assessed", [])
    }


def find_previous_snapshot(history_dir: Path, current: dict[str, Any]) -> dict[str, Any] | None:
    """Find the newest comparable snapshot for this target, profile and mode.

    LCSA 0.1 snapshots do not contain a mode field and are intentionally skipped:
    their schema/evidence is not directly comparable with LCSA 0.2 snapshots.
    """
    current_mode = current.get("mode")
    if current_mode is None:
        return None

    candidates: list[tuple[float, dict[str, Any]]] = []
    for path in history_dir.glob("snapshot_*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("target") != current.get("target"):
                continue
            if data.get("profile") != current.get("profile"):
                continue
            if data.get("mode") != current_mode:
                continue
            if current.get("scan_scope") is not None and data.get("scan_scope") != current.get("scan_scope"):
                continue
            if data.get("timestamp") == current.get("timestamp"):
                continue
            candidates.append((path.stat().st_mtime, data))
        except (OSError, json.JSONDecodeError):
            continue
    return max(candidates, key=lambda item: item[0])[1] if candidates else None


def compare_snapshots(previous: dict[str, Any] | None, current: dict[str, Any]) -> list[dict[str, str]]:
    if previous is None:
        return []

    changes: list[dict[str, str]] = []
    old_ports, new_ports = _port_map(previous), _port_map(current)
    for key in sorted(set(old_ports) | set(new_ports)):
        old, new = old_ports.get(key), new_ports.get(key)
        if old is None:
            changes.append({"item": key, "change": "Nuevo puerto observado", "before": "no registrado", "after": str(new.get("state", "unknown"))})
            continue
        if new is None:
            changes.append({"item": key, "change": "Puerto ausente en el nuevo resultado", "before": str(old.get("state", "unknown")), "after": "no registrado"})
            continue
        old_state, new_state = old.get("state", "unknown"), new.get("state", "unknown")
        if old_state != new_state:
            changes.append({"item": key, "change": "Cambio de estado", "before": str(old_state), "after": str(new_state)})
        old_service = " ".join(str(old.get(k, "")) for k in ("service", "product", "version")).strip()
        new_service = " ".join(str(new.get(k, "")) for k in ("service", "product", "version")).strip()
        if old_service != new_service:
            changes.append({"item": key, "change": "Cambio de identificación del servicio", "before": old_service or "sin identificar", "after": new_service or "sin identificar"})

        old_scripts, new_scripts = old.get("scripts", {}), new.get("scripts", {})
        for script_id in sorted(set(old_scripts) | set(new_scripts)):
            before = _normalize_nse_output(old_scripts.get(script_id, "no registrado"))
            after = _normalize_nse_output(new_scripts.get(script_id, "no registrado"))
            if before != after:
                changes.append({"item": f"{key} · {script_id}", "change": "Cambio en resultado NSE", "before": before or "vacío", "after": after or "vacío"})

    old_http, new_http = _http_port_map(previous), _http_port_map(current)
    for key in sorted(set(old_http) | set(new_http)):
        old, new = old_http.get(key), new_http.get(key)
        if old is None:
            changes.append({"item": key, "change": "Nuevo puerto evaluado por HTTP", "before": "no evaluado", "after": "evaluado"})
            continue
        if new is None:
            changes.append({"item": key, "change": "Puerto HTTP ya no evaluado", "before": "evaluado", "after": "no evaluado"})
            continue
        old_methods, new_methods = old.get("methods", {}), new.get("methods", {})
        for method in sorted(set(old_methods) | set(new_methods)):
            old_result, new_result = old_methods.get(method, {}), new_methods.get(method, {})
            old_status = old_result.get("status", old_result.get("error", "sin resultado"))
            new_status = new_result.get("status", new_result.get("error", "sin resultado"))
            if str(old_status) != str(new_status):
                changes.append({"item": f"{key} · {method}", "change": "Cambio en respuesta HTTP", "before": str(old_status), "after": str(new_status)})
            old_headers = {k: v for k, v in old_result.get("headers", {}).items() if k.lower() not in _VOLATILE_HEADERS}
            new_headers = {k: v for k, v in new_result.get("headers", {}).items() if k.lower() not in _VOLATILE_HEADERS}
            for header in sorted(set(old_headers) | set(new_headers)):
                before = str(old_headers.get(header, "no observado"))
                after = str(new_headers.get(header, "no observado"))
                if before != after:
                    changes.append({"item": f"{key} · {method} · {header}", "change": "Cambio en cabecera HTTP", "before": before, "after": after})

    changes.extend(compare_host_evidence(previous.get("host_evidence"), current.get("host_evidence")))

    old_status = [h.get("status", "unknown") for h in previous.get("hosts", [])]
    new_status = [h.get("status", "unknown") for h in current.get("hosts", [])]
    if old_status != new_status:
        changes.append({"item": "host", "change": "Cambio de disponibilidad reportada", "before": ", ".join(old_status), "after": ", ".join(new_status)})
    return changes


def _listener_evidence_map(evidence: dict[str, Any]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for item in evidence.get("listeners", []):
        key = "/".join((
            str(item.get("protocol", "")),
            str(item.get("port", "")),
            str(item.get("address", "")),
        ))
        result[key] = item
    return result


def _zone_evidence_map(evidence: dict[str, Any]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for zone in evidence.get("firewalld", {}).get("active_zones", []):
        name = str(zone.get("name", "unknown"))
        result[name] = zone
    return result


def compare_host_evidence(previous: dict[str, Any] | None, current: dict[str, Any] | None) -> list[dict[str, str]]:
    """Compare two independently collected, local host-evidence bundles."""
    if not previous or not current or previous.get("schema_version") != current.get("schema_version"):
        return []

    changes: list[dict[str, str]] = []
    old_services = previous.get("services", {})
    new_services = current.get("services", {})
    for service in sorted(set(old_services) | set(new_services)):
        before = str(old_services.get(service, "no registrado"))
        after = str(new_services.get(service, "no registrado"))
        if before != after:
            changes.append({
                "item": f"host/service/{service}",
                "change": "Cambio de estado de servicio local",
                "before": before,
                "after": after,
            })

    old_listeners = _listener_evidence_map(previous)
    new_listeners = _listener_evidence_map(current)
    for key in sorted(set(old_listeners) | set(new_listeners)):
        before_item, after_item = old_listeners.get(key), new_listeners.get(key)
        if before_item is None:
            changes.append({
                "item": f"host/listener/{key}",
                "change": "Listener local añadido",
                "before": "no observado",
                "after": str(after_item.get("process", "proceso desconocido")),
            })
        elif after_item is None:
            changes.append({
                "item": f"host/listener/{key}",
                "change": "Listener local eliminado",
                "before": str(before_item.get("process", "proceso desconocido")),
                "after": "no observado",
            })
        elif (before_item.get("process"), before_item.get("state")) != (after_item.get("process"), after_item.get("state")):
            changes.append({
                "item": f"host/listener/{key}",
                "change": "Cambio en listener local",
                "before": f"{before_item.get('process', 'desconocido')} ({before_item.get('state', 'desconocido')})",
                "after": f"{after_item.get('process', 'desconocido')} ({after_item.get('state', 'desconocido')})",
            })

    old_zones, new_zones = _zone_evidence_map(previous), _zone_evidence_map(current)
    for zone_name in sorted(set(old_zones) | set(new_zones)):
        before_zone, after_zone = old_zones.get(zone_name, {}), new_zones.get(zone_name, {})
        for field, label in (("services", "servicios"), ("ports", "puertos"), ("rich_rules", "rich rules")):
            before = sorted(str(item) for item in before_zone.get(field, []))
            after = sorted(str(item) for item in after_zone.get(field, []))
            if before != after:
                changes.append({
                    "item": f"host/firewalld/{zone_name}/{field}",
                    "change": f"Cambio en {label} configurados en firewalld",
                    "before": ", ".join(before) or "ninguno registrado",
                    "after": ", ".join(after) or "ninguno registrado",
                })
        if before_zone.get("target") != after_zone.get("target"):
            changes.append({
                "item": f"host/firewalld/{zone_name}/target",
                "change": "Cambio de objetivo de zona firewalld",
                "before": str(before_zone.get("target", "no registrado")),
                "after": str(after_zone.get("target", "no registrado")),
            })

    old_fw = previous.get("firewalld", {}).get("state", "unknown")
    new_fw = current.get("firewalld", {}).get("state", "unknown")
    if old_fw != new_fw:
        changes.append({
            "item": "host/firewalld/state",
            "change": "Cambio de estado de firewalld",
            "before": str(old_fw),
            "after": str(new_fw),
        })
    return changes


def group_port_changes(changes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group TCP/UDP state and service-identification changes per port for display.

    compare_snapshots keeps its detailed records for machine use and backwards
    compatibility; this function reduces duplicate-looking report rows.
    """
    grouped: list[dict[str, Any]] = []
    buckets: dict[str, list[dict[str, Any]]] = {}
    bucket_positions: dict[str, int] = {}
    simple_labels = {"Cambio de estado", "Cambio de identificación del servicio"}

    for change in changes:
        item = str(change.get("item", ""))
        label = str(change.get("change", ""))
        is_port_item = bool(re.fullmatch(r"[a-zA-Z0-9_-]+/\d+", item))
        if is_port_item and label in simple_labels:
            if item not in buckets:
                buckets[item] = []
                bucket_positions[item] = len(grouped)
                grouped.append({})
            buckets[item].append(change)
        else:
            grouped.append(dict(change))

    for item, details in buckets.items():
        by_label = {str(detail.get("change")): detail for detail in details}
        labels = [label for label in ("Cambio de estado", "Cambio de identificación del servicio") if label in by_label]
        if len(labels) == 1:
            merged = dict(by_label[labels[0]])
            merged["details"] = [dict(by_label[labels[0]])]
        else:
            state = by_label["Cambio de estado"]
            service = by_label["Cambio de identificación del servicio"]
            merged = {
                "item": item,
                "change": "Cambio de estado y de identificación del servicio",
                "before": f"Estado: {state.get('before')}; servicio: {service.get('before')}",
                "after": f"Estado: {state.get('after')}; servicio: {service.get('after')}",
                "details": [dict(by_label[label]) for label in labels],
            }
        grouped[bucket_positions[item]] = merged

    return grouped
