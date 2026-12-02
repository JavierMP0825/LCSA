from __future__ import annotations

import html
from pathlib import Path
from typing import Any

from . import __version__
from .findings import summarize_findings
from .risk import SEVERITY_ORDER


def _cell(value: Any) -> str:
    return html.escape(str(value))


def build_executive_summary(snapshot: dict[str, Any], limit: int = 5) -> list[dict[str, str]]:
    findings = sorted(
        snapshot.get("findings", []),
        key=lambda item: (
            -SEVERITY_ORDER.get(str(item.get("severity", "informativo")), 0),
            str(item.get("id", "")),
        ),
    )
    summary = []
    for finding in findings[:limit]:
        summary.append({
            "diagnosis": str(finding.get("title", "Observación sin título")),
            "proof": str(finding.get("evidence", "Sin evidencia textual.")),
            "risk": f"{finding.get('severity', 'informativo')}: {finding.get('interpretation', 'Interpretación no disponible.')}",
            "remediation": str(
                finding.get("remediation")
                or "Valida la observación en su contexto y aplica la medida pertinente según la política del entorno."
            ),
        })
    return summary


def generate_report(snapshot: dict[str, Any], changes: list[dict[str, Any]], reports_dir: Path) -> Path:
    reports_dir.mkdir(parents=True, exist_ok=True)
    stamp = snapshot["local_timestamp"].replace(":", "-").replace("+", "_").replace(" ", "_")
    report_path = reports_dir / f"report_{stamp}.html"
    index_path = reports_dir / "index.html"

    ports: list[dict[str, Any]] = []
    host_states: list[str] = []
    for host in snapshot.get("hosts", []):
        host_states.append(str(host.get("status", "unknown")))
        ports.extend(host.get("ports", []))
    visible_states = {"open", "filtered", "open|filtered", "closed"}
    visible_ports = [port for port in ports if port.get("state") in visible_states]

    rows = []
    for item in visible_ports:
        service = " ".join(str(item.get(key, "")) for key in ("service", "product", "version", "extra_info") if item.get(key)).strip()
        rows.append("<tr>" + "".join([
            f"<td>{_cell(str(item.get('protocol', '')).upper() + '/' + str(item.get('port', '')))}</td>",
            f"<td>{_cell(item.get('state', 'unknown'))}</td>",
            f"<td>{_cell(service or 'No identificado')}</td>",
            f"<td>{_cell(item.get('reason', ''))}</td>",
        ]) + "</tr>")
    if not rows:
        rows.append('<tr><td colspan="4">No se reportaron puertos en el resultado.</td></tr>')

    change_rows = []
    for change in changes:
        detail_text = ""
        if change.get("details"):
            detail_text = "<ul>" + "".join(
                f"<li>{_cell(detail.get('change'))}: {_cell(detail.get('before'))} → {_cell(detail.get('after'))}</li>"
                for detail in change["details"]
            ) + "</ul>"
        change_rows.append(
            "<tr>" + "".join(f"<td>{_cell(change.get(key, ''))}{detail_text if key == 'change' else ''}</td>" for key in ("item", "change", "before", "after")) + "</tr>"
        )
    if not change_rows:
        message = "Primera captura comparable." if not snapshot.get("previous_exists") else "No se detectaron diferencias en los elementos comparados."
        change_rows.append(f'<tr><td colspan="4">{_cell(message)}</td></tr>')

    script_sections = []
    for port in visible_ports:
        for script_id, output in port.get("scripts", {}).items():
            script_sections.append(f"<h3>{_cell(script_id)} — {_cell(port.get('port'))}</h3><pre>{_cell(output)}</pre>")
    if not script_sections:
        script_sections.append("<p>No hay resultados NSE asociados a los puertos visibles.</p>")

    http_sections = []
    for assessed in snapshot.get("http_assessment", {}).get("ports_assessed", []):
        method_rows = []
        for method, result in assessed.get("methods", {}).items():
            status = result.get("status", result.get("error", "sin resultado"))
            headers = result.get("headers", {})
            header_text = "\n".join(f"{key}: {value}" for key, value in sorted(headers.items())) or "Sin cabeceras relevantes capturadas"
            if result.get("detail"):
                header_text += f"\nDetalle: {result['detail']}"
            method_rows.append(f"<tr><td>{_cell(method)}</td><td>{_cell(status)}</td><td><pre>{_cell(header_text)}</pre></td></tr>")
        http_sections.append(
            f"<h3>{_cell(assessed.get('scheme'))}://{_cell(snapshot.get('target'))}:{_cell(assessed.get('port'))}/</h3>"
            f"<table><thead><tr><th>Sondeo</th><th>Respuesta</th><th>Cabeceras capturadas</th></tr></thead><tbody>{''.join(method_rows)}</tbody></table>"
        )
        certificate = assessed.get("tls_certificate")
        if certificate is not None:
            certificate_rows = []
            for key, label in (
                ("tls_version", "Versión TLS"),
                ("cipher", "Cipher"),
                ("subject", "Sujeto"),
                ("issuer", "Emisor"),
                ("not_after", "Válido hasta"),
                ("expires_in_days", "Días hasta expiración"),
                ("certificate_sha256", "SHA-256 del certificado"),
                ("trust_validation", "Validación de confianza"),
                ("error", "Error de handshake"),
                ("detail", "Detalle"),
                ("certificate_metadata_error", "Error al leer metadatos"),
                ("certificate_metadata_detail", "Detalle de metadatos"),
            ):
                if key in certificate:
                    certificate_rows.append(
                        f"<tr><th>{_cell(label)}</th><td>{_cell(certificate[key])}</td></tr>"
                    )
            http_sections.append(
                "<h4>Inspección TLS opcional</h4>"
                "<table><tbody>" + "".join(certificate_rows) + "</tbody></table>"
            )
    if not http_sections:
        http_sections.append("<p>No se realizó evaluación HTTP activa o no se identificaron puertos HTTP abiertos.</p>")
    tls_skipped = snapshot.get("http_assessment", {}).get("tls_ports_skipped_after_limit", 0)
    if tls_skipped:
        http_sections.append(
            f"<p class=\"note\">Inspección TLS limitada por ciclo: {_cell(tls_skipped)} puerto(s) HTTPS quedaron sin inspeccionar.</p>"
        )

    findings = snapshot.get("findings", [])
    finding_rows = []
    for finding in findings:
        finding_rows.append(
            "<tr>" + "".join([
                f"<td>{_cell(finding.get('severity'))}</td>",
                f"<td>{_cell(finding.get('title'))}</td>",
                f"<td>{_cell(finding.get('source'))}</td>",
                f"<td>{_cell(finding.get('evidence'))}</td>",
                f"<td>{_cell(finding.get('interpretation'))}</td>",
            ]) + "</tr>"
        )
    if not finding_rows:
        finding_rows.append('<tr><td colspan="5">No se generaron observaciones.</td></tr>')
    risk_counts = summarize_findings(findings)
    risk_text = " · ".join(f"{severity}: {count}" for severity, count in risk_counts.items())
    executive_summary = build_executive_summary(snapshot)
    if executive_summary:
        executive_rows = "".join(
            "<tr>" + "".join(
                f"<td>{_cell(item[key])}</td>"
                for key in ("diagnosis", "proof", "risk", "remediation")
            ) + "</tr>"
            for item in executive_summary
        )
    else:
        executive_rows = '<tr><td colspan="4">No se registraron observaciones.</td></tr>'

    safe_validation = snapshot.get("safe_validation")
    validation_checks = safe_validation.get("checks", []) if isinstance(safe_validation, dict) else []
    if validation_checks:
        validation_rows = []
        for check in validation_checks:
            result = check.get("error", check.get("banner", "Sin resultado"))
            validation_rows.append(
                f"<tr><td>{_cell(check.get('probe', ''))}</td>"
                f"<td>{_cell(check.get('port', ''))}</td>"
                f"<td>{_cell(result)}</td>"
                f"<td>{_cell(check.get('note', check.get('detail', '')))}</td></tr>"
            )
        validation_html = (
            "<h3>Validaciones protocolares opcionales</h3>"
            "<table><thead><tr><th>Comprobación</th><th>Puerto</th><th>Resultado</th><th>Alcance</th></tr></thead>"
            f"<tbody>{''.join(validation_rows)}</tbody></table>"
        )
    elif safe_validation is not None:
        validation_html = (
            "<h3>Validaciones protocolares opcionales</h3>"
            "<p>La validación se activó, pero no se identificaron puertos SSH abiertos para comprobar.</p>"
        )
    else:
        validation_html = ""
    ssh_checks_skipped = (
        safe_validation.get("ports_skipped_after_limit", 0)
        if isinstance(safe_validation, dict)
        else 0
    )
    if ssh_checks_skipped:
        validation_html += (
        f"<p class=\"note\">Límite de validaciones SSH: {_cell(ssh_checks_skipped)} puerto(s) quedaron sin comprobar.</p>"
        )

    linux_section = ""
    linux = snapshot.get("linux_assessment")
    if linux:
        summary = linux.get("summary", {})
        summary_cards = "".join(
            f"<div><strong>{_cell(label)}</strong><br>{_cell(summary.get(key, 0))}</div>"
            for key, label in (("open", "Open"), ("filtered", "Filtered"), ("closed", "Closed"), ("open_or_filtered", "Open|Filtered"))
        )
        linux_rows = []
        for item in linux.get("ports_observed", []):
            product = " ".join(part for part in (item.get("product", ""), item.get("version", ""), item.get("extra_info", "")) if part)
            linux_rows.append(
                "<tr>" + "".join([
                    f"<td>{_cell(str(item.get('protocol', '')).upper() + '/' + str(item.get('port', '')))}</td>",
                    f"<td>{_cell(item.get('state'))}</td>",
                    f"<td>{_cell(item.get('label'))}</td>",
                    f"<td>{_cell(item.get('family'))}</td>",
                    f"<td>{_cell(item.get('service'))}</td>",
                    f"<td>{_cell(product)}</td>",
                ]) + "</tr>"
            )
        if not linux_rows:
            linux_rows.append('<tr><td colspan="6">No hay puertos TCP clasificados.</td></tr>')
        linux_notes = "".join(f"<li>{_cell(note)}</li>" for note in linux.get("notes", []))
        linux_section = f"""
<h2>Evaluación de servicios Linux</h2>
<section class="meta">{summary_cards}</section>
<table><thead><tr><th>Puerto</th><th>Estado</th><th>Etiqueta</th><th>Familia</th><th>Servicio Nmap</th><th>Producto / versión</th></tr></thead><tbody>{''.join(linux_rows)}</tbody></table>
<ul>{linux_notes}</ul>
"""

    correlation_section = ""
    correlation = snapshot.get("linux_correlation")
    if correlation:
        corr_rows = []
        for item in correlation.get("ports", []):
            listeners = item.get("listeners", [])
            listener_text = ", ".join(
                f"{entry.get('process', 'desconocido')} {entry.get('address', '?')}:{entry.get('port', item.get('port'))} ({entry.get('state', '?')})"
                for entry in listeners
            ) or "No observado"
            fw = item.get("firewalld", {})
            allowed = fw.get("listed_as_allowed")
            allowed_text = "Sí" if allowed is True else "No listado" if allowed is False else "Desconocido"
            corr_rows.append(
                "<tr>" + "".join([
                    f"<td>{_cell(str(item.get('protocol', '')).upper() + '/' + str(item.get('port', '')))}</td>",
                    f"<td>{_cell(item.get('nmap_state'))}</td>",
                    f"<td>{_cell(item.get('relation'))}</td>",
                    f"<td>{_cell(listener_text)}</td>",
                    f"<td>{_cell(fw.get('zone') or 'No determinada')}</td>",
                    f"<td>{_cell(allowed_text)}</td>",
                    f"<td>{_cell(item.get('interpretation'))}</td>",
                ]) + "</tr>"
            )
        if not corr_rows:
            corr_rows.append('<tr><td colspan="7">No hay puertos para correlacionar.</td></tr>')

        unscanned_rows = []
        for entry in correlation.get("unscanned_listeners", []):
            unscanned_rows.append(
                f"<tr><td>{_cell(str(entry.get('protocol', '')).upper() + '/' + str(entry.get('port', '')))}</td>"
                f"<td>{_cell(entry.get('address'))}</td><td>{_cell(entry.get('process'))}</td><td>{_cell(entry.get('state'))}</td></tr>"
            )
        if not unscanned_rows:
            unscanned_rows.append('<tr><td colspan="4">No se detectaron listeners locales fuera del alcance escaneado.</td></tr>')
        host = correlation.get("host", {})
        fw = correlation.get("firewalld", {})
        notes = "".join(f"<li>{_cell(note)}</li>" for note in correlation.get("notes", []))
        correlation_section = f"""
<h2>Correlación entre Nmap y evidencia local</h2>
<p><strong>Host:</strong> {_cell(host.get('hostname'))} · <strong>Sistema:</strong> {_cell(host.get('os_pretty_name'))} · <strong>Captura local:</strong> {_cell(host.get('collected_at'))}</p>
<p><strong>firewalld:</strong> {_cell(fw.get('state'))} · <strong>Zona asociada:</strong> {_cell(fw.get('zone') or 'No determinada')} · <strong>Servicios listados:</strong> {_cell(', '.join(fw.get('services', [])) or 'ninguno')} · <strong>Puertos listados:</strong> {_cell(', '.join(fw.get('ports', [])) or 'ninguno')}</p>
<table><thead><tr><th>Puerto</th><th>Nmap</th><th>Correlación</th><th>Listener local</th><th>Zona</th><th>Servicio/puerto listado</th><th>Interpretación</th></tr></thead><tbody>{''.join(corr_rows)}</tbody></table>
<h3>Listeners locales fuera del alcance Nmap</h3>
<table><thead><tr><th>Puerto</th><th>Dirección de enlace</th><th>Proceso</th><th>Estado</th></tr></thead><tbody>{''.join(unscanned_rows)}</tbody></table>
<div class="note">{_cell(fw.get('warning', ''))}</div><ul>{notes}</ul>
"""

    nmap_version = _cell(snapshot.get("nmap_version", "unknown"))
    command = _cell(" ".join(snapshot.get("command", [])))
    host_state = _cell(", ".join(host_states) or "desconocido")
    target = _cell(snapshot.get("target", ""))
    profile = _cell(snapshot.get("profile", ""))
    timestamp = _cell(snapshot.get("local_timestamp", ""))
    mode = _cell(snapshot.get("mode", "nmap"))
    scan_scope = _cell(snapshot.get("scan_scope", "no especificado"))
    evidence_arg = _cell(snapshot.get("host_evidence", {}).get("collected_at", "no importada"))

    document = f"""<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>LCSA — Informe {target}</title>
<style>
:root{{color-scheme:light dark;font-family:system-ui,sans-serif}}body{{max-width:1250px;margin:2rem auto;padding:0 1rem;line-height:1.5}}h1,h2{{line-height:1.2}}.meta{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:.7rem}}.meta div{{padding:.8rem;border:1px solid #8886;border-radius:10px}}table{{width:100%;border-collapse:collapse;margin:1rem 0}}th,td{{border:1px solid #8886;padding:.55rem;text-align:left;vertical-align:top}}th{{background:#8882}}pre,code{{overflow-wrap:anywhere;white-space:pre-wrap}}pre{{padding:.7rem;background:#8882;border-radius:8px;max-width:100%;margin:.2rem 0}}.note{{border-left:4px solid #b88732;padding:.7rem 1rem;background:#b8873218}}footer{{margin-top:2rem;color:#888}}ul{{padding-left:1.4rem}}
</style></head><body>
<h1>LCSA — Informe de evaluación</h1><p>Versión {__version__} · Informe generado automáticamente</p>
<section class="meta"><div><strong>Objetivo</strong><br>{target}</div><div><strong>Perfil</strong><br>{profile}</div><div><strong>Modo</strong><br>{mode}</div><div><strong>Fecha del escaneo</strong><br>{timestamp}</div><div><strong>Estado del host</strong><br>{host_state}</div><div><strong>Versión Nmap</strong><br>{nmap_version}</div><div><strong>Alcance</strong><br>{scan_scope}</div><div><strong>Evidencia local</strong><br>{evidence_arg}</div></section>
<h2>Resumen ejecutivo</h2><table><thead><tr><th>Diagnóstico</th><th>Prueba</th><th>Riesgo</th><th>Remediación sugerida</th></tr></thead><tbody>{executive_rows}</tbody></table>
{validation_html}
<h2>Puertos observados por Nmap</h2><table><thead><tr><th>Puerto</th><th>Estado</th><th>Servicio identificado</th><th>Razón</th></tr></thead><tbody>{''.join(rows)}</tbody></table>
{linux_section}
{correlation_section}
<h2>Evaluación HTTP activa</h2>{''.join(http_sections)}
<h2>Observaciones y nivel de riesgo</h2><p>{_cell(risk_text)}</p><table><thead><tr><th>Nivel</th><th>Observación</th><th>Fuente</th><th>Evidencia</th><th>Interpretación</th></tr></thead><tbody>{''.join(finding_rows)}</tbody></table>
<h2>Comparación con la captura anterior</h2><table><thead><tr><th>Elemento</th><th>Cambio</th><th>Antes</th><th>Ahora</th></tr></thead><tbody>{''.join(change_rows)}</tbody></table>
<h2>Resultados de scripts NSE</h2>{''.join(script_sections)}
<div class="note"><strong>Alcance LCSA {__version__}:</strong> la evaluación de red se deriva de Nmap desde el origen del escaneo. La correlación interna, cuando se adjunta, procede de un archivo JSON exportado localmente en el host autorizado. Las capturas pueden ser de momentos distintos. Las reglas listadas por firewalld no calculan por sí solas el veredicto efectivo de filtrado. Una observación no confirma automáticamente una vulnerabilidad.</div>
<h2>Comando Nmap ejecutado</h2><pre>{command}</pre>
<footer>Conserva los archivos Nmap/XML, snapshots JSON y evidencias internas originales para auditoría y comparación.</footer></body></html>"""

    report_path.write_text(document, encoding="utf-8")
    index_path.write_text(document, encoding="utf-8")
    return report_path
