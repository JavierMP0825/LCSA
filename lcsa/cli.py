from __future__ import annotations

import argparse
import time
from pathlib import Path

from . import __version__
from .compare import compare_snapshots, find_previous_snapshot, group_port_changes
from .correlation import correlate_host_evidence
from .host_evidence import HostEvidenceError, load_host_evidence
from .findings import build_findings
from .http_assessment import assess_http
from .linux_assessment import assess_linux
from .scanner import ScanError, run_scan, save_snapshot, validate_target
from .report import generate_report


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="lcsa",
        description=f"LCSA {__version__} — evaluación periódica y controlada de un único host autorizado.",
    )
    parser.add_argument("--target", required=True, help="Una dirección IP del laboratorio.")
    parser.add_argument("--profile", choices=("web", "linux"), default="web", help="Perfil de reconocimiento.")
    parser.add_argument("--mode", choices=("nmap", "both"), default="both", help="nmap: reconocimiento y NSE; both: además sondeos HTTP de solo lectura.")
    parser.add_argument("--ports", help="Puertos/rango Nmap, por ejemplo 3000 o 22,80,443,3000.")
    parser.add_argument("--top-ports", type=int, default=1000, help="Cantidad de puertos TCP frecuentes para el perfil linux (1-1000).")
    parser.add_argument("--interval", type=int, default=300, help="Segundos entre ciclos; mínimo 60.")
    parser.add_argument("--cycles", type=int, default=1, help="Número de ciclos; 0 significa repetición continua.")
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parent.parent, help="Directorio raíz del proyecto.")
    parser.add_argument("--host-evidence", type=Path, help="JSON local, de solo lectura, exportado por tools/collect_linux_evidence.py en el objetivo Linux.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        target = validate_target(args.target)
    except ValueError as exc:
        print(f"[ERROR] {exc}")
        return 2

    if args.interval < 60:
        print("[ERROR] El intervalo mínimo es 60 segundos.")
        return 2
    if args.cycles < 0:
        print("[ERROR] --cycles debe ser 0 (infinito) o un entero positivo.")
        return 2
    if args.host_evidence and args.profile != "linux":
        print("[ERROR] --host-evidence solo se admite con --profile linux.")
        return 2

    if args.host_evidence:
        try:
            load_host_evidence(args.host_evidence, target)
        except (HostEvidenceError, OSError) as exc:
            print(f"[ERROR] Evidencia interna no válida: {exc}")
            return 2

    root = args.output.expanduser().resolve()
    scans_dir, history_dir, reports_dir = root / "data" / "scans", root / "data" / "history", root / "reports"

    print("=" * 70)
    print(f"LCSA {__version__} — Linux Continuous Security Assessment")
    print(f"Objetivo : {target}")
    print(f"Perfil   : {args.profile}")
    print(f"Modo     : {args.mode}")
    print(f"Alcance  : {'puertos ' + args.ports if args.ports else 'top ' + str(args.top_ports) + ' puertos TCP'}")
    print(f"Ciclos   : {'continuo' if args.cycles == 0 else args.cycles}")
    print("Nota     : reconocimiento controlado; sin explotación ni métodos HTTP de escritura.")
    if args.host_evidence:
        print(f"Evidencia : {args.host_evidence.expanduser().resolve()}")
    print("=" * 70)

    cycle = 0
    try:
        while args.cycles == 0 or cycle < args.cycles:
            cycle += 1
            print(f"\n[+] Ciclo {cycle} — {time.strftime('%Y-%m-%d %H:%M:%S')}")
            snapshot = run_scan(
                target=target,
                profile=args.profile,
                scans_dir=scans_dir,
                history_dir=history_dir,
                ports=args.ports,
                top_ports=args.top_ports,
            )
            snapshot["mode"] = args.mode
            snapshot["scan_scope"] = {"ports": args.ports, "top_ports": None if args.ports else args.top_ports}
            if args.mode == "both":
                snapshot["http_assessment"] = assess_http(snapshot)
            else:
                snapshot["http_assessment"] = {
                    "mode": "nmap",
                    "ports_assessed": [],
                    "notes": ["Sondeos HTTP activos deshabilitados por --mode nmap."],
                }

            if args.profile == "linux":
                snapshot["linux_assessment"] = assess_linux(snapshot)
                if args.host_evidence:
                    evidence = load_host_evidence(args.host_evidence, target)
                    snapshot["host_evidence"] = evidence
                    snapshot["linux_correlation"] = correlate_host_evidence(snapshot, evidence)

            snapshot["findings"] = build_findings(snapshot)
            previous = find_previous_snapshot(history_dir, snapshot)
            snapshot["previous_exists"] = previous is not None
            changes = group_port_changes(compare_snapshots(previous, snapshot))
            save_snapshot(snapshot)
            report_path = generate_report(snapshot, changes, reports_dir)

            open_ports = [p for host in snapshot.get("hosts", []) for p in host.get("ports", []) if p.get("state") == "open"]
            assessed_count = len(snapshot.get("http_assessment", {}).get("ports_assessed", []))
            print(f"[+] Puertos abiertos registrados: {len(open_ports)}")
            print(f"[+] Puertos evaluados por HTTP: {assessed_count}")
            if args.profile == "linux":
                linux_summary = snapshot["linux_assessment"]["summary"]
                print(f"[+] Puertos TCP clasificados: {linux_summary['tcp_ports_observed']}")
                print(f"[+] Servicios de interés observados: {sum(linux_summary['open_service_families'].values())}")
                if "linux_correlation" in snapshot:
                    corr_summary = snapshot["linux_correlation"]["summary"]
                    print(f"[+] Correlaciones con evidencia local: {corr_summary['ports_correlated']}")
                    print(f"[+] Listeners locales filtrados desde el origen: {corr_summary['listening_but_filtered']}")
            print(f"[+] Observaciones registradas: {len(snapshot['findings'])}")
            print(f"[+] Cambios detectados: {len(changes)}")
            print(f"[+] Informe HTML: {report_path}")
            print(f"[+] Historial JSON: {snapshot['files']['snapshot']}")

            if args.cycles != 0 and cycle >= args.cycles:
                break
            print(f"[i] Próximo ciclo en {args.interval} segundos. Ctrl+C para detener.")
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n[i] LCSA detenido por el operador.")
    except (ScanError, HostEvidenceError, OSError, ValueError) as exc:
        print(f"[ERROR] {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
