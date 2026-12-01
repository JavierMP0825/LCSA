#!/usr/bin/env python3
"""Build a consolidated LCSA experiment report from existing JSON evidence."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lcsa.experiment import ExperimentError, build_experiment, parse_phase_spec, write_experiment


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Consolida snapshots LCSA y evidencia local en un informe de experimento."
    )
    parser.add_argument("--id", required=True, dest="experiment_id", help="ID único, por ejemplo LCSA-FW-001.")
    parser.add_argument("--title", required=True, help="Título descriptivo del experimento.")
    parser.add_argument(
        "--phase", action="append", required=True, metavar="ETIQUETA=RUTA_JSON",
        help="Fase en el orden deseado. Repetir para cada snapshot/evidencia, por ejemplo A=/ruta/a.json.",
    )
    parser.add_argument(
        "--output", type=Path, default=Path.home() / "LCSA" / "experiments",
        help="Directorio base donde se creará una carpeta con el ID del experimento.",
    )
    args = parser.parse_args()

    try:
        specs = [parse_phase_spec(item) for item in args.phase]
        experiment = build_experiment(args.experiment_id, args.title, specs)
        manifest, report = write_experiment(experiment, args.output)
    except ExperimentError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    print("=" * 68)
    print("LCSA — INFORME CONSOLIDADO DE EXPERIMENTO")
    print(f"ID       : {experiment['experiment_id']}")
    print(f"Objetivo : {experiment['target']}")
    print(f"Fases    : {experiment['phase_count']}")
    print(f"Manifiesto JSON: {manifest}")
    print(f"Informe HTML   : {report}")
    print("=" * 68)
    for transition in experiment["transitions"]:
        print(f"[+] {transition['from_phase']} -> {transition['to_phase']}: {transition['changes_count']} cambios")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
