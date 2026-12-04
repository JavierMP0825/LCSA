#!/usr/bin/env python3
"""Ejecuta un módulo incorporado de LCSA dentro de un alcance autorizado."""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lcsa.attack.builtins import register_builtin_modules
from lcsa.attack.engine import AttackEngine
from lcsa.attack.models import AttackRequest
from lcsa.attack.registry import AttackRegistry
from lcsa.attack.scope import ScopeError, load_scope


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Ejecuta un módulo incorporado de LCSA dentro de un alcance JSON autorizado."
    )
    parser.add_argument("--scope", type=Path, required=True, help="Archivo JSON de alcance autorizado.")
    parser.add_argument("--target", required=True, help="IP literal incluida en el alcance.")
    parser.add_argument("--port", type=int, required=True, help="Puerto TCP incluido en el alcance.")
    parser.add_argument("--module", required=True, dest="module_id", help="Identificador de un módulo incorporado.")
    parser.add_argument("--output", type=Path, default=ROOT / "data" / "attacks", help="Directorio para resultados JSON.")
    args = parser.parse_args()

    try:
        scope = load_scope(args.scope)
        registry = AttackRegistry()
        register_builtin_modules(registry)
        engine = AttackEngine(scope, registry)
        result = engine.execute(
            AttackRequest(target=args.target, port=args.port, module_id=args.module_id)
        )

        output_dir = args.output.expanduser().resolve()
        output_dir.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
        output_path = output_dir / f"attack_{timestamp}_{result.execution_id[:8]}.json"

        payload = asdict(result)
        payload["status"] = result.status.value
        temporary_path = output_path.with_suffix(".json.tmp")
        temporary_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        temporary_path.replace(output_path)

    except (ScopeError, OSError, ValueError) as exc:
        print(f"[ERROR] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    print("=" * 68)
    print("LCSA — EJECUCIÓN DE MÓDULO CONTROLADO")
    print(f"Objetivo : {result.target}:{result.port}")
    print(f"Módulo   : {result.module_id}")
    print(f"Estado   : {result.status.value}")
    print(f"Verificado: {result.verified}")
    print(f"Solicitudes: {result.requests_made}")
    print(f"Resumen  : {result.summary}")
    if result.error:
        print(f"Error    : {result.error}")
    print(f"Resultado: {output_path}")
    print("=" * 68)

    if result.status.value == "completed":
        return 0
    if result.status.value == "rejected":
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
