# LCSA 0.5.0 — Gestión de experimentos

Este componente incremental permite convertir varias capturas ya existentes en un
experimento ordenado, con manifiesto JSON y reporte HTML consolidado.

## Tipos de fase aceptados

- Snapshot LCSA: JSON con `target` y `hosts`.
- Evidencia local: JSON del recolector con `schema_version`, `target`, `listeners`
  y `firewalld`.

Todas las fases deben pertenecer a la misma dirección IP. El orden se especifica
explícitamente mediante opciones repetidas `--phase ETIQUETA=RUTA`.

## Reporte

El informe incluye resumen por fase, cambios entre fases consecutivas, puertos de
Nmap, listeners locales y zonas/servicios/puertos registrados por firewalld.
Los archivos originales no se modifican.
