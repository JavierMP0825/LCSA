# LCSA 0.6.0 — Gestión de experimentos

El administrador de experimentos es un componente incluido en el repositorio
LCSA 0.6.0. Convierte varias capturas JSON ya existentes en un experimento
ordenado, con manifiesto JSON y reporte HTML consolidado.

No ejecuta Nmap, no modifica el objetivo, no cambia reglas de firewall y no
modifica los archivos fuente.

## Tipos de fase aceptados

- **Snapshot LCSA:** objeto JSON con `target` y `hosts`.
- **Evidencia local:** JSON del recolector con `schema_version`, `target`,
  `listeners` y `firewalld`.

Todas las fases deben pertenecer a la misma dirección IP. El orden se especifica
explícitamente mediante opciones repetidas `--phase ETIQUETA=RUTA`. Se requieren
al menos dos fases y las etiquetas deben ser únicas.

## Uso

```bash
python3 tools/create_experiment.py --id LCSA-FW-001 \
  --title "Cambio controlado de exposición TCP/8080" \
  --phase A=/ruta/al/snapshot-fase-a.json \
  --phase B=/ruta/al/snapshot-fase-b.json \
  --phase Limpieza=/ruta/a/evidencia-limpieza.json
```

Sustituye las rutas ilustrativas por archivos reales del mismo objetivo. El
orden de `--phase` define el orden temporal presentado en el informe.

La salida predeterminada es:

```text
experiments/<ID>/experiment.json
experiments/<ID>/report.html
```

Puedes utilizar `--output` para seleccionar otro directorio. Si ya existe la
carpeta del experimento, la herramienta no la sobrescribe.

## Qué compara

El informe incluye resumen por fase, cambios entre fases consecutivas, puertos
de Nmap, listeners locales y zonas/servicios/puertos registrados por firewalld.
Las comparaciones mixtas entre snapshots y evidencia local se limitan a los
datos locales comparables disponibles.

Los archivos originales no se modifican. Las capturas pueden haberse tomado
en momentos distintos, por lo que una transición no equivale necesariamente
a una observación simultánea.

## Límite respecto al motor de pruebas controladas

En LCSA 0.6.0, los resultados `data/attacks/*.json` todavía no están integrados
en el administrador de experimentos. Este componente no compara por sí mismo
fases BASELINE, ATTACK, POST_TEST o CLEANUP a partir de resultados del motor.
Esa capacidad requiere una ampliación posterior del formato, validaciones y
pruebas. No se debe inferir éxito de una prueba ofensiva a partir de diferencias
de puertos solamente.
