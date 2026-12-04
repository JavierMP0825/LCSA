# Integración del paquete de experimento 10+10

Extrae este ZIP en la raíz del repositorio `~/LCSA`, conservando la estructura:

```text
MANUAL-EXPERIMENTO-LCSA-10x10.md
CIERRE-ETAPA-LCSA-0.6.0.md
INTEGRAR-PATCH.md
tools/
  experiment_http_probe.py
  experiment_firewalld_gate.py
  analyze_experiment_observations.py
  build_experiment_final_report.py
tests/
  test_experiment_observations.py
```

Los cuatro scripts usan únicamente la biblioteca estándar de Python y no modifican los módulos existentes de reconocimiento o evaluación. `experiment_firewalld_gate.py` modifica exclusivamente reglas runtime de `firewalld` para la IP/puertos indicados; nunca usa `--permanent`. La sonda genera exclusivamente `GET /` de baja frecuencia, sin credenciales, datos ni seguimiento de redirecciones.

## Aplicar y validar

Desde la raíz del repositorio:

```bash
unzip -o LCSA-0.6.0-EXPERIMENTO-10x10-PATCH.zip -d .
python3 -m compileall -q tools tests
python3 -m unittest tests.test_experiment_observations -v
python3 -m unittest discover -s tests -v
git diff --check
```

Revisa el manual completo antes de ejecutar el ensayo: `MANUAL-EXPERIMENTO-LCSA-10x10.md`.

## Qué añade el paquete

- Sonda HTTP(S) GET a intervalos fijos, CSV de resultados y metadatos UTC por fase.
- Helper para definir una fase de control con permiso runtime y otra fase protegida con rechazo runtime de prioridad superior, con limpieza que conserva reglas preexistentes.
- Captura PCAP por fase mediante `tcpdump` y cálculo de hashes SHA-256.
- Análisis de éxito, errores, disponibilidad, códigos HTTP, latencias mediana/p95, EVE por ventana temporal y par IP, y User-Agent HTTP para reconocer la sonda.
- Informe Markdown que combina el `experiment.json`/`report.html` existente con el análisis de la sonda, EVE y PCAP.

## Límites que deben aparecer en el informe

Este diseño mide un control de acceso por IP/puerto aplicado por `firewalld`. `SIN_PROTECCION` significa que no está presente la regla específica de rechazo evaluada; no significa apagar firewalld, SELinux ni Suricata. La protección de la fase B es un rechazo runtime limitado a la IP del cliente y los puertos seleccionados. Suricata sigue actuando como IDS pasivo y no aplica el bloqueo.

Los eventos EVE correlacionados por par IP y tiempo pueden incluir tanto la sonda GET como los reconocimientos LCSA que se ejecutan desde el mismo cliente. El User-Agent ayuda a distinguir solicitudes HTTP de la sonda; no debe atribuirse causalidad individual a todos los eventos. Eventos de capa 2 sin direcciones IP (por ejemplo, ciertas alertas Ethernet/STP) no coinciden con el filtro del par IP y quedan fuera de esos conteos por fase.

La documentación e implementación 0.6.0 que se revisaron indican que el administrador de experimentos existente no integra por sí solo los resultados `data/attacks/*.json`; este paquete añade un análisis complementario, no un motor universal de correlación de ataques/defensas.

## Publicar en GitHub

Después de validar y revisar el diff, agrega solo estos archivos. No agregues `data/`, PCAP, EVE, snapshots, credenciales ni informes de un ensayo real.

```bash
git status --short --branch
git branch --show-current
git remote -v

git add MANUAL-EXPERIMENTO-LCSA-10x10.md CIERRE-ETAPA-LCSA-0.6.0.md INTEGRAR-PATCH.md \
  tools/experiment_http_probe.py \
  tools/experiment_firewalld_gate.py \
  tools/analyze_experiment_observations.py \
  tools/build_experiment_final_report.py \
  tests/test_experiment_observations.py

git diff --cached --check
git diff --cached --stat
git status --short
```

Confirma que `origin` apunte al repositorio esperado y que la rama sea la rama de integración correcta. Después:

```bash
git commit -m "Add reproducible 10+10 minute LCSA experiment workflow"
BRANCH="$(git branch --show-current)"
git push -u origin "$BRANCH"
```

No uses `git push --force`. Para incorporar la rama a `main`, utiliza un Pull Request y revisa el diff y CI antes de fusionar.
