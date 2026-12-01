# LCSA 0.4.0

**Linux Continuous Security Assessment** — evaluación periódica, controlada y documentada de un único host autorizado. Esta entrega amplía la evaluación Linux y permite correlacionar la vista remota de Nmap con evidencia local exportada por el administrador del host.

## Novedades de 0.4.0

- Agrupación en informes de cambios de estado y de identificación de servicio del mismo puerto, manteniendo el detalle subyacente.
- Comparación del inventario local de listeners, estados de servicios systemd y reglas listadas en zonas activas de firewalld cuando se adjuntan dos capturas locales.
- Nuevo `tools/collect_linux_evidence.py`: recolector local de solo lectura para interfaces, sockets en escucha, servicios y datos visibles de firewalld.
- Nuevo argumento `--host-evidence` para asociar un JSON al mismo objetivo IP del escaneo.
- Correlación de puertos Nmap con listeners locales y con servicios/puertos listados en la zona firewalld asociada.
- Incluye estados TCP `closed` en el inventario Linux.
- La búsqueda de snapshots comparables considera también el alcance exacto de puertos para evitar comparar escaneos distintos.

## Requisitos

- Python 3.10 o posterior.
- Nmap instalado y disponible en `PATH`.
- No requiere paquetes Python externos.

## Uso básico

```bash
cd ~/LCSA
python3 lcsa.py --target 192.168.77.20 --profile linux --ports 22,80,443,9090 --mode nmap --output ~/LCSA/alma-baseline
```

Los snapshots y los reportes se guardan bajo el directorio indicado con `--output`. Usa el mismo directorio, objetivo, perfil, modo y alcance para comparar capturas consecutivas.

## Exportar evidencia local desde AlmaLinux

El recolector no modifica configuración. Debe ejecutarse con `sudo` para poder incluir nombres de procesos en la salida `ss`. Desde el equipo atacante/Distrobox, copia el recolector al servidor: 

```bash
scp tools/collect_linux_evidence.py lcsaadmin@192.168.77.20:/home/lcsaadmin/
```

En el servidor AlmaLinux ejecuta: 

```bash
sudo python3 /home/lcsaadmin/collect_linux_evidence.py \
  --target 192.168.77.20 \
  --output /tmp/lcsa-host-evidence.json
```

El archivo se crea con permisos de lectura para poder transferirlo de vuelta. Desde Distrobox: 

```bash
mkdir -p ~/LCSA/alma-baseline/evidence
scp lcsaadmin@192.168.77.20:/tmp/lcsa-host-evidence.json \
  ~/LCSA/alma-baseline/evidence/host-evidence.json
```

## Correlacionar Nmap con evidencia local

```bash
python3 lcsa.py \
  --target 192.168.77.20 \
  --profile linux \
  --ports 22,80,443,8080,9090 \
  --mode nmap \
  --host-evidence ~/LCSA/alma-baseline/evidence/host-evidence.json \
  --output ~/LCSA/alma-baseline
```

La evidencia debe declarar el mismo objetivo IP de `--target`. LCSA rechaza archivos de otro objetivo o de un esquema desconocido. El JSON completo queda embebido en el snapshot para conservar procedencia y poder auditar el análisis.

Para comparar cambios de evidencia local, repite el proceso después de recopilar un segundo archivo y utiliza el mismo `--output`, `--target`, `--profile`, `--mode` y alcance `--ports`. Los snapshots anteriores que no tengan `scan_scope` no se consideran equivalentes a una captura 0.4.0 con alcance explícito.

## Interpretación y límites

- `open`, `closed` y `filtered` describen la respuesta observada desde el origen Nmap; no equivalen a un inventario completo de servicios instalados.
- Un listener local se refiere a un socket observado en el momento de ejecutar el recolector. Las capturas locales y remotas pueden ocurrir en momentos distintos.
- Que una zona firewalld liste un servicio o puerto no prueba el resultado efectivo de todas las reglas. Rich rules, policies, reglas directas y nftables pueden cambiar el resultado.
- Un puerto filtrado con un listener local es evidencia de una diferencia entre la vista local y remota, no prueba aislada de que firewalld sea la única causa.
- La herramienta no determina automáticamente el estado de SELinux, la vigencia de parches, las políticas de cuentas ni la seguridad de autenticación.
- Una observación no confirma por sí misma una vulnerabilidad.

LCSA no explota vulnerabilidades, no intenta evadir defensas, no realiza fuerza bruta y no modifica el objetivo. La única excepción de interacción con el objetivo es la lectura acotada del modo HTTP ya documentado; el recolector local solo consulta información del sistema.

## Pruebas

```bash
python3 -m compileall -q lcsa tests tools
python3 -m unittest discover -s tests -v
```
