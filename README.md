# LCSA 0.6.0

**Linux Continuous Security Assessment** — evaluación periódica, controlada y documentada de un único host autorizado. Esta entrega amplía la evaluación Linux y permite correlacionar la vista remota de Nmap con evidencia local exportada por el administrador del host.

## Novedades de 0.4.0

- Agrupación en informes de cambios de estado y de identificación de servicio del mismo puerto, manteniendo el detalle subyacente.
- Comparación del inventario local de listeners, estados de servicios systemd y reglas listadas en zonas activas de firewalld cuando se adjuntan dos capturas locales.
- Nuevo `tools/collect_linux_evidence.py`: recolector local de solo lectura para interfaces, sockets en escucha, servicios y datos visibles de firewalld.
- Nuevo argumento `--host-evidence` para asociar un JSON al mismo objetivo IP del escaneo.
- Correlación de puertos Nmap con listeners locales y con servicios/puertos listados en la zona firewalld asociada.
- Incluye estados TCP `closed` en el inventario Linux.
- La búsqueda de snapshots comparables considera también el alcance exacto de puertos para evitar comparar escaneos distintos.

## Novedades de 0.6.0

- Los snapshots nuevos incluyen `schema_version: 2`. La versión del esquema no
  impide comparar snapshots anteriores: la búsqueda de capturas comparables
  sigue usando objetivo, perfil, modo y alcance.
- El recolector local sube a la versión `1.1.0` y añade lectura de reglas
  nftables e iptables, estado de fail2ban/sshguard, SELinux/AppArmor, directivas
  globales de `sshd_config` y los parámetros `ip_forward` y `tcp_syncookies`.
  Aplica timeouts y un límite de 1 MB por salida de reglas; registra errores y
  estados desconocidos en vez de tratarlos como desactivados. También valida
  que `--target` sea una IP literal.
- En el perfil Linux, TCP/9090 se identifica como interfaz administrativa
  Cockpit solo cuando la evidencia local confirma un listener wildcard. Se
  añade un hallazgo informativo cuando todos los puertos aparecen como
  `filtered` por `no-response` y no se adjunta evidencia local, para advertir
  que el resultado también puede corresponder a un host inalcanzable o apagado.
- Los hallazgos se organizan mediante evaluadores por perfil. Se añaden
  observaciones de configuración SSH basadas en las directivas recogidas, así
  como hallazgos para certificados TLS vencidos o próximos a vencer y para
  versiones negociadas TLS 1.0/1.1. La lectura de `sshd_config` se limita al
  archivo principal y no resuelve `Include` ni la configuración efectiva.
- `--inspect-tls` activa explícitamente un handshake de solo lectura en hasta
  cinco puertos HTTPS detectados. Recoge versión, cipher, huella SHA-256 y
  metadatos del certificado; `openssl` CLI es opcional y solo decodifica esos
  metadatos. No valida la confianza del certificado.
- `--verify-exposure` activa explícitamente, solo con `--profile linux`, la
  lectura de hasta 256 bytes del banner inicial de un máximo de cinco puertos
  SSH abiertos. No negocia el protocolo ni intenta autenticación.
- Ambas comprobaciones están desactivadas por defecto. La CLI valida sus
  requisitos (`--inspect-tls` requiere `--mode both`; `--verify-exposure`
  requiere `--profile linux`), por lo que el flujo habitual no añade esas
  conexiones.
- Se agrega un resumen ejecutivo de hasta cinco observaciones, ordenadas por
  severidad, con diagnóstico, prueba, riesgo y remediación sugerida. Se muestra
  en consola y al inicio del informe HTML; este también presenta los resultados
  TLS y las validaciones SSH cuando se solicitaron.
- Se amplía la cobertura de pruebas para snapshots, recolector, clasificación
  Linux, hallazgos, TLS, banner SSH, validación de CLI e informes. La arquitectura
  y el flujo de 0.6.0 se documentan en `ARCHITECTURE.md`.

## Requisitos

- Python 3.10 o posterior.
- Nmap instalado y disponible en `PATH`.
- No requiere paquetes Python externos.
- `openssl` CLI es opcional; se utiliza para decodificar metadatos de certificados
  cuando se solicita la inspección TLS.

## Uso básico

`--target` debe ser una IP literal autorizada (no un hostname ni CIDR). El
programa no restringe por código el rango a direcciones privadas; verifica que
la IP pertenezca a un host que tienes permiso para evaluar.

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

LCSA no explota vulnerabilidades, no intenta evadir defensas, no realiza fuerza
bruta y no modifica el objetivo. Nmap y los sondeos HTTP realizan reconocimiento
de lectura; las conexiones adicionales de TLS y la lectura del banner SSH
requieren sus banderas explícitas. El recolector local solo consulta información
del sistema.

## Comprobaciones opcionales 0.6.0

Las capacidades nuevas que generan conexiones adicionales están desactivadas por
defecto:

- `--inspect-tls` requiere `--mode both`. Realiza un handshake TLS de solo lectura
  en los puertos HTTPS detectados; no valida la confianza del certificado.
  `openssl` CLI se usa únicamente para decodificar metadatos del certificado.
  Se inspeccionan como máximo cinco puertos HTTPS por ciclo.
- `--verify-exposure` requiere `--profile linux`. Lee como máximo los primeros
  256 bytes del banner de cada puerto SSH abierto detectado; no negocia
  autenticación ni envía credenciales. Se comprueban como máximo cinco puertos
  SSH por ciclo.

El recolector local también puede incluir estado de nftables/iptables, servicios
fail2ban/sshguard, SELinux/AppArmor, directivas globales observadas en el archivo
principal de `sshd_config` y dos parámetros de red del kernel. La lectura de
`sshd_config` no resuelve `Include` ni representa necesariamente la configuración
efectiva.

## Pruebas

```bash
python3 -m compileall -q lcsa tests tools
python3 -m unittest discover -s tests -v
```
