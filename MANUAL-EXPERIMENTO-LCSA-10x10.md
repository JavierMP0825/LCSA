# Manual de experimento LCSA: comparación 10 + 10 minutos

**Versión de referencia:** LCSA 0.6.0  
**Entorno de validación original:** laboratorio aislado `lcsa-lab`, AlmaLinux 10.3, Suricata 8.0.8, Python 3.13 y Nmap 7.95.  
**Objetivo:** comparar el mismo servicio Linux durante aproximadamente 10 minutos sin la regla de protección específica y 10 minutos con esa protección aplicada, conservando telemetría y evidencia durante ambas ventanas.

> Este manual está diseñado para máquinas propias o autorizadas y una red de laboratorio aislada. El tráfico generado es de baja frecuencia y solo realiza `GET /`. No realiza explotación, fuerza bruta, autenticación, cambios de datos ni carga de archivos.

## 1. Qué se compara exactamente

El experimento mide el efecto de una regla de control de acceso de `firewalld` que rechaza conexiones desde la IP del equipo de prueba hacia determinados puertos TCP.

| Fase | Duración | Estado del control evaluado | Resultado que se espera observar |
|---|---:|---|---|
| `SIN_PROTECCION` | 600 s (~10 min) | No existe la regla de rechazo específica; el helper garantiza permiso runtime para el cliente en los puertos medidos | El cliente alcanza el servicio y recibe respuestas HTTP cuando el servicio está disponible |
| `PROTEGIDO` | 600 s (~10 min) | Se conserva el permiso de referencia y se añade una regla runtime de rechazo de prioridad superior para la IP cliente | Las solicitudes desde ese cliente son rechazadas; el listener del servicio debe continuar activo localmente |
| `LIMPIEZA` | 1-2 min | Se retiran las reglas temporales de este experimento | La conectividad vuelve al comportamiento de referencia |

**Definición importante:** “sin protección” significa *sin la regla específica de rechazo que estamos evaluando*. El helper crea o verifica una regla runtime `accept` para la IP de prueba y los puertos medidos; en `PROTEGIDO` añade una regla `reject` con prioridad `-100`, que prevalece sobre ese permiso. No se apagan `firewalld`, SELinux ni Suricata, no se altera SSH ni se cambia la política general de la zona. Este A/B mide el efecto de ese control de acceso concreto, no una condición de servidor completamente desprotegido.

Suricata permanece encendido en las tres fases, en modo IDS pasivo. Suricata observa y registra; en esta prueba el control que rechaza las conexiones lo aplica `firewalld`.

## 2. Diseño experimental

### Variable independiente

Presencia o ausencia de la regla runtime de `firewalld` que rechaza al cliente de laboratorio en los puertos TCP medidos.

### Variables dependientes

- Porcentaje de intentos que obtienen respuesta HTTP.
- Porcentaje de intentos con estado HTTP 2xx.
- Errores de conexión y latencia de las respuestas.
- Estado de los puertos visto desde el equipo de prueba por Nmap.
- Listeners, servicios y reglas firewalld observados localmente en el servidor.
- Eventos `http`, `tls`, `flow` y `alert` de Suricata EVE dentro de cada ventana.
- Paquetes y conversaciones guardados en un PCAP por fase.

### Variables que deben permanecer constantes

Mismo servidor objetivo, cliente de prueba, interfaz de red, puertos, ruta `/`, método GET, User-Agent, cadencia, timeout, versiones de servicio, versión/reglas de Suricata y alcance Nmap. No actualizar paquetes ni modificar el servicio durante las ventanas.

### Cadencia de tráfico

La herramienta `tools/experiment_http_probe.py` ejecuta una ronda cada 15 segundos. En cada ronda envía una petición HTTP y otra HTTPS si ambos puertos están habilitados. En diez minutos se esperan aproximadamente 40 peticiones por protocolo; el informe cuenta las solicitudes realmente completadas. Si solo existe HTTP, desactiva HTTPS con `--https-port 0`.

LCSA realiza además diez ciclos de reconocimiento con un intervalo de 60 segundos durante cada fase. Es una observación periódica de puertos y servicios, no una explotación.

## 3. Topología y requisitos

Se necesitan dos máquinas Linux en una red privada/aislada:

- **Cliente LCSA:** ejecuta el repositorio, Nmap, la sonda y el análisis.
- **Servidor objetivo:** ofrece el servicio HTTP/HTTPS y tiene `firewalld` y Suricata instalados y operativos.

Ejemplo del laboratorio original:

| Variable | Ejemplo |
|---|---|
| Servidor objetivo | `192.168.77.20` |
| Cliente de prueba | `192.168.77.45` |
| Interfaz de captura del servidor | `enp1s0` |
| Zona firewalld | `public` |
| Puertos web | `80,443` |

Para repetirlo con otra máquina, sustituye las IP, interfaz, zona y puertos. No uses IP de Internet, redes domésticas compartidas ni equipos de terceros. La red original `lcsa-lab` era `192.168.77.0/24` y estaba aislada mediante libvirt.

### En el cliente

- Repositorio LCSA 0.6.0 integrado.
- Python 3.10 o posterior; Python 3.13 fue usado en el laboratorio.
- Nmap instalado.
- Acceso SSH/SCP al objetivo para recopilar evidencia.

### En el objetivo

- Servicio HTTP/HTTPS activo y escuchando en los puertos seleccionados.
- `firewalld` activo y una zona asociada a la interfaz del laboratorio.
- Suricata activo y observando la interfaz correcta.
- EVE JSON habilitado en `/var/log/suricata/eve.json`.
- Permisos correctos para que el usuario de Suricata escriba en `/var/log/suricata/`.
- `tcpdump` instalado para las capturas PCAP.

En el servidor usado como referencia, Suricata 8.0.8 escribió `eve.json`, `fast.log` y `stats.log`; la instalación y corrección de permisos se describieron en el procedimiento previo del laboratorio.

## 4. Preparar las variables

En el Distrobox/terminal del cliente, desde la raíz del repositorio:

```bash
cd ~/LCSA

export EXP_ID="LCSA-AB-2026-001"
export TARGET_IP="192.168.77.20"       # servidor que ofrece HTTP/HTTPS
export CLIENT_IP="192.168.77.45"       # IP de la máquina que ejecuta la sonda
export IFACE="enp1s0"                  # interfaz del servidor, no la del cliente
export HTTP_PORT=80                     # puerto HTTP; usa 3000 para Juice Shop
export HTTPS_PORT=443                   # puerto HTTPS; usa 0 si no existe
export PORTS="80,443"                  # puertos TCP protegidos por firewalld
export SCAN_PORTS="22,80,443,3128"     # puertos del reconocimiento LCSA

mkdir -p "data/experiments/$EXP_ID"/{probe,evidence,pcap,scans,analysis}
```

Ajusta `SCAN_PORTS` a los servicios que realmente existen. **No incluyas el puerto de administración SSH (habitualmente 22) en `PORTS`**; puede permanecer en `SCAN_PORTS` para observación, pero nunca debe formar parte del bloqueo del ensayo. Para Juice Shop HTTP en TCP/3000, por ejemplo, modifica en la sesión del cliente:

```bash
export HTTP_PORT=3000
export HTTPS_PORT=0
export PORTS="3000"
export SCAN_PORTS="22,3000"
```

Repite esos mismos valores `HTTP_PORT`, `HTTPS_PORT` y `PORTS` en la sesión SSH del servidor. El filtro PCAP se construye automáticamente desde `PORTS`.

Comprueba la IP del cliente con `ip -br address` y la del servidor con `ip -br address` en cada máquina. `CLIENT_IP` debe ser la dirección que el servidor ve como origen; si hay NAT, usa la dirección traducida observada en el servidor.

## 5. Preparación del servidor

Conéctate al servidor objetivo:

```bash
ssh lcsaadmin@"$TARGET_IP"
```

En la sesión SSH del servidor declara los parámetros para el lado objetivo. Las variables exportadas en el cliente **no se transfieren automáticamente por SSH**:

```bash
export EXP_ID="LCSA-AB-2026-001"
export TARGET_IP="192.168.77.20"
export CLIENT_IP="192.168.77.45"
export IFACE="enp1s0"
export ZONE="public"
export HTTP_PORT=80
export HTTPS_PORT=443
export PORTS="80,443"

PORT_FILTER=$(printf '%s' "$PORTS" | awk -F, '{for (i=1; i<=NF; i++) printf "%sport %s", (i==1 ? "" : " or "), $i}')
FILTER="host ${CLIENT_IP} and tcp and (${PORT_FILTER})"
```

Repite aquí los valores personalizados definidos en el cliente, especialmente `EXP_ID`, `CLIENT_IP`, `IFACE`, `ZONE`, `HTTP_PORT`, `HTTPS_PORT` y `PORTS`.


Comprueba identidad, hora, interfaz, zona, servicio y firewall:

```bash
hostnamectl
ip -br address
ip -br link
ip route

date -u -Ins
sudo firewall-cmd --state
sudo firewall-cmd --get-active-zones
sudo firewall-cmd --get-zone-of-interface "$IFACE"
sudo firewall-cmd --list-all
sudo ss -lntp
sudo systemctl is-active firewalld
sudo systemctl is-active suricata
sudo systemctl is-active httpd
```

Sustituye `IFACE` por la interfaz real. Anota la zona asociada; en el ejemplo es `public`. La comprobación inicial del servicio `httpd` es específica del Apache de referencia; para otra aplicación sustituye `httpd` por su unidad systemd real.

Comprueba el registro EVE y el motor Suricata:

```bash
sudo ls -lahZ /var/log/suricata/
sudo tail -n 3 /var/log/suricata/eve.json
sudo journalctl -u suricata -n 30 --no-pager
```

No continúes si Suricata no está activo o EVE no crece. No borres ni trunques `eve.json` mientras Suricata está escribiendo. Mantén el sensor activo durante las dos ventanas.

### Sincronización horaria

Ejecuta `date -u -Ins` en el cliente y en el servidor. Las horas deben diferir como máximo unos pocos segundos. EVE registra timestamps con zona horaria y el análisis los convierte a UTC; una diferencia de reloj grande perjudica la correlación. No cambies la hora durante una fase.

### Copiar las herramientas auxiliares al objetivo

Desde el cliente:

```bash
scp tools/collect_linux_evidence.py \
    tools/experiment_firewalld_gate.py \
    lcsaadmin@"$TARGET_IP":/tmp/
```

En los comandos siguientes, usa la zona e interfaz que verificaste al inicio. `TARGET_IP` en el servidor identifica al propio host para el recolector; confirma que es una dirección local correcta.

## 6. Fase 1: SIN_PROTECCION (600 segundos)

### 6.1 Crear permiso temporal limitado al cliente

En el servidor, desde SSH:

```bash
sudo python3 /tmp/experiment_firewalld_gate.py \
  --action allow \
  --client-ip "$CLIENT_IP" \
  --zone "$ZONE" \
  --ports "$PORTS" \
  --state-file "/var/tmp/${EXP_ID}-firewalld-state.json"
```

Este helper añade reglas runtime (`--add-rich-rule`), solo para la IP y los puertos indicados. No modifica configuración permanente. Si ya existe una regla equivalente, la comprueba sin duplicarla. Usa exactamente el mismo `--state-file` en `allow`, `protect` y `cleanup`; el registro evita retirar reglas que ya existían antes del ensayo.

Verifica la regla y guarda el estado:

```bash
sudo firewall-cmd --zone="$ZONE" --list-rich-rules
IFS=, read -r -a PORT_ARRAY <<< "$PORTS"
for port in "${PORT_ARRAY[@]}"; do
  rule="rule family=\"ipv4\" source address=\"${CLIENT_IP}\" port port=\"${port}\" protocol=\"tcp\" accept"
  sudo firewall-cmd --zone="$ZONE" --query-rich-rule="$rule"
done
```

### 6.2 Recopilar evidencia local y tomar snapshot LCSA de la fase

En el servidor:

```bash
sudo python3 /tmp/collect_linux_evidence.py \
  --target "$TARGET_IP" \
  --output /tmp/evidence-SIN_PROTECCION.json
sudo chown lcsaadmin:lcsaadmin /tmp/evidence-SIN_PROTECCION.json
```

En el cliente:

```bash
scp lcsaadmin@"$TARGET_IP":/tmp/evidence-SIN_PROTECCION.json \
  "data/experiments/$EXP_ID/evidence/SIN_PROTECCION.json"

python3 lcsa.py \
  --target "$TARGET_IP" \
  --profile linux \
  --mode both \
  --ports "$SCAN_PORTS" \
  --host-evidence "data/experiments/$EXP_ID/evidence/SIN_PROTECCION.json" \
  --inspect-tls \
  --output "data/experiments/$EXP_ID/scans/SIN_PROTECCION"
```

`--inspect-tls` es opcional; requiere `--mode both`. El resultado proporciona una observación del servicio/certificado, pero no valida confianza de CA ni hostname.

### 6.3 Iniciar captura PCAP durante 10 minutos

En el servidor, en una terminal que permanecerá ocupada durante la captura:

```bash
FILTER="host ${CLIENT_IP} and tcp and (${PORT_FILTER})"
sudo timeout --preserve-status --signal=INT 600 tcpdump \
  -i "$IFACE" -nn -s0 -U \
  -w "/tmp/${EXP_ID}-SIN_PROTECCION.pcap" \
  "$FILTER"
```

Ajusta interfaz, IP y filtro de puertos si corresponde. Esta captura se limita a la máquina cliente y los puertos evaluados; Suricata mantiene su observación de la interfaz según su propia configuración.

### 6.4 Ejecutar la sonda de baja frecuencia (600 segundos)

En el cliente, en otra terminal:

```bash
python3 tools/experiment_http_probe.py \
  --target "$TARGET_IP" \
  --client-ip "$CLIENT_IP" \
  --phase SIN_PROTECCION \
  --duration-seconds 600 \
  --interval-seconds 15 \
  --timeout-seconds 4 \
  --http-port "$HTTP_PORT" \
  --https-port "$HTTPS_PORT" \
  --output "data/experiments/$EXP_ID/probe/SIN_PROTECCION.csv"
```

Para Juice Shop en TCP/3000, asegúrate de que en las sesiones del cliente y del servidor hayas definido `HTTP_PORT=3000`, `HTTPS_PORT=0` y `PORTS="3000"` como en la sección 4.

La sonda guarda un CSV y un archivo `.meta.json` con inicio/fin UTC. No sigue redirecciones, no manda credenciales ni cuerpos y no guarda el cuerpo recibido. Para HTTPS desactiva la comprobación de certificado exclusivamente para permitir el certificado autofirmado del laboratorio; por eso no debe usarse como prueba de identidad TLS.

### 6.5 Ejecutar observación LCSA periódica en paralelo

En una tercera terminal del cliente, mientras corre la sonda:

```bash
python3 lcsa.py \
  --target "$TARGET_IP" \
  --profile linux \
  --mode both \
  --ports "$SCAN_PORTS" \
  --interval 60 \
  --cycles 10 \
  --output "data/experiments/$EXP_ID/scans/telemetria-SIN_PROTECCION"
```

Este proceso genera snapshots/reports periódicos aproximadamente durante la ventana. No adjuntamos `--host-evidence` en cada ciclo porque la evidencia local copiada al inicio quedaría obsoleta; los snapshots de transición se toman por separado.

Espera a que terminen los 600 s de la sonda y tcpdump. No cambies el servicio, las reglas base, Suricata ni el alcance en mitad de la fase.

### 6.6 Guardar el PCAP

Al terminar tcpdump, en el servidor:

```bash
sudo chown lcsaadmin:lcsaadmin "/tmp/${EXP_ID}-SIN_PROTECCION.pcap"
ls -lh "/tmp/${EXP_ID}-SIN_PROTECCION.pcap"
sha256sum "/tmp/${EXP_ID}-SIN_PROTECCION.pcap"
```

En el cliente:

```bash
scp lcsaadmin@"$TARGET_IP":/tmp/"${EXP_ID}-SIN_PROTECCION.pcap" \
  "data/experiments/$EXP_ID/pcap/SIN_PROTECCION.pcap"
```

## 7. Transición controlada a PROTEGIDO

No detengas Suricata ni el servicio web. Cambia únicamente la regla de `firewalld` que afecta al cliente de prueba.

En el servidor:

```bash
sudo python3 /tmp/experiment_firewalld_gate.py \
  --action protect \
  --client-ip "$CLIENT_IP" \
  --zone "$ZONE" \
  --ports "$PORTS" \
  --state-file "/var/tmp/${EXP_ID}-firewalld-state.json"
```

Verifica reglas y estado local:

```bash
sudo firewall-cmd --zone="$ZONE" --list-rich-rules
sudo ss -lntp
sudo systemctl is-active httpd
sudo systemctl is-active suricata
```

El bloqueo tiene prioridad negativa (`-100`), por lo que precede a reglas normales de zona. Es una regla runtime, no permanente. `firewalld` documenta que los valores de prioridad menores tienen mayor precedencia y que las prioridades negativas se procesan antes que las primitivas habituales de la zona. Véase la documentación oficial citada al final.

Recopila evidencia y snapshot de transición en el servidor:

```bash
sudo python3 /tmp/collect_linux_evidence.py \
  --target "$TARGET_IP" \
  --output /tmp/evidence-PROTEGIDO.json
sudo chown lcsaadmin:lcsaadmin /tmp/evidence-PROTEGIDO.json
```

En el cliente:

```bash
scp lcsaadmin@"$TARGET_IP":/tmp/evidence-PROTEGIDO.json \
  "data/experiments/$EXP_ID/evidence/PROTEGIDO.json"

python3 lcsa.py \
  --target "$TARGET_IP" \
  --profile linux \
  --mode both \
  --ports "$SCAN_PORTS" \
  --host-evidence "data/experiments/$EXP_ID/evidence/PROTEGIDO.json" \
  --inspect-tls \
  --output "data/experiments/$EXP_ID/scans/PROTEGIDO"
```

## 8. Fase 2: PROTEGIDO (600 segundos)

Repite exactamente la captura, sonda y observación LCSA con los mismos argumentos, cambiando solamente la etiqueta y las rutas `SIN_PROTECCION` por `PROTEGIDO`.

En el servidor:

```bash
FILTER="host ${CLIENT_IP} and tcp and (${PORT_FILTER})"
sudo timeout --preserve-status --signal=INT 600 tcpdump \
  -i "$IFACE" -nn -s0 -U \
  -w "/tmp/${EXP_ID}-PROTEGIDO.pcap" \
  "$FILTER"
```

En el cliente, sonda:

```bash
python3 tools/experiment_http_probe.py \
  --target "$TARGET_IP" \
  --client-ip "$CLIENT_IP" \
  --phase PROTEGIDO \
  --duration-seconds 600 \
  --interval-seconds 15 \
  --timeout-seconds 4 \
  --http-port "$HTTP_PORT" \
  --https-port "$HTTPS_PORT" \
  --output "data/experiments/$EXP_ID/probe/PROTEGIDO.csv"
```

En otra terminal del cliente, LCSA periódico:

```bash
python3 lcsa.py \
  --target "$TARGET_IP" \
  --profile linux \
  --mode both \
  --ports "$SCAN_PORTS" \
  --interval 60 \
  --cycles 10 \
  --output "data/experiments/$EXP_ID/scans/telemetria-PROTEGIDO"
```

Al terminar, guarda el PCAP:

```bash
# En el servidor
sudo chown lcsaadmin:lcsaadmin "/tmp/${EXP_ID}-PROTEGIDO.pcap"
sha256sum "/tmp/${EXP_ID}-PROTEGIDO.pcap"

# En el cliente
scp lcsaadmin@"$TARGET_IP":/tmp/"${EXP_ID}-PROTEGIDO.pcap" \
  "data/experiments/$EXP_ID/pcap/PROTEGIDO.pcap"
```

Durante esta fase es esperable que las conexiones desde el cliente sean rechazadas. Eso no significa que el servicio haya dejado de funcionar: confirma los listeners localmente en el servidor y prueba el servicio por loopback (la prueba no atraviesa el firewall de entrada):

```bash
curl -sS -o /dev/null -w 'HTTP local %{http_code}\n' \
  "http://127.0.0.1:${HTTP_PORT}/"
if [ "$HTTPS_PORT" -ne 0 ]; then
  curl -k -sS -o /dev/null -w 'HTTPS local %{http_code}\n' \
    "https://127.0.0.1:${HTTPS_PORT}/"
fi
```

El listener local y esta comprobación son la evidencia para distinguir bloqueo de red de una aplicación detenida. Repite la comprobación local cerca del final de los 600 segundos.

## 9. Limpieza y comprobación de recuperación

En el servidor, retira las reglas temporales de bloqueo y permiso del experimento:

```bash
sudo python3 /tmp/experiment_firewalld_gate.py \
  --action cleanup \
  --client-ip "$CLIENT_IP" \
  --zone "$ZONE" \
  --ports "$PORTS" \
  --state-file "/var/tmp/${EXP_ID}-firewalld-state.json"

sudo firewall-cmd --zone="$ZONE" --list-rich-rules
sudo ss -lntp
sudo systemctl is-active firewalld suricata
```

`cleanup` elimina las dos reglas exactas creadas por este helper. No borra las demás reglas del servidor. Verifica conectividad desde el cliente:

```bash
curl -sS -o /dev/null -w 'HTTP %{http_code}\n' "http://$TARGET_IP/"
curl -k -sS -o /dev/null -w 'HTTPS %{http_code}\n' "https://$TARGET_IP/"
```

Si el servidor no tiene HTTPS, omite ese comando. Si los servicios estaban operativos antes, los códigos esperados son los mismos que en la fase inicial (en el ejemplo, 200).

Recopila evidencia de `LIMPIEZA` y ejecuta un snapshot LCSA con `--host-evidence`, siguiendo el procedimiento de la sección 6.2 y usando las rutas `LIMPIEZA`.

## 10. Obtener EVE y completar el conjunto de evidencia

Después de terminar ambas fases, copia el EVE continuo sin truncarlo:

En el servidor:

```bash
sudo cp /var/log/suricata/eve.json /tmp/"${EXP_ID}-eve.json"
sudo chown lcsaadmin:lcsaadmin /tmp/"${EXP_ID}-eve.json"
sha256sum /tmp/"${EXP_ID}-eve.json"
```

En el cliente:

```bash
scp lcsaadmin@"$TARGET_IP":/tmp/"${EXP_ID}-eve.json" \
  "data/experiments/$EXP_ID/eve.json"
```

Conserva estos archivos juntos:

```text
data/experiments/ID/
├── evidence/
│   ├── SIN_PROTECCION.json
│   ├── PROTEGIDO.json
│   └── LIMPIEZA.json
├── probe/
│   ├── SIN_PROTECCION.csv
│   ├── SIN_PROTECCION.csv.meta.json
│   ├── PROTEGIDO.csv
│   └── PROTEGIDO.csv.meta.json
├── pcap/
│   ├── SIN_PROTECCION.pcap
│   └── PROTEGIDO.pcap
├── eve.json
├── scans/
└── analysis/
```

No agregues PCAP, EVE ni resultados reales del laboratorio a GitHub salvo que exista una razón explícita y se haya revisado que no incluyen datos privados. El directorio `data/` debe mantenerse fuera del commit. El EVE copiado puede incluir datos de red de otras actividades del host; en el reporte comparte solo los extractos/minimizaciones necesarios.

## 11. Análisis automático de cambios

### 11.1 Comparar snapshots y evidencia local de LCSA

Localiza los snapshots que se generaron con `--host-evidence` en las tres transiciones. Los nombres incluyen timestamp. Por ejemplo:

```bash
find "data/experiments/$EXP_ID/scans" -path '*/data/history/snapshot_*.json' -type f -print
```

Asigna las rutas reales:

```bash
export SNAP_A="RUTA_REAL_SNAPSHOT_SIN_PROTECCION.json"
export SNAP_B="RUTA_REAL_SNAPSHOT_PROTEGIDO.json"
export SNAP_C="RUTA_REAL_SNAPSHOT_LIMPIEZA.json"
```

Genera el informe por fases existente en LCSA:

```bash
python3 tools/create_experiment.py \
  --id "$EXP_ID" \
  --title "Comparación HTTP(S): 10 min sin regla y 10 min con regla firewalld" \
  --phase SIN_PROTECCION="$SNAP_A" \
  --phase PROTEGIDO="$SNAP_B" \
  --phase LIMPIEZA="$SNAP_C" \
  --output "data/experiments/reports"
```

Esto crea `experiment.json` y `report.html`. La herramienta existente compara puertos/servicios observados por Nmap y evidencia local adjunta: listeners, servicios y configuración observada de firewalld. No debe interpretarse una regla listada como prueba suficiente de bloqueo efectivo; se contrasta con sonda y PCAP.

### 11.2 Analizar las métricas de la sonda, Suricata EVE y PCAP

```bash
python3 tools/analyze_experiment_observations.py \
  --phase SIN_PROTECCION="data/experiments/$EXP_ID/probe/SIN_PROTECCION.csv" \
  --phase PROTEGIDO="data/experiments/$EXP_ID/probe/PROTEGIDO.csv" \
  --eve-json "data/experiments/$EXP_ID/eve.json" \
  --pcap SIN_PROTECCION="data/experiments/$EXP_ID/pcap/SIN_PROTECCION.pcap" \
  --pcap PROTEGIDO="data/experiments/$EXP_ID/pcap/PROTEGIDO.pcap" \
  --output-dir "data/experiments/$EXP_ID/analysis"
```

El analizador genera:

- `analysis.json`: datos estructurados para reproducir el análisis.
- `analysis.md`: resumen legible.

Calcula intentos, respuestas, errores de conexión, alcanzabilidad, estados HTTP 2xx, mediana y p95 de latencia. Correlaciona registros EVE por ventana temporal UTC e IP del servidor/cliente usando los metadatos `.csv.meta.json`. Los conteos incluyen todo evento EVE entre ese par IP durante la ventana, no solo la sonda: también pueden incluir los escaneos periódicos LCSA ejecutados desde el mismo cliente. La sonda es distinguible por su User-Agent `LCSA-10x10-Lab-Probe/1.0`, pero el analizador no atribuye causalidad a cada evento. Calcula SHA-256 y tamaño de cada PCAP.

### 11.3 Crear un informe final combinado

```bash
python3 tools/build_experiment_final_report.py \
  --experiment-json "data/experiments/reports/$EXP_ID/experiment.json" \
  --analysis-json "data/experiments/$EXP_ID/analysis/analysis.json" \
  --output "data/experiments/$EXP_ID/INFORME_FINAL.md"
```

El resultado combina:

1. Diferencias de puertos y servicios Nmap.
2. Cambios en listeners locales y firewalld.
3. Métricas de disponibilidad/latencia durante las dos ventanas.
4. Eventos y alertas EVE correlacionadas en el tiempo.
5. Hashes PCAP para validar la integridad de las capturas.
6. Interpretación y limitaciones para las conclusiones.

## 12. Cómo interpretar los resultados

### Resultado compatible con protección efectiva

Se puede concluir que la regla funcionó para el caso medido si se reúnen todas estas evidencias:

- En `SIN_PROTECCION`, la sonda obtiene respuestas HTTP, idealmente 2xx, desde la IP cliente.
- En `PROTEGIDO`, las solicitudes del mismo cliente son rechazadas o dejan de completar la conexión.
- La regla exacta está presente durante `PROTEGIDO` y ausente después de `LIMPIEZA`.
- El listener del servicio continúa activo localmente durante `PROTEGIDO`.
- Los PCAP y los timestamps de EVE coinciden con sus ventanas; los eventos de la fase protegida muestran intentos de conexión, aunque no necesariamente eventos HTTP de capa de aplicación.
- Tras `LIMPIEZA`, la conectividad regresa al comportamiento inicial.

### Resultados que no deben confundirse

- `filtered` en Nmap significa que el escáner no obtuvo una respuesta suficiente para clasificar el puerto; no revela por sí solo qué regla bloqueó.
- Un error HTTP desde el cliente puede deberse a una regla, servicio caído, ruta de red o reloj/timeout; comprueba listener, firewalld y PCAP.
- Un evento EVE `alert` es una coincidencia de regla; no es automáticamente un ataque confirmado.
- `action: allowed` en una alerta de Suricata pasiva no significa que firewalld permitió la conexión ni que Suricata la bloqueó. Son controles distintos.
- Una conexión TLS completada no demuestra que el certificado sea confiable si la validación está deshabilitada.
- La comparación no mide DDoS, resistencia a grandes volúmenes, ni detección de todos los ataques.

### Indicadores mínimos para la discusión del reporte

| Indicador | SIN_PROTECCION | PROTEGIDO | Cambio | Interpretación |
|---|---:|---:|---:|---|
| Intentos realizados | CSV | CSV | diferencia | Confirma que ambas ventanas tuvieron exposición experimental comparable |
| Alcanzabilidad (%) | CSV | CSV | puntos porcentuales | Efecto sobre la conectividad desde el cliente |
| HTTP 2xx (%) | CSV | CSV | puntos porcentuales | Efecto sobre el acceso funcional a la aplicación |
| Latencia mediana/p95 | CSV | CSV | ms | Solo comparar cuando hubo respuestas suficientes |
| Puertos open/filtered/closed | Snapshot | Snapshot | estados | Visión de red desde el cliente |
| Listeners locales | Evidencia | Evidencia | añadidos/eliminados | Distingue filtrado de servicio detenido |
| EVE HTTP/TLS/flow/alert | EVE | EVE | conteos | Observación del sensor durante cada fase |
| PCAP SHA-256 | PCAP | PCAP | integridad | Permite reproducir inspección en Wireshark/tshark |

No inventes datos cuando un contador no esté disponible. Escribe `N/D` y explica por qué.

## 13. Validar las herramientas del paquete

Desde la raíz del repositorio:

```bash
python3 -m compileall -q tools tests
python3 -m unittest tests.test_experiment_observations -v
python3 -m unittest discover -s tests -v
```

La cifra de pruebas es la que devuelva tu checkout actual; no copies una cifra antigua de documentación.

## 14. Publicar en GitHub

Después de aplicar el ZIP de este paquete en la raíz de `~/LCSA`:

```bash
cd ~/LCSA

git branch --show-current
git remote -v
git status --short --branch

python3 -m compileall -q tools tests
python3 -m unittest discover -s tests -v
git diff --check
```

Revisa que el remoto sea `origin` y apunte al repositorio correcto. Revisa los archivos que se van a versionar; **no agregues `data/`, PCAP, EVE, snapshots, contraseñas, claves ni resultados locales**.

```bash
git add MANUAL-EXPERIMENTO-LCSA-10x10.md \
  tools/experiment_http_probe.py \
  tools/experiment_firewalld_gate.py \
  tools/analyze_experiment_observations.py \
  tools/build_experiment_final_report.py \
  tests/test_experiment_observations.py

git diff --cached --check
git diff --cached --stat
git status --short
```

Si todo es correcto:

```bash
git commit -m "Add reproducible 10+10 minute LCSA experiment workflow"
git push -u origin integration/0.6.0
```

Esto actualiza la rama de integración. Para incorporar el cambio a `main`, abre un Pull Request y revisa el diff y CI antes de fusionar. No hagas `push --force`.

## 15. Alcance real y trabajo que permanece pendiente

Este paquete deja reproducible un experimento A/B de control de acceso por IP/puerto, con telemetría periódica, PCAP, EVE, snapshots, correlación temporal básica y un informe final combinado.

No convierte automáticamente el motor de módulos de observación `lcsa/attack/` en un motor de explotación, ni convierte Suricata en IPS. Los resultados `data/attacks/*.json` tampoco se integran automáticamente en el administrador de experimentos 0.6.0 existente. Para un proyecto que prometa evaluar ataques y eficacia defensiva más allá de este ensayo concreto, todavía habría que desarrollar y probar una capa de correlación común entre módulos LCSA, EVE, PCAP, logs del firewall y resultados de las pruebas, conservando autorización y límites por objetivo.

El experimento de este manual sí permite documentar con evidencia cuándo un control de firewalld reduce la alcanzabilidad desde un cliente concreto y si el servicio sigue escuchando localmente.

## 16. Referencias técnicas

- Documentación oficial de firewalld, lenguaje de reglas enriquecidas, estructura de regla y precedencia de prioridades: <https://firewalld.org/documentation/man-pages/firewalld.richlanguage.html>
- Red Hat Enterprise Linux 10, priorización de rich rules: <https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/configuring_firewalls_and_packet_filters/using-and-configuring-firewalld>
- Documentación Suricata 8, formato EVE JSON y campos `flow_id`, `alert`, `http`, `tls` y `flow`: <https://docs.suricata.io/en/suricata-8.0.0/output/eve/eve-json-format.html>
