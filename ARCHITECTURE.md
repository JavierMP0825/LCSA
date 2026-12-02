# LCSA: arquitectura y funcionamiento

## Propósito

LCSA 0.6.0 (Linux Continuous Security Assessment) observa y compara la exposición
de una única dirección IP autorizada. Combina resultados de Nmap con sondeos
HTTP acotados y, opcionalmente, con evidencia de solo lectura recopilada
localmente en el host. Guarda snapshots JSON versionados y genera informes HTML.

LCSA no explota vulnerabilidades ni modifica la configuración del objetivo.
Una observación no confirma por sí sola una vulnerabilidad.

## Flujo general

```mermaid
flowchart TD
    OP["Operador"] --> ENTRY["lcsa.py"]
    ENTRY --> CLI["lcsa/cli.py<br/>argumentos, validación y ciclos"]
    CLI --> SCAN["lcsa/scanner.py<br/>ejecutar Nmap"]
    SCAN --> PARSE["lcsa/parser.py<br/>interpretar XML"]
    PARSE --> SNAP["Snapshot base<br/>schema_version = 2"]

    SNAP --> MODE{"--mode"}
    MODE -->|"both"| HTTP["lcsa/http_assessment.py<br/>HEAD, OPTIONS y GET /"]
    MODE -->|"nmap"| SKIP["No hay sondeos HTTP adicionales"]
    HTTP --> TLS_OPT{"--inspect-tls?"}
    TLS_OPT -->|"Sí, HTTPS"| TLS["Handshake TLS y metadatos<br/>solo con bandera explícita"]
    TLS_OPT -->|"No"| PROFILE{"--profile"}
    TLS --> PROFILE
    SKIP --> PROFILE

    PROFILE -->|"linux"| LINUX["lcsa/linux_assessment.py<br/>clasificar puertos TCP"]
    PROFILE -->|"web"| FIND
    LINUX --> HAS_EVIDENCE{"¿--host-evidence?"}
    HAS_EVIDENCE -->|"Sí"| LOAD["lcsa/host_evidence.py<br/>validar JSON y objetivo"]
    LOAD --> CORR["lcsa/correlation.py<br/>Nmap vs. evidencia local"]
    HAS_EVIDENCE -->|"No"| VERIFY{"--verify-exposure?"}
    CORR --> VERIFY
    VERIFY -->|"Sí"| SSH["lcsa/safe_validation.py<br/>leer solo el banner SSH"]
    VERIFY -->|"No"| FIND
    SSH --> FIND

    FIND --> PREVIOUS["Buscar snapshot comparable"]
    PREVIOUS --> COMPARE["lcsa/compare.py<br/>detectar y agrupar cambios"]
    COMPARE --> SAVE["Guardar snapshot completo"]
    SAVE --> REPORT["lcsa/report.py<br/>informe HTML e index.html"]

    subgraph LOCAL["Recopilación opcional en el host"]
        COLLECT["tools/collect_linux_evidence.py<br/>interfaces, sockets, servicios y firewalld"]
        JSON["JSON de evidencia local"]
        COLLECT --> JSON
    end
    JSON -. "se adjunta al escaneo Linux" .-> LOAD

    subgraph EXP["Experimentos offline, independientes del escaneo"]
        INPUTS["Snapshots y/o JSON de evidencia<br/>ordenados como fases"]
        TOOL["tools/create_experiment.py"]
        EXPERIMENT["lcsa/experiment.py<br/>validar fases y comparar transiciones"]
        OUTPUTS["experiment.json + report.html"]
        INPUTS --> TOOL --> EXPERIMENT --> OUTPUTS
    end
```

## Componentes

| Archivo | Responsabilidad |
| --- | --- |
| `lcsa.py` | Punto de entrada; delega en `lcsa.cli.main`. |
| `lcsa/cli.py` | Define opciones, valida parámetros y coordina cada ciclo de evaluación. |
| `lcsa/scanner.py` | Valida el objetivo, construye y ejecuta el comando Nmap y prepara el snapshot con `schema_version = 2`. |
| `lcsa/parser.py` | Convierte XML de Nmap en datos estructurados de hosts, puertos y servicios. |
| `lcsa/http_assessment.py` | Sondeos HTTP acotados; inspección TLS opcional limitada a cinco puertos por ciclo. |
| `lcsa/linux_assessment.py` | Clasifica puertos TCP; solo reclasifica 9090 como interfaz administrativa si evidencia local confirma un listener wildcard. |
| `lcsa/host_evidence.py` | Carga evidencia local, valida su esquema y exige que corresponda a la IP objetivo. |
| `lcsa/correlation.py` | Compara puertos Nmap con listeners y datos visibles de firewalld. |
| `lcsa/safe_validation.py` | Con `--verify-exposure`, lee una sola vez hasta 256 bytes del banner inicial SSH; no negocia ni autentica. |
| `lcsa/findings.py` | Construye observaciones a partir de las evaluaciones. |
| `lcsa/risk.py` | Normaliza niveles y cuenta observaciones por severidad. |
| `lcsa/compare.py` | Encuentra snapshots comparables, calcula diferencias y agrupa cambios para el informe. |
| `lcsa/report.py` | Genera el informe HTML de cada ciclo y actualiza `index.html`. |
| `tools/collect_linux_evidence.py` | Recolector local de solo lectura, con timeout para comandos añadidos y límite de salida de reglas de 1 MB por backend. |
| `tools/create_experiment.py` | CLI para consolidar archivos existentes en un experimento por fases. |
| `lcsa/experiment.py` | Valida fases, compara transiciones y genera manifiesto e informe de experimento. |

## Flujo de evaluación paso a paso

1. `lcsa.py` inicia `lcsa.cli.main`.
2. La CLI requiere una única IP literal; valida perfil, modo, intervalo,
   ciclos y compatibilidad de opciones. No impone que la IP sea privada.
3. `scanner.py` ejecuta Nmap y `parser.py` interpreta su XML. El perfil `web`
   también solicita a Nmap scripts NSE de título, cabeceras y métodos HTTP.
4. Si `--mode both`, se realizan sondeos HTTP adicionales con `HEAD`,
   `OPTIONS` y `GET /`. No se siguen redirecciones; el cuerpo de GET se lee
   hasta un máximo pequeño y no se conserva. La inspección TLS es independiente
   y solo se ejecuta cuando se pasa `--inspect-tls`.
5. Si el perfil es `linux`, se carga primero la evidencia local opcional y
   después se clasifican los puertos TCP observados. Una escucha wildcard en
   9090 solo se identifica con evidencia local compatible.
6. Si se pasa `--verify-exposure`, se lee el banner inicial de los puertos SSH
   abiertos identificados. No se envían credenciales ni se intenta autenticar.
7. Se generan observaciones, se busca el snapshot comparable más reciente y
   se calculan los cambios.
8. El snapshot final se persiste y se genera el resumen ejecutivo y el informe HTML.
9. Si se configuraron más ciclos, la CLI espera el intervalo antes de repetir.

### Perfiles, modos y opciones principales

- `--target`: obligatorio; una dirección IP, no hostname ni CIDR.
- `--profile web|linux`: perfil de evaluación; el predeterminado es `web`.
- `--mode nmap|both`: el predeterminado es `both`. `nmap` desactiva los
  sondeos HTTP adicionales, pero no los scripts NSE del perfil `web`.
- `--ports`: alcance explícito de puertos Nmap; si se omite, se usa `--top-ports`.
- `--top-ports`: puertos TCP frecuentes a examinar; predeterminado `1000`,
  rango permitido de `1` a `1000`.
- `--interval`: segundos entre ciclos; predeterminado `300`, mínimo `60`.
- `--cycles`: número de ciclos; predeterminado `1`; `0` significa repetir
  continuamente hasta la interrupción del operador.
- `--output`: raíz de salida; por defecto, directorio raíz del proyecto.
- `--host-evidence`: JSON local opcional; solo se admite con `--profile linux`.
- `--inspect-tls`: realiza un handshake TLS de solo lectura en puertos HTTPS
  detectados; requiere `--mode both`, está desactivado por defecto y comprueba
  como máximo cinco puertos por ciclo.
- `--verify-exposure`: lee el banner SSH inicial de servicios abiertos
  detectados; requiere `--profile linux`, está desactivado por defecto y
  comprueba como máximo cinco puertos por ciclo.

## Evidencia local y correlación

`tools/collect_linux_evidence.py` se ejecuta en el host autorizado y escribe
un JSON con versión de esquema, IP, interfaces, listeners, estado de servicios
systemd y datos consultables de firewalld, nftables/iptables, fail2ban/sshguard,
SELinux/AppArmor, directivas globales del archivo principal de sshd_config y
parámetros de red del kernel. Requiere privilegios de root para
recopilar información completa de sockets y procesos. El JSON se transfiere
después al equipo que ejecuta LCSA y se pasa con `--host-evidence`.

Las reglas nftables/iptables se omiten si el comando falla o la salida excede
el límite de 1 MB del recolector. Los errores se registran; los valores
desconocidos no se convierten en estados desactivados. La lectura de
`sshd_config` no procesa `Include` y no representa necesariamente la
configuración efectiva.

La correlación distingue, entre otras relaciones, puertos abiertos con listener,
filtrados pese a tener listener, y abiertos sin listener coincidente. La
configuración listada por firewalld es evidencia de configuración, no un
cálculo del resultado efectivo de todas las reglas.

## Experimentos por fases

El flujo de experimentos es independiente del escaneo normal:

```text
archivos JSON existentes
    -> tools/create_experiment.py
    -> lcsa/experiment.py
    -> experiments/<ID>/experiment.json y report.html
```

- Acepta snapshots LCSA y JSON de evidencia local.
- Las fases se especifican en el orden deseado con opciones repetidas
  `--phase ETIQUETA=RUTA`.
- Requiere al menos dos fases, etiquetas únicas y una misma IP objetivo.
- Compara estados/servicios entre snapshots y cambios de evidencia local entre
  fases comparables. En transiciones mixtas, compara únicamente la evidencia
  local disponible.
- No ejecuta Nmap ni modifica los archivos fuente. No sobrescribe una carpeta
  de experimento que ya exista.

## Archivos de salida del escaneo

Bajo la raíz indicada con `--output`:

- `data/scans/`: archivos de salida de Nmap.
- `data/history/`: snapshots JSON usados para conservar y comparar ciclos.
- `reports/`: informes HTML por ciclo e `index.html`.

Los experimentos se escriben por separado bajo el directorio indicado con
`--output` en `tools/create_experiment.py` (por defecto,
`~/LCSA/experiments/<ID>/`).

## Interpretación y límites

- `open`, `closed` y `filtered` describen lo observado desde el origen Nmap;
  no son un inventario completo ni prueban exposición a Internet.
- Los listeners son una captura local puntual. La vista local y la remota
  pueden haberse tomado en momentos distintos.
- Un listener local que aparece filtrado desde el origen indica una diferencia
  entre observaciones, no demuestra que firewalld sea la única causa.
- Una regla o servicio listado en una zona firewalld no demuestra el resultado
  efectivo de rich rules, policies, reglas directas u otras reglas nftables.
- LCSA no determina automáticamente SELinux, vigencia de parches, políticas de
  cuentas, autenticación ni la seguridad interna de los servicios.
- Una observación no confirma por sí misma una vulnerabilidad.
- La inspección TLS realiza una conexión activa de solo lectura; no es una
  captura pasiva ni una validación de la cadena de confianza.

## Capacidades opcionales de 0.6.0

- `--inspect-tls` realiza un handshake de solo lectura y usa OpenSSL CLI, si
  está disponible, para decodificar metadatos del certificado. Si el binario
  falta o no puede decodificarlo, se conserva el error y los datos del handshake.
  Se limita a cinco puertos HTTPS por ciclo.
- `--verify-exposure` lee únicamente el banner inicial SSH; no implementa
  intercambio de claves ni autenticación. Se limita a cinco puertos por ciclo.
- Ambas opciones están desactivadas por defecto para no añadir conexiones ni
  latencia al flujo habitual.
- `--target` acepta cualquier IP literal autorizada; no restringe el objetivo
  al espacio privado.

## Pruebas y documentación relacionada

- Ejecutar pruebas: `python3 -m unittest discover -s tests -v`
- Comprobar sintaxis: `python3 -m compileall -q lcsa tests tools`
- Pruebas unitarias: `tests/`
- Uso y límites del escaneo: `README.md`
- Gestión de experimentos: `README-EXPERIMENTS.md`
