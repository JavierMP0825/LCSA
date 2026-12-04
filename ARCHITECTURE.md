# LCSA 0.6.0 — Arquitectura y funcionamiento

## Propósito

LCSA (Linux Continuous Security Assessment) es una herramienta modular para evaluar de forma repetible una única IP autorizada. La versión 0.6.0 contiene dos subsistemas independientes:

- **Evaluación defensiva:** Nmap, sondeos HTTP, evaluación Linux, inspección TLS opcional, lectura limitada de banners SSH, evidencia local, hallazgos, comparación e informes.
- **Pruebas controladas:** validación de alcance, registro explícito de módulos incorporados, motor de ejecución, transporte HTTP limitado y resultados JSON.

El escáner defensivo no invoca el motor ofensivo. El motor ofensivo no se activa desde los ciclos de `lcsa.py`. La existencia de `verified: true` significa que el módulo confirmó su condición esperada; no equivale necesariamente a confirmar una vulnerabilidad.

## Vista de alto nivel

```mermaid
flowchart TB
    OP["Operador"]
    subgraph DEF["Subsistema de evaluación defensiva"]
        ENTRY["lcsa.py"] --> CLI["lcsa/cli.py"]
        CLI --> SCAN["scanner.py / Nmap"] --> PARSE["parser.py"]
        PARSE --> HTTP["http_assessment.py"]
        PARSE --> LINUX["linux_assessment.py"]
        HTTP --> FIND["findings.py"]
        LINUX --> FIND
        FIND --> COMP["compare.py"] --> REPORT["report.py"]
    end
    subgraph OFF["Subsistema de pruebas controladas (independiente)"]
        RUN["tools/run_attack.py"] --> SCOPE["attack/scope.py"]
        RUN --> REG["attack/registry.py + builtins.py"]
        SCOPE --> ENGINE["attack/engine.py"]
        REG --> ENGINE
        ENGINE --> MOD["modules/web/baseline.py"]
        MOD --> TRANS["attack/transport.py"]
        TRANS --> ENGINE
        ENGINE --> RESULT["data/attacks/*.json"]
    end
    OP --> ENTRY
    OP --> RUN
```

## Subsistema defensivo

### Flujo

1. `lcsa.py` inicia `lcsa.cli.main`.
2. La CLI valida la IP literal, perfil, modo, intervalo, ciclos y compatibilidad de opciones.
3. `scanner.py` construye y ejecuta Nmap; `parser.py` interpreta el XML.
4. En `--mode both` se realizan sondeos HTTP de lectura `HEAD`, `OPTIONS` y `GET /`. No se siguen redirecciones y el cuerpo no se conserva.
5. `--inspect-tls` realiza handshakes TLS opcionales en puertos HTTPS detectados, con un máximo de cinco por ciclo. No valida confianza de certificado.
6. En perfil `linux`, se evalúan puertos TCP y se puede adjuntar evidencia local compatible.
7. `--verify-exposure` lee el banner SSH inicial, hasta 256 bytes y un máximo de cinco puertos SSH por ciclo; no autentica.
8. `findings.py` construye observaciones; `compare.py` encuentra snapshots comparables y calcula cambios.
9. `report.py` guarda el informe HTML y el resumen ejecutivo.

### Componentes defensivos

| Archivo | Responsabilidad |
|---|---|
| `lcsa.py` | Punto de entrada. |
| `lcsa/cli.py` | Argumentos, validación y ciclos de evaluación. |
| `lcsa/scanner.py` | Validación de IP literal, Nmap y snapshot versionado (`schema_version = 2`). |
| `lcsa/parser.py` | Interpretación del XML de Nmap. |
| `lcsa/http_assessment.py` | Sondeos HTTP e inspección TLS opcional. |
| `lcsa/linux_assessment.py` | Clasificación de puertos TCP y servicios. |
| `lcsa/host_evidence.py` | Validación de JSON de evidencia local y correspondencia de objetivo. |
| `lcsa/correlation.py` | Correlación entre Nmap, listeners y datos visibles de firewalld. |
| `lcsa/safe_validation.py` | Lectura acotada del banner inicial SSH. |
| `lcsa/findings.py` | Registro de evaluadores por perfil y creación de observaciones. |
| `lcsa/risk.py` | Normalización y resumen de severidades. |
| `lcsa/compare.py` | Comparación de snapshots compatibles. |
| `lcsa/report.py` | Resumen ejecutivo e informe HTML. |
| `tools/collect_linux_evidence.py` | Recolector local de solo lectura para servicios, sockets, firewalld, nftables/iptables y señales de endurecimiento. |
| `lcsa/experiment.py` | Experimentos offline por fases con snapshots/evidencia local. |
| `tools/create_experiment.py` | CLI del administrador de experimentos. |

### Opciones defensivas relevantes

- `--target`: una IP literal autorizada; no acepta hostname ni CIDR. El escáner no exige por código que sea privada.
- `--profile web|linux`: perfil de evaluación.
- `--mode nmap|both`: en `both` se agregan sondeos HTTP; el perfil `web` conserva los scripts NSE correspondientes.
- `--ports` / `--top-ports`: alcance de puertos Nmap.
- `--host-evidence`: evidencia local; solo para perfil `linux`.
- `--inspect-tls`: handshake TLS de lectura, requiere `--mode both`, máximo cinco puertos por ciclo.
- `--verify-exposure`: lectura de banner SSH, requiere `--profile linux`, máximo cinco puertos por ciclo.

### Evidencia local

`tools/collect_linux_evidence.py` recopila información del host donde se ejecuta. Puede incluir interfaces, listeners, servicios systemd, firewalld, nftables/iptables, fail2ban/sshguard, SELinux/AppArmor, directivas globales observadas en el archivo principal de `sshd_config` y parámetros de red del kernel.

La recolección completa de sockets y procesos requiere privilegios suficientes. La lectura del archivo principal de `sshd_config` no resuelve `Include` ni representa necesariamente la configuración efectiva. La evidencia debe transferirse al equipo LCSA y corresponder a la misma IP declarada en `--target`.

## Subsistema de pruebas controladas

### Principios

- Separado de la CLI de evaluación defensiva.
- Un alcance local explícito y con expiración es obligatorio.
- Objetivos privados unicast, puertos y módulos se autorizan de forma exacta.
- Solo se ejecutan módulos incorporados y registrados expresamente en el código.
- No se cargan módulos desde JSON, no se ejecuta shell arbitrario y no se aceptan handlers externos.
- El resultado separa estado técnico de ejecución (`completed`, `rejected`, `error`) y verificación de la condición (`true`, `false`, `null`).

### Flujo de ejecución

1. `tools/run_attack.py` recibe ruta del archivo de alcance, IP, puerto y `module_id`.
2. `scope.py` lee y valida el JSON: esquema, identificador, IP privada unicast, puertos, módulos, límites y expiración con zona horaria.
3. `builtins.py` registra objetos `AttackModule` incorporados y revisados.
4. `engine.py` valida el objetivo, puerto y módulo contra el alcance antes de invocar el handler.
5. El motor construye un contexto con un transporte ligado a la IP y puerto autorizados.
6. El módulo ejecuta la operación permitida y devuelve `ModuleOutcome`.
7. El motor valida y serializa el resultado con metadatos, verificación y evidencia acotada bajo `data/attacks/`.

### Componentes ofensivos/controlados

| Archivo | Responsabilidad |
|---|---|
| `lcsa/attack/scope.py` | Carga y valida el alcance; exige IP privada unicast, puerto/módulo exactos y expiración. |
| `lcsa/attack/models.py` | Solicitudes, contexto, resultados HTTP, resultado de módulo y estado de ejecución. |
| `lcsa/attack/registry.py` | Registro explícito de objetos `AttackModule`, sin carga dinámica. |
| `lcsa/attack/builtins.py` | Registro de los módulos incorporados. |
| `lcsa/attack/engine.py` | Autorización, invocación del handler, validación y construcción del resultado. |
| `lcsa/attack/transport.py` | Transporte HTTP acotado ligado al objetivo autorizado. |
| `lcsa/attack/modules/web/baseline.py` | Módulo `web.http.baseline`, único módulo incorporado actualmente. |
| `tools/run_attack.py` | CLI del motor y persistencia JSON bajo `data/attacks/`. |

### Módulo disponible en 0.6.0

`web.http.baseline` realiza exactamente una petición `GET /`. Confirma `verified: true` solo si recibe HTTP 200 y encuentra la marca `OWASP Juice Shop` en la muestra HTML. Registra método, ruta, estado, algunos metadatos de cabeceras, longitud de muestra y truncamiento. No almacena el cuerpo.

Esta comprobación mide disponibilidad e identidad básica de la aplicación. **No es una explotación ni una prueba de vulnerabilidad.**

### Restricciones actuales del transporte

- Métodos permitidos: `GET`, `HEAD`, `OPTIONS`.
- No se permite cuerpo de solicitud.
- Encabezados permitidos: `Accept` y `Content-Type`.
- La ruta debe ser relativa al origen autorizado.
- No sigue redirecciones automáticamente.
- No implementa HTTPS.
- Cuenta las solicitudes, incluidas las que fallan, y aplica `max_requests`.
- Timeout por conexión HTTP; no es un límite duro para ejecución arbitraria de código Python.
- Lee como máximo 4097 bytes para detectar truncamiento y conserva como máximo una muestra de 4096 bytes.
- El cuerpo completo, cookies, tokens y credenciales no deben incorporarse a la evidencia.

Los módulos registrados deben ser código interno revisado. Una extensión futura de métodos, rutas, cuerpos o HTTPS requiere diseño, autorización y pruebas específicas; no debe inferirse autorización de la presencia de un puerto en el alcance.

## Archivos de alcance y datos generados

- Los alcances reales se mantienen en `data/scopes/`, directorio local ignorado por Git.
- `examples/scopes/juice-shop-baseline.example.json` es solo una plantilla con IP de documentación y expiración pasada deliberadamente.
- Cada operador crea su propio archivo, establece IP privada unicast exacta, puerto, módulo y expiración futura.
- Los resultados se guardan bajo `data/attacks/`; snapshots, escaneos, reportes y resultados locales no se versionan.

No se debe usar `git add -f` para publicar alcances reales o resultados locales.

## Experimentos: estado y limitaciones

`tools/create_experiment.py` y `lcsa/experiment.py` consolidan snapshots LCSA y JSON de evidencia local en fases ordenadas. Exigen al menos dos fases, etiquetas únicas y una misma IP objetivo.

Actualmente comparan puertos/servicios entre snapshots y cambios de evidencia local. **No integran aún `data/attacks/*.json` en el manifiesto de experimento, hallazgos ni reportes HTML.** La integración de evidencias de ataque en experimentos es trabajo pendiente.

No se debe inventar una fase posterior ni reutilizar un snapshot de otro objetivo o prueba para aparentar una comparación.

## Pruebas de la versión integrada

La fusión local de las ramas defensiva y de ataques pasó 90 pruebas en la verificación registrada durante la integración. Repite las pruebas en tu entorno antes de cada Pull Request:

```bash
python3 -m unittest discover -s tests -v
python3 -m compileall -q lcsa tests tools
git diff --check
```

## Límites generales

- Un puerto `open`, `closed` o `filtered` describe lo observado desde el origen Nmap; no es inventario completo ni demuestra exposición a Internet.
- La evidencia local es una captura puntual; puede tomarse en un momento distinto al escaneo remoto.
- Las reglas listadas por firewalld no demuestran por sí solas el resultado efectivo de todas las reglas.
- La inspección TLS no valida la cadena de confianza.
- La lectura de banner SSH no autentica ni verifica todos los métodos de autenticación.
- Una observación o una verificación baseline no confirma por sí sola una vulnerabilidad.

La evaluación defensiva y el motor de pruebas controladas deben permanecer como flujos independientes.
