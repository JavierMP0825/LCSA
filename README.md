# LCSA 0.6.0

**Linux Continuous Security Assessment** es una herramienta modular de Python para evaluar de forma periódica, controlada y documentada un único host autorizado.

LCSA 0.6.0 reúne dos subsistemas independientes:

1. **Evaluación defensiva:** reconocimiento con Nmap, evaluación HTTP/Linux, inspección TLS opcional, lectura limitada de banners SSH, recolección local de evidencia, hallazgos y reportes.
2. **Pruebas controladas:** un motor separado que valida un alcance explícito, selecciona módulos incorporados y registra resultados verificables. En esta versión, el único módulo incorporado es `web.http.baseline`, una comprobación HTTP de solo lectura para Juice Shop.

El motor de pruebas controladas no se activa desde el escáner ni se ejecuta automáticamente durante los ciclos de evaluación.

## Novedades de 0.6.0

### Evaluación defensiva

- Snapshots con versión explícita de esquema y compatibilidad con capturas anteriores.
- Recolección local ampliada para reglas visibles de nftables/iptables y señales adicionales de endurecimiento.
- Hallazgos contextuales para listeners wildcard en TCP/9090 y resultados completamente filtrados.
- Inspección TLS y lectura de banner SSH opcionales; ambas requieren banderas explícitas.
- Resumen ejecutivo de observaciones en consola e informe HTML.

### Pruebas controladas

- Nuevo paquete `lcsa/attack/` con alcance, modelos, registro, transporte y motor.
- Validación de IP privada unicast, puerto, módulo autorizado y expiración.
- Registro explícito de módulos incorporados; no se cargan módulos desde JSON ni se ejecuta shell arbitrario.
- Transporte HTTP limitado a `GET`, `HEAD` y `OPTIONS`, sin cuerpo de solicitud ni seguimiento automático de redirecciones.
- Módulo `web.http.baseline`: una petición `GET /`, comprobación HTTP 200 y presencia de la marca `OWASP Juice Shop`.
- Resultados JSON bajo `data/attacks/`; los cuerpos completos de respuesta no se almacenan.

**Importante:** `verified: true` significa que el módulo confirmó su condición esperada. La línea base HTTP identifica la aplicación; no demuestra que exista una vulnerabilidad ni que se haya explotado.

## Requisitos

- Python 3.10 o posterior.
- Nmap instalado y disponible en `PATH` para la evaluación defensiva.
- No requiere paquetes Python externos.
- `openssl` CLI es opcional; se utiliza para decodificar metadatos de certificados cuando se solicita la inspección TLS.

## Evaluación defensiva

### Uso básico

`--target` debe ser una IP literal autorizada (no un hostname ni CIDR). El escáner defensivo no restringe por código el rango a direcciones privadas; el operador debe asegurarse de contar con autorización.

Ejemplo con una IP de documentación que debes sustituir por tu objetivo autorizado:

```bash
cd ~/LCSA
python3 lcsa.py \
  --target 10.10.10.20 \
  --profile linux \
  --ports 22,80,443,9090 \
  --mode nmap \
  --output ~/LCSA/alma-baseline
```

Los snapshots y reportes se guardan bajo el directorio indicado con `--output`. Usa el mismo directorio, objetivo, perfil, modo y alcance para comparar capturas consecutivas.

### Exportar evidencia local

El recolector no modifica configuración. Debe ejecutarse con `sudo` para poder incluir nombres de procesos en la salida `ss`.

Copia `tools/collect_linux_evidence.py` al host Linux autorizado y ejecútalo allí:

```bash
sudo python3 collect_linux_evidence.py \
  --target 10.10.10.20 \
  --output /tmp/lcsa-host-evidence.json
```

Transfiere el JSON al equipo que ejecuta LCSA y asócialo al escaneo con `--host-evidence`:

```bash
python3 lcsa.py \
  --target 10.10.10.20 \
  --profile linux \
  --ports 22,80,443,8080,9090 \
  --mode nmap \
  --host-evidence ./evidence/host-evidence.json \
  --output ~/LCSA/alma-baseline
```

La evidencia debe declarar la misma IP que `--target`. LCSA rechaza archivos de otro objetivo o de un esquema desconocido. El JSON completo queda embebido en el snapshot para conservar procedencia y auditar el análisis.

### Comprobaciones opcionales 0.6.0

Las capacidades que generan conexiones adicionales están desactivadas por defecto:

- `--inspect-tls` requiere `--mode both`. Realiza un handshake TLS de solo lectura en puertos HTTPS detectados; no valida la confianza del certificado. `openssl` CLI se usa para decodificar metadatos cuando está disponible. Se inspeccionan como máximo cinco puertos HTTPS por ciclo.
- `--verify-exposure` requiere `--profile linux`. Lee como máximo los primeros 256 bytes del banner de cada puerto SSH abierto detectado; no negocia autenticación ni envía credenciales. Se comprueban como máximo cinco puertos SSH por ciclo.

El recolector local también puede incluir estado de nftables/iptables, servicios fail2ban/sshguard, SELinux/AppArmor, directivas globales observadas en el archivo principal de `sshd_config` y dos parámetros de red del kernel. La lectura de `sshd_config` no resuelve `Include` ni representa necesariamente la configuración efectiva.

## Motor de pruebas controladas

El motor se ejecuta mediante `tools/run_attack.py`, separado de `lcsa.py`. No se activa desde el escáner periódico.

### Módulo disponible

En 0.6.0 el registro incorpora únicamente:

| Identificador | Acción | Verificación |
|---|---|---|
| `web.http.baseline` | Una petición `GET /` al objetivo y puerto autorizados | HTTP 200 y marca `OWASP Juice Shop` en una muestra HTML |

Este módulo es una comprobación de identidad y disponibilidad HTTP. No realiza autenticación, escritura, explotación, fuerza bruta ni cambios en el objetivo.

### Crear un alcance local

Los archivos de alcance reales pertenecen al operador y deben mantenerse en `data/scopes/`, que está ignorado por Git. No publiques alcances que contengan direcciones o detalles de tu laboratorio.

Copia el ejemplo versionado:

```bash
mkdir -p data/scopes
cp examples/scopes/juice-shop-baseline.example.json \
  data/scopes/juice-shop-baseline.json
```

El JSON de ejemplo está deliberadamente expirado y utiliza una IP de documentación. Antes de ejecutar:

1. Cambia `scope_id` por un identificador propio.
2. Cambia `expires_at` por una fecha futura con zona horaria explícita.
3. Sustituye la IP de ejemplo por la IP privada unicast exacta de tu aplicación autorizada.
4. Conserva el puerto que corresponda y autoriza únicamente `web.http.baseline`.
5. Mantén límites conservadores. Para esta línea base se recomienda una solicitud y un timeout de cinco segundos.

Estructura del alcance:

```json
{
  "schema_version": 1,
  "scope_id": "LCSA-LAB-JS-BASELINE-001",
  "expires_at": "2099-12-31T23:59:59-06:00",
  "targets": [
    {
      "ip": "10.10.10.10",
      "ports": [3000]
    }
  ],
  "allowed_modules": [
    "web.http.baseline"
  ],
  "limits": {
    "max_requests": 1,
    "timeout_seconds": 5
  }
}
```

La fecha del ejemplo es solo ilustrativa; el archivo distribuido en `examples/scopes/` está expirado intencionalmente. No lo utilices sin crear tu propio alcance y fijar una expiración consciente.

### Ejecutar la línea base

Sustituye el objetivo por la misma IP privada autorizada en tu archivo de alcance:

```bash
python3 tools/run_attack.py \
  --scope data/scopes/juice-shop-baseline.json \
  --target 10.10.10.10 \
  --port 3000 \
  --module web.http.baseline
```

El ejecutor guarda un JSON en `data/attacks/`. El resultado contiene identificador de ejecución, alcance, objetivo, módulo, estado, timestamps, duración, número de solicitudes, resumen, verificación y evidencia acotada.

### Límites de seguridad actuales

- El alcance exige IP privada unicast exacta, puerto y módulo autorizados, y fecha de expiración con zona horaria.
- El registro acepta objetos `AttackModule` incorporados explícitamente al código.
- El transporte actual solo permite `GET`, `HEAD` y `OPTIONS`; rechaza cuerpo de solicitud y encabezados no permitidos.
- Las rutas son relativas al origen autorizado. No se siguen redirecciones automáticamente.
- El transporte HTTP actual no implementa HTTPS.
- La muestra de respuesta está limitada a 4096 bytes y no se guarda el cuerpo completo.
- El timeout se aplica a cada conexión HTTP; no es un límite duro para ejecutar código Python arbitrario. Los handlers deben ser código interno revisado.
- No se almacenan cookies, tokens ni credenciales en la evidencia del módulo baseline.
- No existe todavía un módulo SQL Injection, autenticación, POST ni otro módulo de escritura. El transporte no autoriza esos métodos.

No amplíes métodos, rutas o cuerpos HTTP sin una revisión de seguridad, pruebas específicas y un alcance nuevo que exprese la autorización necesaria.

## Experimentos y comparación

`tools/create_experiment.py` consolida snapshots LCSA y evidencia local en un experimento por fases. Requiere al menos dos fases, etiquetas únicas y una misma IP objetivo.

En esta versión, el administrador de experimentos compara puertos/servicios y evidencia local de host. **Los resultados `data/attacks/*.json` todavía no se integran en `experiment.json`, hallazgos ni reportes HTML.** No simules una fase posterior reutilizando el snapshot baseline: genera una captura posterior auténtica y amplía el modelo de experimentos antes de afirmar una comparación de ataque.

## Pruebas

Ejecuta desde la raíz del repositorio:

```bash
python3 -m compileall -q lcsa tests tools
python3 -m unittest discover -s tests -v
git diff --check
```

La rama integrada de referencia pasó 90 pruebas en la verificación registrada durante la integración. Vuelve a ejecutar la suite en tu entorno antes de cada Pull Request.

## Interpretación y límites de evaluación

- `open`, `closed` y `filtered` describen la respuesta observada desde el origen Nmap; no son un inventario completo ni prueban exposición a Internet.
- Los listeners son una captura local puntual. La vista local y remota pueden haberse tomado en momentos distintos.
- Una regla o servicio listado en firewalld no demuestra el resultado efectivo de todas las reglas.
- La inspección TLS es una conexión activa de solo lectura y no valida la cadena de confianza.
- La lectura del banner SSH no autentica ni evalúa todos los métodos de autenticación.
- Una observación o una comprobación de línea base no confirma por sí sola una vulnerabilidad.

## Estructura principal

```text
LCSA/
├── lcsa/                  # Evaluación defensiva
│   ├── cli.py
│   ├── scanner.py
│   ├── findings.py
│   ├── report.py
│   └── attack/            # Motor de pruebas controladas independiente
│       ├── scope.py
│       ├── registry.py
│       ├── engine.py
│       ├── transport.py
│       └── modules/web/
├── tools/
│   ├── collect_linux_evidence.py
│   ├── create_experiment.py
│   └── run_attack.py
├── examples/scopes/       # Ejemplos no activos
├── tests/
├── data/                  # Alcances, snapshots y resultados locales; no versionar
└── reports/               # Informes locales; no versionar
```

Las evaluaciones defensivas y el motor de pruebas controladas son flujos independientes. El uso de `lcsa.py` no activa el motor de ataques.
