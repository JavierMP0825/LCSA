# Especificación de cambios — LCSA 0.6.0 (evaluación, no explotación)

**Propósito de este documento:** describir, de forma accionable y verificable, los cambios
sugeridos por el "Informe técnico de ciberseguridad: Propuesta de Evolución, Escalabilidad y
Validación Segura en LCSA", adaptados a la arquitectura real del repositorio y a sus pruebas
existentes. Está escrito para que una IA o un desarrollador humano lo implemente sin
necesidad de releer el informe original.

**Alcance y restricciones que NO deben cambiar:**
- LCSA sigue siendo un monolito modular orientado a CLI, con flujo tipo pipeline sobre un
  diccionario `snapshot` (ver `ARCHITECTURE.md`).
- No se introducen bases de datos, colas, servidores API ni dependencias externas de pip.
- No se agrega ejecución arbitraria de shell, carga dinámica de módulos externos ni
  explotación de vulnerabilidades.
- Todo lo nuevo es de **solo lectura**: no modifica configuración del objetivo, no intenta
  autenticarse, no realiza fuerza bruta, no persiste credenciales ni tokens.
- Toda IP objetivo sigue validándose como IP privada única (sin CIDR, sin hostname).
- La CLI existente (`lcsa.py --target ... --profile ... --mode ...`) y sus pruebas actuales
  (`tests/`) deben seguir funcionando igual que hoy: cualquier capacidad nueva se activa con
  una bandera explícita, nunca por defecto.

---

## 0. Orden de implementación recomendado

Implementar en este orden, verificando en consola al final de cada fase antes de pasar a la
siguiente (ver sección 7 "Verificación"). No avanzar a la fase siguiente si
`python3 -m unittest discover -s tests -v` no está en verde.

1. Fase A — Versionado de esquema (base para todo lo demás).
2. Fase B — Recolector local ampliado (`collect_linux_evidence.py`).
3. Fase C — Reclasificación de puertos administrativos + advertencia de "100% filtered".
4. Fase D — Refactor de `findings.py` a registro declarativo de evaluadores.
5. Fase E — Auditoría TLS pasiva en `http_assessment.py`.
6. Fase F — Nuevo módulo `lcsa/safe_validation.py` + banderas CLI.
7. Fase G — Resumen ejecutivo en `report.py`.
8. Fase H — Actualizar `ARCHITECTURE.md` (solo cuando A–G estén verificados).

---

## Fase A — Versionado explícito de esquema JSON

**Objetivo:** evitar `KeyError` al comparar snapshots antiguos con nuevos una vez se agreguen
campos nuevos.

**Archivos:** `lcsa/scanner.py` (creación del snapshot), `lcsa/compare.py`,
`lcsa/experiment.py`.

**Cambios:**
- Agregar `snapshot["schema_version"] = 2` en el momento de construir el snapshot en
  `scanner.py` (el valor actual implícito, sin el campo, se trata como versión 1).
- En cualquier lectura de campos nuevos (secciones B–G), usar siempre
  `snapshot.get("nuevo_modulo", {})` o equivalente, nunca acceso directo `snapshot["..."]`.
- En `compare.py` y `experiment.py`, donde se decide si dos snapshots son "comparables",
  seguir comparando por `target`, `profile`, `mode` y `scan_scope` como hoy; `schema_version`
  no debe ser parte del criterio de comparabilidad (para no romper comparaciones entre 0.5.0
  y 0.6.0), solo se usa para lectura defensiva de campos.

**Pruebas a agregar:** un test que cargue un snapshot de ejemplo sin `schema_version` (fixture
existente) y confirme que `compare_snapshots` y `generate_report` no lanzan excepción.

---

## Fase B — Recolector local ampliado: `tools/collect_linux_evidence.py`

**Objetivo:** ampliar la visibilidad de firewall y endurecimiento sin dejar de ser de solo
lectura ni requerir root más allá de lo que ya exige el script.

**Nuevas funciones a agregar (mismo estilo que `collect_firewalld()` existente):**

```python
def collect_nftables() -> dict:
    """Lee el ruleset nftables vigente, si el binario existe."""
    output, code = run(["nft", "-j", "list", "ruleset"])
    if code != 0:
        return {"available": False, "error": output[:500]}
    try:
        return {"available": True, "ruleset": json.loads(output)}
    except json.JSONDecodeError:
        return {"available": False, "error": "JSON inválido de nft"}

def collect_iptables() -> dict:
    """Lee reglas iptables legacy vía iptables-save, si existe."""
    output, code = run(["iptables-save"])
    if code != 0:
        return {"available": False, "error": output[:500]}
    return {"available": True, "rules": output.splitlines()}

def collect_hardening_services() -> dict:
    """Estado de servicios de mitigación activa (no cambia nada, solo consulta)."""
    result = {}
    for service in ("fail2ban", "sshguard"):
        value, code = run(["systemctl", "is-active", service])
        result[service] = value if code in (0, 3) else "unknown"
    return result

def collect_mac_status() -> dict:
    """Estado de SELinux/AppArmor, de solo lectura."""
    selinux, code_s = run(["getenforce"])
    apparmor, code_a = run(["aa-status", "--enabled"])
    return {
        "selinux_mode": selinux if code_s == 0 else "unavailable",
        "apparmor_enabled": code_a == 0,
    }

def collect_sshd_config() -> dict:
    """Parseo defensivo de directivas clave de sshd_config, sin exponer el archivo completo."""
    keys = ("PermitRootLogin", "PasswordAuthentication", "PubkeyAuthentication", "MaxAuthTries")
    result = {key: "unknown" for key in keys}
    try:
        text = Path("/etc/ssh/sshd_config").read_text(encoding="utf-8")
    except OSError:
        return result
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0] in keys:
            result[parts[0]] = parts[1].strip()
    return result

def collect_kernel_network_params() -> dict:
    params = {}
    for name in ("ip_forward", "tcp_syncookies"):
        path = Path(f"/proc/sys/net/ipv4/{name}")
        try:
            params[name] = path.read_text(encoding="utf-8").strip()
        except OSError:
            params[name] = "unknown"
    return params
```

**Integrar en `main()`** agregando al diccionario `output` existente:
```python
"firewall_nftables": collect_nftables(),
"firewall_iptables": collect_iptables(),
"hardening_services": collect_hardening_services(),
"mac_status": collect_mac_status(),
"sshd_config": collect_sshd_config(),
"kernel_network_params": collect_kernel_network_params(),
```
y subir `COLLECTOR_VERSION` a `"1.1.0"`.

**Compatibilidad:** `lcsa/host_evidence.py` debe seguir aceptando JSON sin estos campos nuevos
(evidencia generada por una versión anterior del recolector) usando `.get(..., {})` al leerlos
en `correlation.py`.

**Pruebas a agregar:** en `tests/test_collect_firewalld.py` (o un archivo nuevo
`tests/test_collect_hardening.py`), simular `run()` con subprocess mockeado para cada función
nueva, cubriendo el caso "comando no disponible" y "salida válida".

---

## Fase C — Reclasificación de puertos administrativos y advertencia de host filtrado al 100%

**Objetivo:** dos mejoras puntuales de `findings.py` que el informe marca como alta prioridad.

**C.1 — Reclasificar 9090/tcp como interfaz Cockpit**

Archivo: `lcsa/linux_assessment.py` (o donde esté el mapeo de familias de servicio).
Agregar un mapeo explícito `KNOWN_ADMIN_PORTS = {9090: "cockpit-admin-ui"}` y, al construir el
resumen por puerto, si el puerto está en ese diccionario y el bind es `wildcard`
(`0.0.0.0`/`::`), marcar `"service_family": "admin-interface"` y elevar la severidad sugerida
un nivel frente a la clasificación genérica de Nmap (`zeus-admin`).

**C.2 — Advertencia de "100% filtered sin evidencia local"**

Archivo: `lcsa/findings.py`. Agregar una regla nueva (ver patrón de evaluador en la Fase D) que
se dispare cuando:
- Todos los puertos del snapshot tengan `state == "filtered"` y razón `no-response`, **y**
- No exista `host_evidence` en el snapshot.

Mensaje sugerido (nivel `info`, no `error`): *"Todos los puertos analizados responden como
filtered sin respuesta; esto es indistinguible entre un host bien protegido por firewall y un
objetivo inalcanzable o apagado. Confirma conectividad o adjunta evidencia local
(--host-evidence) antes de concluir que el host está protegido."*

**Pruebas a agregar:** en `tests/test_findings.py`, un caso con snapshot 100% filtered sin
evidencia (debe aparecer el finding informativo) y otro igual pero con `host_evidence`
presente (no debe aparecer).

---

## Fase D — Registro declarativo de evaluadores en `findings.py`

**Objetivo:** evitar que `findings.py` crezca como una cadena larga de `if/elif` al añadir las
reglas de las fases C, E y F.

**Patrón a aplicar** (ya propuesto en el informe, adaptado a los nombres reales del proyecto):

```python
# lcsa/findings.py
from typing import Callable

Evaluator = Callable[[dict], list[dict]]

EVALUATORS: dict[str, list[Evaluator]] = {
    "linux": [
        eval_tcp_exposure,
        eval_host_correlation,
        eval_admin_interface_exposed,   # Fase C.1
        eval_all_ports_filtered,        # Fase C.2
        eval_ssh_hardening,             # usa sshd_config de Fase B si está presente
    ],
    "web": [
        eval_http_headers,
        eval_http_methods,
        eval_tls_certificate,           # Fase E
    ],
}

def build_findings(snapshot: dict) -> list[dict]:
    profile = snapshot.get("profile", "web")
    findings: list[dict] = []
    for evaluator in EVALUATORS.get(profile, []):
        findings.extend(evaluator(snapshot))
    return findings
```

**Importante para no romper nada:** `build_findings(snapshot)` debe conservar exactamente la
misma firma y el mismo contrato de retorno (`list[dict]`) que usan `lcsa/cli.py` y las pruebas
existentes. Cada evaluador extraído del código actual debe moverse "tal cual" a su propia
función primero (refactor puro, sin cambiar comportamiento), y solo después agregarse los
evaluadores nuevos de las fases C/E/F. Esto permite correr la suite de pruebas entre el
refactor puro y la adición de reglas nuevas, aislando cualquier regresión.

---

## Fase E — Auditoría TLS pasiva en `http_assessment.py`

**Objetivo:** extraer metadatos de certificado en puertos HTTPS detectados, usando únicamente
la biblioteca estándar `ssl` (sin negociar nada más allá del handshake TLS).

```python
import ssl
import socket
from datetime import datetime, timezone

def inspect_tls_certificate(target: str, port: int, timeout: float = 5.0) -> dict:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # solo inspección pasiva, no validación de confianza
    try:
        with socket.create_connection((target, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=target) as tls_sock:
                cert = tls_sock.getpeercert()
                cipher = tls_sock.cipher()
                version = tls_sock.version()
    except (OSError, ssl.SSLError) as exc:
        return {"error": type(exc).__name__, "detail": str(exc)[:240]}

    not_after = cert.get("notAfter")
    expires_in_days = None
    if not_after:
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            expires_in_days = (expiry.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days
        except ValueError:
            pass

    return {
        "tls_version": version,
        "cipher": cipher[0] if cipher else None,
        "subject": cert.get("subject"),
        "issuer": cert.get("issuer"),
        "not_after": not_after,
        "expires_in_days": expires_in_days,
    }
```

Integrar en `assess_http()`: cuando un puerto se sondea con `scheme == "https"`, agregar el
resultado bajo `port_result["tls_certificate"] = inspect_tls_certificate(...)`, sin afectar la
estructura existente de `_CAPTURE_HEADERS`.

**Regla de finding asociada (`eval_tls_certificate`):** severidad alta si `expires_in_days` es
negativo (certificado vencido) o menor a 15; severidad media si `tls_version` es `TLSv1` o
`TLSv1.1`.

**Pruebas a agregar:** mockear `ssl.SSLSocket` / usar un servidor TLS de prueba local
(`ssl.SSLContext` con certificado autofirmado generado en el propio test) para verificar el
parseo de `not_after` y el cálculo de `expires_in_days`.

---

## Fase F — Módulo `lcsa/safe_validation.py` (comprobaciones no intrusivas)

**Objetivo:** confirmar, sin autenticarse ni modificar nada, que una exposición detectada por
Nmap es real, tal como describe el informe en su sección 8.

**Principio de diseño obligatorio:** cada comprobación es una única transacción de protocolo
que se detiene antes de cualquier intento de autenticación, y nunca envía más de una solicitud
por verificación (coherente con el límite de `--max-requests` ya usado en el resto del
proyecto). Ninguna comprobación debe registrar ni persistir credenciales, tokens o cuerpos de
respuesta completos.

```python
# lcsa/safe_validation.py
"""Comprobaciones protocolares de solo lectura para confirmar exposición ya detectada por
Nmap. No autentica, no modifica estado, no persiste credenciales."""
from __future__ import annotations
import socket
from typing import Any

def check_ssh_auth_methods(target: str, port: int, timeout: float = 5.0) -> dict[str, Any]:
    """Lee el banner SSH inicial únicamente; no implementa el protocolo completo
    de intercambio de claves ni intenta autenticar. Limitarse al banner evita
    cualquier ambigüedad sobre si se realizó un intento de login."""
    try:
        with socket.create_connection((target, port), timeout=timeout) as sock:
            banner = sock.recv(256).decode("utf-8", errors="replace").strip()
    except OSError as exc:
        return {"error": type(exc).__name__, "detail": str(exc)[:240]}
    return {"banner": banner, "note": "Solo banner inicial; no se negoció autenticación."}

def summarize(target: str, port: int, probe: str) -> dict[str, Any]:
    if probe == "ssh-banner":
        return check_ssh_auth_methods(target, port)
    raise ValueError(f"Comprobación no soportada: {probe}")
```

**Nota de alcance deliberadamente reducida frente al informe original:** el informe sugiere
negociar `SSH_MSG_USERAUTH_REQUEST` con método `none` para listar métodos de autenticación
permitidos. Implementar el handshake SSH completo añade superficie de código no trivial
(parseo de paquetes binarios, intercambio de claves) para un beneficio marginal frente a leer
el banner `SSH-2.0-...` inicial, que ya indica la versión del servidor sin necesidad de avanzar
el protocolo. **Recomendación:** empezar solo con `check_ssh_auth_methods` (banner) en 0.6.0: es
estrictamente de solo lectura de datos ya enviados por el servidor sin solicitarlos, y revisar
en una iteración posterior, con el propietario del repositorio, si vale la pena ampliar a la
negociación de métodos.

**Integración en CLI (`lcsa/cli.py`):** agregar bandera ortogonal `--verify-exposure`
(booleana, `store_true`, default `False`). Cuando esté activa y el perfil sea `linux`, para
cada puerto `open` con SSH detectado, llamar a `safe_validation.summarize` y guardar el
resultado bajo `snapshot["safe_validation"]`. Si la bandera no se pasa, el comportamiento es
idéntico al actual (sin overhead, sin conexiones adicionales).

**Pruebas a agregar:** `tests/test_safe_validation.py`, levantando un socket TCP local de
prueba que responda un banner fijo, y verificando que `check_ssh_auth_methods` lo captura sin
lanzar excepción y sin intentar más que una lectura.

---

## Fase G — Resumen ejecutivo en `report.py`

**Objetivo:** anteponer en el HTML (y en la salida de consola) una sección con los hallazgos de
mayor severidad, en el formato de cuatro campos del informe: Diagnóstico / Prueba /
Riesgo / Remediación sugerida.

- Construir esta sección a partir de `snapshot["findings"]` (ya existente) y, si está
  presente, `snapshot["safe_validation"]`.
- Es puramente de presentación: no debe introducir nueva lógica de severidad fuera de la que
  ya calculan `risk.py` y los evaluadores de la Fase D/E.
- Mantener la función existente para generar el resto del informe sin cambios; agregar esta
  sección como un bloque nuevo al inicio de la plantilla.

**Pruebas a agregar:** verificar en `tests/test_...report...` (archivo existente o nuevo) que
el HTML generado contiene la sección de resumen cuando hay findings de severidad alta, y que no
rompe la generación cuando `safe_validation` está ausente.

---

## Fase H — Actualización de `ARCHITECTURE.md`

**Esta fase se ejecuta solo después de que todas las fases A–G estén implementadas y
verificadas en consola (ver sección de verificación abajo).** No actualizar el diagrama ni la
tabla de componentes antes de tener los cambios reales funcionando y probados, para que el
documento siga siendo una descripción fiel del código, no de una intención.

Cambios a aplicar en `ARCHITECTURE.md`:
1. Añadir `schema_version` a la descripción del snapshot en "Flujo general".
2. En el diagrama `mermaid`, agregar los nodos nuevos: `safe_validation.py` (rama opcional tras
   `FIND`, condicionada a `--verify-exposure`) y la extracción TLS dentro de `HTTP`.
3. Añadir filas a la tabla de componentes para: `lcsa/safe_validation.py` y las funciones
   nuevas de `tools/collect_linux_evidence.py`.
4. En "Perfiles, modos y opciones principales", documentar las banderas nuevas
   (`--verify-exposure`, y cualquier otra agregada en la Fase F/E) con la misma redacción
   concisa que ya usa el archivo para las banderas existentes.
5. Mantener intacta la sección "Interpretación y límites": los nuevos hallazgos siguen sin
   "demostrar" por sí mismos una vulnerabilidad; añadir una línea aclarando que
   `safe_validation` confirma exposición protocolar observable, no compromiso.

---

## 7. Verificación obligatoria antes de avanzar de fase o de tocar `ARCHITECTURE.md`

Ejecutar en consola, en este orden, después de cada fase:

```bash
python3 -m compileall -q lcsa tests tools
python3 -m unittest discover -s tests -v
git diff --check
```

Los tres comandos deben terminar sin errores (la suite en `OK`, sin espacios en blanco
conflictivos) antes de considerar una fase "cerrada". Solo cuando las fases A–G estén en este
estado se debe proceder a la Fase H.

---

## 8. Checklist final para quien implemente esto

- [ ] Fase A: `schema_version` agregado y lecturas defensivas en `compare.py`/`experiment.py`.
- [ ] Fase B: nuevas funciones de recolección + `COLLECTOR_VERSION` actualizado + pruebas.
- [ ] Fase C: puerto 9090 reclasificado + finding de "100% filtered" + pruebas.
- [ ] Fase D: `findings.py` refactorizado a registro de evaluadores, sin cambiar la firma de
      `build_findings`.
- [ ] Fase E: auditoría TLS pasiva integrada + evaluador de severidad + pruebas.
- [ ] Fase F: `lcsa/safe_validation.py` (solo banner SSH) + bandera `--verify-exposure` +
      pruebas.
- [ ] Fase G: resumen ejecutivo en `report.py` + pruebas.
- [ ] Suite completa en verde (`unittest`, `compileall`, `git diff --check`).
- [ ] Fase H: `ARCHITECTURE.md` actualizado para reflejar exactamente lo implementado.
- [ ] Documentar en cada módulo nuevo: propósito, objetivo autorizado, solicitudes máximas,
      timeout, qué dato se guarda y qué dato explícitamente no se guarda (regla ya establecida
      en el proceso de colaboración del proyecto).
