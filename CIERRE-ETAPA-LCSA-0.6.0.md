# Cierre de etapa — LCSA 0.6.0

**Estado:** etapa de reconocimiento, evaluación pasiva/controlada de servicios Linux y experimento A/B de control de acceso documentados. La ejecución comparativa de 10 + 10 minutos queda preparada para el siguiente laboratorio; aún requiere ejecutarse sobre el servidor alternativo y generar los resultados reales.

## Capacidades disponibles en el snapshot revisado

- Reconocimiento de puertos/servicios con Nmap y snapshots históricos.
- Perfil Linux y correlación de exposición de red con evidencia local del host.
- Inventario read-only de listeners, servicios, firewalld, nftables/iptables, SELinux/AppArmor y servicios de endurecimiento disponibles.
- Informes HTML de evaluación y comparación entre fases.
- Módulos controlados de observación para SSH, HTTP, HTTPS/TLS, FTP/FTPS y Squid.
- Alcances explícitos por IP, puertos, módulos, límites y expiración para las ejecuciones controladas del motor.
- Captura y análisis complementarios de EVE/PCAP para el ensayo A/B incorporado en este paquete.

## Validación realizada para este paquete

Se aplicaron los nuevos scripts y su prueba unitaria sobre una copia del snapshot `LCSA-contexto-0.6.0.zip` junto con los módulos HTTP/HTTPS/FTP/Squid y el hotfix FTPS ALPN que estaban disponibles en los artefactos del proyecto.

- Compilación de `lcsa`, `tools` y `tests`: correcta.
- Suite del snapshot combinado: **135 pruebas OK**.
- Pruebas nuevas del paquete 10+10: **6 pruebas OK**.

Esta validación corresponde a los archivos materializados del proyecto, no al checkout vivo `~/LCSA` del usuario. Antes de publicar, hay que extraer el ZIP sobre el checkout real y repetir la suite allí.

## Estado del laboratorio probado

- Objetivo AlmaLinux 10.3 `192.168.77.20`: Apache HTTP/HTTPS, vsftpd/FTPS y Squid instalados y probados desde `192.168.77.45`.
- Suricata 8.0.8: servicio activo en AF_PACKET sobre `enp1s0`, EVE JSON y estadísticas escribiendo correctamente, 53,658 reglas cargadas en la validación compartida.
- Se capturó tráfico HTTP 200 y TLS 1.3 desde el cliente de laboratorio.
- PCAP HTTP/HTTPS compartido: `lcsa-suricata-validation.pcap`, SHA-256 `d1a781c4cab0180676e53c858b9b1be175708ba3b89ef2df5f15b4d63f304779`.
- Alertas SID 2200121 identificadas como tramas LLC/BPDU de STP (`01:80:C2:00:00:00`), no evidencia suficiente de ataque. Se debe conservar esa distinción en análisis posteriores.

## Lo que todavía no debe afirmarse

- No se ha ejecutado aún el ensayo A/B de 600 s + 600 s descrito en `MANUAL-EXPERIMENTO-LCSA-10x10.md`.
- No se ha probado un IPS: Suricata está operando como IDS pasivo; el rechazo de la fase protegida lo aplica firewalld.
- La correlación nueva de EVE es temporal y por par IP. Puede incluir la sonda y escaneos LCSA del mismo cliente; no atribuye causalidad individual a cada evento.
- Los resultados existentes `data/attacks/*.json` no se integran automáticamente en el gestor histórico de experimentos 0.6.0. El paquete 10+10 añade una vía de análisis complementaria, no una correlación universal de todos los ataques/defensas.
- No se ha publicado ningún commit nuevo a GitHub en esta sesión: la integración de GitHub requiere que el usuario conecte la cuenta y que se inspeccione el checkout/remote reales antes del push.

## Condiciones para cerrar y publicar

1. Extraer `LCSA-0.6.0-EXPERIMENTO-10x10-PATCH.zip` en la raíz de `~/LCSA`.
2. Ejecutar `python3 -m compileall -q lcsa tools tests` y `python3 -m unittest discover -s tests -v` en el checkout real.
3. Revisar `git status`, `git diff`, archivos staged y que `data/`, capturas y logs privados no se agreguen al commit.
4. Commit en la rama de integración correcta y push normal (`git push -u origin <rama>`); abrir PR hacia `main` si corresponde.
5. Ejecutar el manual 10+10 en otro servidor propio/autorizado, producir `experiment.json`, `analysis.json`, `report.html`, `analysis.md` e `INFORME_FINAL.md`, y preservar los PCAP con SHA-256.

El alcance de esta etapa queda reproducible y documentado, pero los resultados del experimento A/B real y la publicación GitHub siguen siendo tareas por completar.
