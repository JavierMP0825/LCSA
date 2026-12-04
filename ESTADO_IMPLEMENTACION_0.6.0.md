# Estado de implementación — LCSA 0.6.0

**Documento de referencia para la integración de la evaluación defensiva y el motor de pruebas controladas.**

## Qué está implementado

- Evaluación defensiva: Nmap, HTTP, Linux, hallazgos, comparación y reportes.
- Comprobaciones defensivas opcionales TLS y lectura limitada del banner SSH.
- Recolector local ampliado para firewall y señales de endurecimiento.
- Motor de pruebas controladas separado: alcance, registro explícito, motor y transporte HTTP limitado.
- Módulo incorporado `web.http.baseline`, de solo lectura.
- La integración local de las ramas `2_RAMA` y `feature/attack-engine-0.6.0` pasó 90 pruebas en la verificación registrada.

## Qué no está implementado todavía

- Módulos de explotación o autenticación, incluido SQL Injection.
- Métodos HTTP de escritura, cuerpos de solicitud o HTTPS en el transporte del motor.
- Presupuesto de tiempo duro para handlers Python arbitrarios.
- Integración de `data/attacks/*.json` en hallazgos, informes y experimentos.
- Comparación automática de fases BASELINE, ATTACK, POST_TEST y CLEANUP para resultados del motor ofensivo.

## Sobre `PROPUESTA_CAMBIOS_0.6.0.md`

Ese archivo debe tratarse como documento histórico de especificación de la rama defensiva. Algunas propuestas no coinciden exactamente con el código finalmente implementado. Para describir el comportamiento actual, prevalecen el código, las pruebas y `ARCHITECTURE.md`.

En particular:
- el escáner defensivo acepta una IP literal y no impone que sea privada;
- el motor de ataques sí restringe los objetivos a IP privadas unicast y a combinaciones IP/puerto/módulo declaradas;
- la inspección TLS descrita en la implementación es una conexión activa de solo lectura, no una auditoría pasiva;
- los resultados del motor de ataques todavía no forman parte del administrador de experimentos.

## Regla de versionado y colaboración

La versión del paquete está declarada en `lcsa/__init__.py`. La documentación general de 0.6.0 debe describir tanto el subsistema defensivo como el motor de pruebas controladas, sin atribuir capacidades futuras al código actual.

Las ramas de desarrollo originales deben conservarse. La publicación de la integración debe hacerse mediante una rama de integración y un Pull Request revisado hacia `main`.
