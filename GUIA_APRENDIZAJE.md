# Guía de Aprendizaje — Zero-Trust, RBAC, SoD y Mínimo Privilegio

Esta guía explica los conceptos de gobierno de identidades (IAM) implementados en **auditor-rbac-zerotrust-python** con el escenario sintético de **Banco Andino Digital**.

---

## 1. Conceptos Fundamentales

### Zero Trust (NIST SP 800-207)
Modelo de seguridad que elimina la confianza implícita por estar dentro de la red corporativa. Cada solicitud de acceso debe verificarse de forma continua según:
- Identidad autenticada con controles robustos (`strong_auth_enabled`, `step_up_enabled`).
- Estado laboral y vigencia de recertificación (`last_review_days <= 180`).
- Mínimo privilegio necesario para la función.

### RBAC (Role-Based Access Control) y Mínimo Privilegio
En lugar de asignar permisos individuales a cada persona, los accesos se agrupan por **rol** (`Analista Contable`, `Especialista Tesoreria`, `Administrador IAM`, etc.). El principio de **mínimo privilegio** exige que una identidad conserve únicamente los permisos que realmente necesita y utiliza.

### Segregación de Funciones (SoD — Segregation of Duties)
Control clave de **SOX ITGC** e **ISO 27001** que impide que una sola persona controle dos pasos críticos de un proceso de alto riesgo. En este proyecto, `SOD_MATRIX` detecta cuatro pares tóxicos:
1. `CREATE_VENDOR` + `APPROVE_PAYMENT` (fraude de pagos).
2. `WRITE_PROD_CODE` + `DEPLOY_PROD_RELEASE` (despliegue no segregado).
3. `INITIATE_WIRE` + `RECONCILE_LEDGER` (encubrimiento contable).
4. `GRANT_IAM_ROLE` + `READ_AUDIT_LOGS` (auto-supervisión de privilegios IAM).

### Privilege Creep y Cuentas Zombie
- **Privilege Creep**: acumulación progresiva de permisos heredados por cambios de puesto o proyectos temporales. Se mide como la proporción de permisos sin uso en los últimos 90 días (`>= 40%`).
- **Cuentas Zombie / Huérfanas**: identidades de personas dadas de baja (`terminated`) que aún conservan accesos, o cuentas activas sin inicio de sesión por más de 90 días.

---

## 2. Cómo Leer las Métricas del Auditor

- **IAM Health Score (0–100, grados A–F)**: resume la postura global penalizando el riesgo promedio por identidad y la densidad de hallazgos `CRITICAL`.
- **Precision / Recall / F1**: comparan las detecciones del motor contra las etiquetas sintéticas `gt_*` generadas en `src/data_generator.py`.
- **Simulación Post-Remediación**: aplica automáticamente las revocaciones recomendadas, activa `strong_auth_enabled` / `step_up_enabled` en cuentas privilegiadas y renueva recertificaciones vencidas para cuantificar la mejora real en puntos.

---

## 3. 6 Preguntas de Entrevista (con Respuestas Técnicas)

### P1. ¿Por qué RBAC por sí solo no garantiza el cumplimiento de Zero Trust?
**Respuesta:** RBAC simplifica la asignación inicial de permisos por rol, pero no valida el contexto continuo (estado laboral, uso real en los últimos 90 días, autenticación robusta ni vigencia de recertificación). Zero Trust añade verificación continua, controles `step_up_enabled` y revisión periódica sobre el modelo RBAC.

### P2. ¿Cómo priorizarías la remediación si encuentras cientos de hallazgos IAM en un banco?
**Respuesta:** Primero se corrigen los hallazgos `CRITICAL` con mayor impacto de fraude o compromiso operativo: cuentas `terminated` con permisos activos (`ZMB-001`), conflictos SoD en tesorería/pagos/despliegues (`SOD-001` a `SOD-003`) y privilegios sin autenticación robusta (`ZT-001`). Luego se abordan recertificaciones vencidas e inactividad (`HIGH`), y finalmente el `Privilege Creep` (`MEDIUM`).

### P3. ¿Qué diferencia existe entre una cuenta *break-glass* y un hallazgo de privilegio excesivo?
**Respuesta:** Una cuenta *break-glass* es un acceso de emergencia aprobado formalmente, monitoreado y protegido con autenticación robusta y revisiones frecuentes (`last_review_days` corto). No se elimina automáticamente porque es necesaria para continuidad operativa, pero se mantiene bajo control estricto y trazabilidad reforzada.

### P4. ¿Por qué es peligroso el par `GRANT_IAM_ROLE` + `READ_AUDIT_LOGS`?
**Respuesta:** Porque permite que un administrador cree o eleve privilegios y al mismo tiempo supervise (o encubra) la detección de sus propias acciones. Separar la administración de roles del monitoreo/auditoría preserva la independencia exigida por ISO 27001 y NIST SP 800-207.

### P5. ¿Cómo evitas que la generación de reportes HTML introduzca vulnerabilidades XSS?
**Respuesta:** Escapando toda cadena dinámica proveniente de los datos de entrada (IDs de usuario, departamentos, roles, mensajes de detalle) con `html.escape(str(value), quote=True)` antes de insertarla en la plantilla HTML, y validándolo con pruebas automatizadas en `pytest`.

### P6. ¿Por qué este auditor usa un exit code `2` con `--fail-on-critical`?
**Respuesta:** Permite integrarlo como *quality/security gate* en pipelines CI/CD: si una ejecución detecta conflictos `CRITICAL` sin mitigar, el proceso finaliza con código distinto de cero (`2`) para bloquear la promoción o alertar automáticamente al equipo de gobierno IAM.
