# Auditor Zero-Trust, RBAC Least-Privilege & Segregación de Funciones (SoD)

![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![Zero-Trust NIST SP 800-207](https://img.shields.io/badge/NIST-SP%20800--207-0f172a)
![ISO 27001](https://img.shields.io/badge/ISO%2027001-A.5.15%20%7C%20A.5.18-1e40af)
![SOX ITGC](https://img.shields.io/badge/SOX-ITGC%20SoD-b91c1c)
![Tests](https://img.shields.io/badge/pytest-9%20passed-22c55e)
![License MIT](https://img.shields.io/badge/License-MIT-blue)

Motor de auditoría de gobierno de identidades y accesos (**IAM / RBAC**) en Python alineado con **NIST SP 800-207 (Zero Trust)**, **ISO 27001 A.5.15 / A.5.18** y **SOX ITGC (Segregación de Funciones)**. Evalúa un directorio sintético determinístico de **350 identidades** (empleados y cuentas de servicio) de la entidad ficticia **Banco Andino Digital**, cuantifica el **IAM Health Score (A–F)**, genera planes accionables de revocación por mínimo privilegio y simula la mejora de postura post-remediación.

> **Nota de privacidad y cumplimiento:** El 100% de los datos son sintéticos (`seed=42`, IDs `USR-1001`..`USR-1350`). No contiene PII real ni referencias a empresas reales.

---

## Resultados Verificados (`seed=42`, 350 identidades)

| Indicador | Pre-Remediación | Post-Remediación (Simulada) | Cambio |
| --- | :---: | :---: | :---: |
| **IAM Health Score** | **71.45 (C)** | **100.0 (A)** | **+28.55 pts** |
| **Identidades sobre-privilegiadas** | 31.71% | 0.0% | -31.71 pp |
| **Riesgo promedio por identidad** | 12.58 / 100 | 0.0 / 100 | -12.58 pts |
| **Hallazgos abiertos** | 159 | 0 | -159 |
| **Permisos propuestos a revocar** | 359 | — | Aplicados en simulación |

### Desglose de Hallazgos por Categoría y Severidad

| Categoría | Control Principal | CRITICAL | HIGH | MEDIUM | Total |
| --- | --- | :---: | :---: | :---: | :---: |
| **Privilege Creep** (permisos sin uso ≥ 40% en 90d) | `NIST-800-207-LP01` | 0 | 0 | 55 | **55** |
| **Zero-Trust Auth Gap** (sin `strong_auth_enabled` / revisión > 180d) | `NIST-800-207-ZT01`, `ISO-27001-A.5.15` | 24 | 24 | 0 | **48** |
| **SoD Toxic Combination** (pares tóxicos) | `SOX-ITGC`, `ISO-27001-A.8.31`, `NIST-800-207-ZT03` | 24 | 8 | 0 | **32** |
| **Zombie / Orphan Account** (`terminated` / inactiva > 90d) | `ISO-27001-A.5.18` | 10 | 14 | 0 | **24** |
| **Total** | | **58** | **46** | **55** | **159** |

### Validación frente a Ground Truth Sintético

| Categoría | TP | FP | FN | Precision | Recall | F1 |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| `sod` | 32 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `creep` | 55 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `zombie` | 24 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `auth_gap` | 48 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |

### Exposición por Departamento

| Departamento | Identidades | Riesgo Promedio | Máximo | Conflictos SoD | Hallazgos |
| --- | :---: | :---: | :---: | :---: | :---: |
| Finanzas y Contabilidad | 55 | 15.82 | 68 | 8 | 29 |
| Tesorería | 70 | 15.23 | 68 | 8 | 35 |
| Ingeniería Plataforma | 58 | 14.17 | 68 | 8 | 27 |
| Seguridad IAM | 74 | 12.41 | 56 | 8 | 37 |
| Banca Digital | 29 | 9.59 | 42 | 0 | 11 |
| Operaciones Core | 44 | 7.73 | 42 | 0 | 14 |
| Riesgo y Cumplimiento | 20 | 5.40 | 26 | 0 | 6 |

---

## Visualizaciones

### 1. Hallazgos IAM / RBAC por Categoría y Severidad
![Hallazgos RBAC por categoría y severidad](./docs/img/01_hallazgos_rbac_por_categoria.png)

### 2. Riesgo Promedio y Conflictos SoD por Departamento
![Riesgo SoD por departamento](./docs/img/02_riesgo_sod_por_departamento.png)

### 3. Impacto de Remediación Least-Privilege y Zero-Trust
![Impacto de remediación Zero-Trust](./docs/img/03_impacto_remediacion_zerotrust.png)

---

## Arquitectura del Proyecto

```text
auditor-rbac-zerotrust-python/
├── .github/
│   ├── dependabot.yml
│   └── workflows/ci.yml
├── docs/img/
│   ├── 01_hallazgos_rbac_por_categoria.png
│   ├── 02_riesgo_sod_por_departamento.png
│   └── 03_impacto_remediacion_zerotrust.png
├── reports/
│   ├── resumen_rbac.json          # Métricas y hallazgos (versionado)
│   └── reporte_rbac.html          # Reporte HTML ejecutivo sanitizado (gitignored)
├── src/
│   ├── data_generator.py          # Directorio sintético determinístico (350 identidades)
│   ├── rbac_auditor.py            # SOD_MATRIX, detección, Health Score y simulación
│   ├── charts.py                  # 3 gráficos dark-theme de alta resolución (180 DPI)
│   └── html_report.py             # Reporte HTML con html.escape(..., quote=True)
├── tests/
│   └── test_rbac_auditor.py       # 9 pruebas pytest (SoD, zombie, creep, ZT, XSS, CLI, AST)
├── main.py                        # CLI (--output-dir, --fail-on-critical)
├── GUIA_APRENDIZAJE.md             # Guía conceptual + 6 preguntas de entrevista
├── requirements.txt
├── LICENSE
└── README.md
```

---

## Ejecución Rápida

```bash
# Ejecutar auditoría completa (genera JSON, HTML y 3 gráficos PNG)
python main.py

# Modo CI/CD gate: retorna código de salida 2 si existen hallazgos CRITICAL
python main.py --output-dir reports --fail-on-critical

# Ejecutar suite de pruebas
python -m pytest -v
```

---

## Seguridad y Calidad

- **Cero `assert` en producción:** validado por prueba AST automática en `src/` y `main.py`.
- **Protección XSS:** toda salida dinámica en `reporte_rbac.html` usa `html.escape(..., quote=True)`.
- **CI/CD hardening:** GitHub Actions con `permissions: contents: read`, Bandit (`bandit -r src main.py -ll`), ejecución de `main.py` y `pytest -v`.
- **Sin credenciales ni identificadores sensibles** en el código fuente ni en los reportes.

Para profundizar en los conceptos técnicos y preparar entrevistas de IAM / Ciberseguridad, consulta [GUIA_APRENDIZAJE.md](./GUIA_APRENDIZAJE.md).
