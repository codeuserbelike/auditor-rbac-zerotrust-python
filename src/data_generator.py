"""Generador deterministico de directorio IAM/RBAC sintetico (Banco Andino Digital).

Produce identidades sinteticas de empleados y cuentas de servicio con
derechos de acceso (entitlements), estado laboral, telemetria de uso a 90 dias
y etiquetas ground-truth para validar precision y recall del auditor.
"""

from __future__ import annotations

from dataclasses import dataclass
import random
from typing import Any

import pandas as pd

DEPARTMENTS: tuple[str, ...] = (
    "Tesoreria",
    "Operaciones Core",
    "Ingenieria Plataforma",
    "Seguridad IAM",
    "Riesgo y Cumplimiento",
    "Finanzas y Contabilidad",
    "Banca Digital",
)

ROLE_CATALOG: dict[str, dict[str, Any]] = {
    "Analista Lectura Riesgo": {
        "department": "Riesgo y Cumplimiento",
        "baseline": ["READ_RISK_REPORT", "READ_CUSTOMER_SUMMARY", "EXPORT_COMPLIANCE_CSV"],
        "privileged": False,
    },
    "Especialista Tesoreria": {
        "department": "Tesoreria",
        "baseline": ["INITIATE_WIRE", "VIEW_LIQUIDITY", "READ_CUSTOMER_SUMMARY"],
        "privileged": True,
    },
    "Analista Contable": {
        "department": "Finanzas y Contabilidad",
        "baseline": ["RECONCILE_LEDGER", "READ_GL_REPORTS", "EXPORT_COMPLIANCE_CSV"],
        "privileged": False,
    },
    "Gestor Proveedores": {
        "department": "Finanzas y Contabilidad",
        "baseline": ["CREATE_VENDOR", "VIEW_INVOICES", "READ_GL_REPORTS"],
        "privileged": True,
    },
    "Aprobador Pagos": {
        "department": "Tesoreria",
        "baseline": ["APPROVE_PAYMENT", "VIEW_INVOICES", "VIEW_LIQUIDITY"],
        "privileged": True,
    },
    "Ingeniero Backend": {
        "department": "Ingenieria Plataforma",
        "baseline": ["WRITE_PROD_CODE", "READ_APP_LOGS", "VIEW_CI_PIPELINE"],
        "privileged": True,
    },
    "Operador Release": {
        "department": "Ingenieria Plataforma",
        "baseline": ["DEPLOY_PROD_RELEASE", "READ_APP_LOGS", "VIEW_CI_PIPELINE"],
        "privileged": True,
    },
    "Administrador IAM": {
        "department": "Seguridad IAM",
        "baseline": ["GRANT_IAM_ROLE", "REVOKE_IAM_ROLE", "VIEW_DIRECTORY"],
        "privileged": True,
    },
    "Auditor Seguridad": {
        "department": "Seguridad IAM",
        "baseline": ["READ_AUDIT_LOGS", "VIEW_DIRECTORY", "EXPORT_COMPLIANCE_CSV"],
        "privileged": True,
    },
    "Operador Core Bancario": {
        "department": "Operaciones Core",
        "baseline": ["EXECUTE_BATCH_JOB", "READ_CORE_STATUS", "READ_CUSTOMER_SUMMARY"],
        "privileged": True,
    },
    "Ingeniero Banca Digital": {
        "department": "Banca Digital",
        "baseline": ["READ_APP_LOGS", "VIEW_CI_PIPELINE", "READ_CUSTOMER_SUMMARY"],
        "privileged": False,
    },
    "Cuenta Servicio Batch": {
        "department": "Operaciones Core",
        "baseline": ["EXECUTE_BATCH_JOB", "READ_CORE_STATUS"],
        "privileged": True,
    },
}

EXTRA_ENTITLEMENTS: tuple[str, ...] = (
    "EXPORT_COMPLIANCE_CSV",
    "READ_RISK_REPORT",
    "READ_GL_REPORTS",
    "VIEW_INVOICES",
    "READ_APP_LOGS",
    "VIEW_CI_PIPELINE",
    "READ_CUSTOMER_SUMMARY",
    "VIEW_LIQUIDITY",
    "READ_CORE_STATUS",
    "VIEW_DIRECTORY",
)

PRIVILEGED_ENTITLEMENTS: frozenset[str] = frozenset(
    {
        "CREATE_VENDOR",
        "APPROVE_PAYMENT",
        "WRITE_PROD_CODE",
        "DEPLOY_PROD_RELEASE",
        "INITIATE_WIRE",
        "RECONCILE_LEDGER",
        "GRANT_IAM_ROLE",
        "REVOKE_IAM_ROLE",
        "READ_AUDIT_LOGS",
        "EXECUTE_BATCH_JOB",
    }
)

FIRST_NAMES: tuple[str, ...] = (
    "Camila",
    "Mateo",
    "Valentina",
    "Sebastian",
    "Lucia",
    "Daniel",
    "Sofia",
    "Andres",
    "Mariana",
    "Julian",
    "Isabella",
    "Tomas",
    "Gabriela",
    "Diego",
    "Paula",
    "Nicolas",
)

LAST_NAMES: tuple[str, ...] = (
    "Vargas",
    "Mendoza",
    "Salazar",
    "Pineda",
    "Rojas",
    "Castro",
    "Herrera",
    "Navarro",
    "Duarte",
    "Paredes",
    "Jimenez",
    "Cardenas",
    "Morales",
    "Quintero",
    "Suarez",
    "Beltran",
)


@dataclass(frozen=True)
class GroundTruthSummary:
    """Resumen de riesgos sinteticos inyectados para validar metricas."""

    total_identities: int
    sod_injected: int
    creep_injected: int
    zombie_injected: int
    auth_gap_injected: int
    compliant_controls: int
    break_glass_controls: int


def _pick_unique(pool: tuple[str, ...], existing: set[str], count: int, rng: random.Random) -> list[str]:
    candidates = [item for item in pool if item not in existing]
    if not candidates:
        return []
    return rng.sample(candidates, k=min(count, len(candidates)))


def generate_synthetic_directory(
    total_identities: int = 350,
    seed: int = 42,
) -> tuple[pd.DataFrame, GroundTruthSummary]:
    """Genera un directorio IAM sintetico y deterministic con riesgos etiquetados.

    Args:
        total_identities: Numero total de identidades a generar (>= 50).
        seed: Semilla deterministica para reproducibilidad.

    Returns:
        Tupla con el DataFrame de identidades y el resumen ground-truth.
    """
    if total_identities < 50:
        raise ValueError("total_identities debe ser al menos 50 para un muestreo representativo.")

    rng = random.Random(seed)  # noqa: S311  # nosec B311 - datos sinteticos deterministicos
    role_names = list(ROLE_CATALOG.keys())
    records: list[dict[str, Any]] = []

    sod_pairs_injection: tuple[tuple[str, str, str], ...] = (
        ("CREATE_VENDOR", "APPROVE_PAYMENT", "Finanzas y Contabilidad"),
        ("WRITE_PROD_CODE", "DEPLOY_PROD_RELEASE", "Ingenieria Plataforma"),
        ("INITIATE_WIRE", "RECONCILE_LEDGER", "Tesoreria"),
        ("GRANT_IAM_ROLE", "READ_AUDIT_LOGS", "Seguridad IAM"),
    )

    sod_count = 0
    creep_count = 0
    zombie_count = 0
    auth_gap_count = 0
    compliant_count = 0
    break_glass_count = 0

    for idx in range(total_identities):
        user_id = f"USR-{1001 + idx}"
        is_service_account = idx % 17 == 0
        if is_service_account:
            role_name = "Cuenta Servicio Batch"
            display_name = f"svc-batch-{idx + 1:03d}"
            account_type = "service_account"
        else:
            role_name = rng.choice(role_names[:-1])
            display_name = f"{rng.choice(FIRST_NAMES)} {rng.choice(LAST_NAMES)}"
            account_type = "human"

        role_info = ROLE_CATALOG[role_name]
        department = role_info["department"]
        assigned: list[str] = list(role_info["baseline"])
        employment_status = "active"
        days_since_last_login = rng.randint(0, 32)
        strong_auth_enabled = True
        step_up_enabled = True
        is_break_glass = False
        last_review_days = rng.randint(12, 120)
        credential_age_days = rng.randint(10, 75)

        gt_sod = False
        gt_creep = False
        gt_zombie = False
        gt_auth_gap = False

        # Controles break-glass aprobados y auditados (8 cuentas)
        if 0 < idx <= 8 and not is_service_account:
            is_break_glass = True
            role_name = "Administrador IAM"
            department = "Seguridad IAM"
            assigned = ["GRANT_IAM_ROLE", "REVOKE_IAM_ROLE", "VIEW_DIRECTORY"]
            days_since_last_login = rng.randint(1, 25)
            strong_auth_enabled = True
            step_up_enabled = True
            last_review_days = rng.randint(10, 45)
            credential_age_days = rng.randint(5, 30)
            break_glass_count += 1
            compliant_count += 1
        # Inyeccion controlada de conflictos SoD (~10% del directorio)
        elif idx % 10 == 1 and not is_service_account:
            p1, p2, dep = sod_pairs_injection[(idx // 10) % len(sod_pairs_injection)]
            department = dep
            ent_set = set(assigned)
            ent_set.add(p1)
            ent_set.add(p2)
            assigned = sorted(ent_set)
            gt_sod = True
            sod_count += 1
            # Algunas identidades SoD tambien presentan brechas de revision
            if (idx // 10) % 3 == 0:
                last_review_days = rng.randint(195, 310)
                gt_auth_gap = True
                auth_gap_count += 1
        # Inyeccion de Privilege Creep (~14% de identidades)
        elif idx % 7 == 2:
            extras = _pick_unique(EXTRA_ENTITLEMENTS, set(assigned), rng.randint(3, 5), rng)
            assigned = sorted(set(assigned).union(extras))
            gt_creep = True
            creep_count += 1
        # Inyeccion de cuentas Zombie / Huerfanas (~9%)
        elif idx % 11 == 3:
            if (idx // 11) % 2 == 0 and not is_service_account:
                employment_status = "terminated"
                days_since_last_login = rng.randint(18, 165)
            else:
                employment_status = "active" if not is_service_account else "active"
                days_since_last_login = rng.randint(98, 260)
            gt_zombie = True
            zombie_count += 1
        # Inyeccion de brechas Zero-Trust (autenticacion robusta o revision vencida) (~11%)
        elif idx % 9 == 4:
            if not any(e in PRIVILEGED_ENTITLEMENTS for e in assigned):
                assigned = sorted(set(assigned).union({"EXECUTE_BATCH_JOB"}))
            if (idx // 9) % 2 == 0:
                strong_auth_enabled = False
                step_up_enabled = False
                credential_age_days = rng.randint(110, 240)
            else:
                last_review_days = rng.randint(190, 360)
            gt_auth_gap = True
            auth_gap_count += 1
        # Combinaciones realistas de doble riesgo (creep + auth_gap)
        elif idx % 23 == 5:
            extras = _pick_unique(EXTRA_ENTITLEMENTS, set(assigned), 4, rng)
            assigned = sorted(set(assigned).union(extras))
            gt_creep = True
            creep_count += 1
            if any(e in PRIVILEGED_ENTITLEMENTS for e in assigned):
                strong_auth_enabled = False
                step_up_enabled = False
                gt_auth_gap = True
                auth_gap_count += 1
        else:
            # Poblacion de control limpia y cumplidora
            if idx % 13 == 0 and not is_service_account:
                employment_status = "on_leave"
                days_since_last_login = rng.randint(15, 60)
            compliant_count += 1

        # Telemetria de uso en los ultimos 90 dias
        if gt_creep:
            keep_count = max(1, int(len(assigned) * 0.4))
            used_90d = sorted(rng.sample(assigned, k=keep_count))
        elif gt_zombie and days_since_last_login > 90:
            used_90d = []
        else:
            used_90d = sorted(assigned)

        records.append(
            {
                "user_id": user_id,
                "display_name": display_name,
                "account_type": account_type,
                "role": role_name,
                "department": department,
                "employment_status": employment_status,
                "days_since_last_login": days_since_last_login,
                "strong_auth_enabled": strong_auth_enabled,
                "step_up_enabled": step_up_enabled,
                "credential_age_days": credential_age_days,
                "is_break_glass": is_break_glass,
                "last_review_days": last_review_days,
                "assigned_entitlements": assigned,
                "entitlements_used_90d": used_90d,
                "gt_sod": gt_sod,
                "gt_creep": gt_creep,
                "gt_zombie": gt_zombie,
                "gt_auth_gap": gt_auth_gap,
            }
        )

    df = pd.DataFrame(records)
    summary = GroundTruthSummary(
        total_identities=total_identities,
        sod_injected=sod_count,
        creep_injected=creep_count,
        zombie_injected=zombie_count,
        auth_gap_injected=auth_gap_count,
        compliant_controls=compliant_count,
        break_glass_controls=break_glass_count,
    )
    return df, summary
