"""Motor de auditoria Zero-Trust, RBAC Least-Privilege y SoD.

Implementa matriz declarativa de conflictos de Segregacion de Funciones (SoD),
deteccion de cuentas zombie/huerfanas, calculo de privilege creep, brechas de
autenticacion robusta (NIST SP 800-207), puntuacion de riesgo por identidad,
IAM Health Score global y simulacion de remediacion.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pandas as pd

from src.data_generator import PRIVILEGED_ENTITLEMENTS

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 42,
    "HIGH": 26,
    "MEDIUM": 14,
}

SOD_MATRIX: tuple[dict[str, str], ...] = (
    {
        "rule_id": "SOD-001",
        "entitlement_a": "CREATE_VENDOR",
        "entitlement_b": "APPROVE_PAYMENT",
        "severity": "CRITICAL",
        "control": "SOX-ITGC-AP01",
        "description": "Fraude de pagos: crear proveedor y aprobar desembolso con la misma identidad.",
        "revoke_suggestion": "APPROVE_PAYMENT",
    },
    {
        "rule_id": "SOD-002",
        "entitlement_a": "WRITE_PROD_CODE",
        "entitlement_b": "DEPLOY_PROD_RELEASE",
        "severity": "CRITICAL",
        "control": "ISO-27001-A.8.31",
        "description": "Despliegue no segregado: escribir codigo productivo y liberarlo a produccion.",
        "revoke_suggestion": "DEPLOY_PROD_RELEASE",
    },
    {
        "rule_id": "SOD-003",
        "entitlement_a": "INITIATE_WIRE",
        "entitlement_b": "RECONCILE_LEDGER",
        "severity": "CRITICAL",
        "control": "SOX-ITGC-TR04",
        "description": "Encubrimiento contable: iniciar transferencias y conciliar el libro mayor.",
        "revoke_suggestion": "RECONCILE_LEDGER",
    },
    {
        "rule_id": "SOD-004",
        "entitlement_a": "GRANT_IAM_ROLE",
        "entitlement_b": "READ_AUDIT_LOGS",
        "severity": "HIGH",
        "control": "NIST-800-207-ZT03",
        "description": "Auto-supervision IAM: asignar privilegios y consultar trazas de auditoria.",
        "revoke_suggestion": "READ_AUDIT_LOGS",
    },
)

DORMANT_DAYS_THRESHOLD = 90
ACCESS_REVIEW_DAYS_THRESHOLD = 180
PRIVILEGE_CREEP_RATIO_THRESHOLD = 0.40


@dataclass(frozen=True)
class AuditFinding:
    """Hallazgo individual generado por el motor de auditoria."""

    finding_id: str
    user_id: str
    department: str
    category: str
    severity: str
    control: str
    rule_id: str
    detail: str
    remediation_action: str
    entitlements_to_revoke: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "user_id": self.user_id,
            "department": self.department,
            "category": self.category,
            "severity": self.severity,
            "control": self.control,
            "rule_id": self.rule_id,
            "detail": self.detail,
            "remediation_action": self.remediation_action,
            "entitlements_to_revoke": list(self.entitlements_to_revoke),
        }


def _health_grade(score: float) -> str:
    if score >= 90.0:
        return "A"
    if score >= 80.0:
        return "B"
    if score >= 68.0:
        return "C"
    if score >= 52.0:
        return "D"
    return "F"


def _compute_classification_metrics(
    y_true: list[bool],
    y_pred: list[bool],
) -> dict[str, float]:
    tp = sum(1 for t, p in zip(y_true, y_pred) if t and p)
    fp = sum(1 for t, p in zip(y_true, y_pred) if not t and p)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t and not p)
    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def _audit_dataframe(df: pd.DataFrame) -> tuple[list[AuditFinding], pd.DataFrame]:
    findings: list[AuditFinding] = []
    identity_rows: list[dict[str, Any]] = []
    finding_counter = 1

    for row in df.to_dict(orient="records"):
        user_id = str(row["user_id"])
        department = str(row["department"])
        employment_status = str(row["employment_status"])
        days_since_login = int(row["days_since_last_login"])
        strong_auth = bool(row["strong_auth_enabled"])
        is_break_glass = bool(row.get("is_break_glass", False))
        last_review_days = int(row["last_review_days"])
        assigned = list(row["assigned_entitlements"])
        used_90d = set(row["entitlements_used_90d"])
        assigned_set = set(assigned)

        has_privileged = any(ent in PRIVILEGED_ENTITLEMENTS for ent in assigned_set)
        user_risk = 0
        pred_sod = False
        pred_creep = False
        pred_zombie = False
        pred_auth_gap = False
        revoke_set: set[str] = set()

        # 1. Segregacion de Funciones (SoD)
        for rule in SOD_MATRIX:
            ent_a = rule["entitlement_a"]
            ent_b = rule["entitlement_b"]
            if ent_a in assigned_set and ent_b in assigned_set:
                pred_sod = True
                sev = rule["severity"]
                user_risk += SEVERITY_WEIGHTS[sev]
                to_revoke = rule["revoke_suggestion"]
                revoke_set.add(to_revoke)
                findings.append(
                    AuditFinding(
                        finding_id=f"FND-{finding_counter:04d}",
                        user_id=user_id,
                        department=department,
                        category="SoD Toxic Combination",
                        severity=sev,
                        control=rule["control"],
                        rule_id=rule["rule_id"],
                        detail=f"Par toxico {ent_a} + {ent_b}: {rule['description']}",
                        remediation_action=f"Revocar privilegio conflictivo {to_revoke} y reasignar a segundo titular.",
                        entitlements_to_revoke=(to_revoke,),
                    )
                )
                finding_counter += 1

        # 2. Cuentas Zombie / Huerfanas
        if employment_status == "terminated" and len(assigned_set) > 0:
            pred_zombie = True
            user_risk += SEVERITY_WEIGHTS["CRITICAL"]
            revoke_set.update(assigned_set)
            findings.append(
                AuditFinding(
                    finding_id=f"FND-{finding_counter:04d}",
                    user_id=user_id,
                    department=department,
                    category="Zombie / Orphan Account",
                    severity="CRITICAL",
                    control="ISO-27001-A.5.18",
                    rule_id="ZMB-001",
                    detail=f"Identidad en estado 'terminated' conserva {len(assigned_set)} permisos activos.",
                    remediation_action="Desaprovisionar cuenta inmediatamente y revocar todos los permisos.",
                    entitlements_to_revoke=tuple(sorted(assigned_set)),
                )
            )
            finding_counter += 1
        elif employment_status == "active" and days_since_login > DORMANT_DAYS_THRESHOLD and len(assigned_set) > 0:
            pred_zombie = True
            user_risk += SEVERITY_WEIGHTS["HIGH"]
            revoke_set.update(assigned_set)
            findings.append(
                AuditFinding(
                    finding_id=f"FND-{finding_counter:04d}",
                    user_id=user_id,
                    department=department,
                    category="Zombie / Orphan Account",
                    severity="HIGH",
                    control="ISO-27001-A.5.18",
                    rule_id="ZMB-002",
                    detail=f"Cuenta inactiva por {days_since_login} dias (> {DORMANT_DAYS_THRESHOLD} dias) con permisos vigentes.",
                    remediation_action="Suspender cuenta por inactividad y exigir recertificacion de jefatura.",
                    entitlements_to_revoke=tuple(sorted(assigned_set)),
                )
            )
            finding_counter += 1

        # 3. Privilege Creep / Permisos sin uso (>= 40% sin uso en 90 dias)
        if employment_status == "active" and not pred_zombie and len(assigned_set) > 0:
            unused = sorted(assigned_set - used_90d)
            unused_ratio = len(unused) / len(assigned_set)
            if unused_ratio >= PRIVILEGE_CREEP_RATIO_THRESHOLD:
                pred_creep = True
                user_risk += SEVERITY_WEIGHTS["MEDIUM"]
                revoke_set.update(unused)
                findings.append(
                    AuditFinding(
                        finding_id=f"FND-{finding_counter:04d}",
                        user_id=user_id,
                        department=department,
                        category="Privilege Creep",
                        severity="MEDIUM",
                        control="NIST-800-207-LP01",
                        rule_id="CRP-001",
                        detail=(
                            f"{len(unused)}/{len(assigned_set)} permisos ({unused_ratio * 100:.0f}%) "
                            "sin uso en los ultimos 90 dias."
                        ),
                        remediation_action=f"Aplicar minimo privilegio revocando: {', '.join(unused)}.",
                        entitlements_to_revoke=tuple(unused),
                    )
                )
                finding_counter += 1

        # 4. Brechas Zero-Trust (autenticacion robusta o recertificacion vencida)
        if has_privileged and not strong_auth:
            pred_auth_gap = True
            user_risk += SEVERITY_WEIGHTS["CRITICAL"]
            findings.append(
                AuditFinding(
                    finding_id=f"FND-{finding_counter:04d}",
                    user_id=user_id,
                    department=department,
                    category="Zero-Trust Auth Gap",
                    severity="CRITICAL",
                    control="NIST-800-207-ZT01",
                    rule_id="ZT-001",
                    detail="Cuenta privilegiada sin autenticacion robusta (strong_auth_enabled=False).",
                    remediation_action="Exigir autenticacion robusta y step-up antes de restaurar acceso privilegiado.",
                    entitlements_to_revoke=(),
                )
            )
            finding_counter += 1

        if employment_status == "active" and last_review_days > ACCESS_REVIEW_DAYS_THRESHOLD and not is_break_glass:
            pred_auth_gap = True
            user_risk += SEVERITY_WEIGHTS["HIGH"]
            findings.append(
                AuditFinding(
                    finding_id=f"FND-{finding_counter:04d}",
                    user_id=user_id,
                    department=department,
                    category="Zero-Trust Auth Gap",
                    severity="HIGH",
                    control="ISO-27001-A.5.15",
                    rule_id="ZT-002",
                    detail=f"Revision de accesos vencida ({last_review_days} dias > {ACCESS_REVIEW_DAYS_THRESHOLD} dias).",
                    remediation_action="Ejecutar recertificacion de acceso de emergencia con el propietario del sistema.",
                    entitlements_to_revoke=(),
                )
            )
            finding_counter += 1

        clamped_risk = min(100, user_risk)
        identity_rows.append(
            {
                "user_id": user_id,
                "department": department,
                "role": row["role"],
                "employment_status": employment_status,
                "risk_score": clamped_risk,
                "over_privileged": bool(pred_sod or pred_creep or pred_zombie),
                "pred_sod": pred_sod,
                "pred_creep": pred_creep,
                "pred_zombie": pred_zombie,
                "pred_auth_gap": pred_auth_gap,
                "recommended_revocations": sorted(revoke_set),
                "gt_sod": bool(row.get("gt_sod", False)),
                "gt_creep": bool(row.get("gt_creep", False)),
                "gt_zombie": bool(row.get("gt_zombie", False)),
                "gt_auth_gap": bool(row.get("gt_auth_gap", False)),
            }
        )

    return findings, pd.DataFrame(identity_rows)


def _compute_health_score(identity_df: pd.DataFrame, findings: list[AuditFinding]) -> float:
    total = len(identity_df)
    if total == 0:
        return 100.0
    avg_risk = float(identity_df["risk_score"].mean())
    critical_count = sum(1 for f in findings if f.severity == "CRITICAL")
    critical_penalty = min(22.0, (critical_count / total) * 85.0)
    raw_score = 100.0 - (avg_risk * 1.15) - critical_penalty
    return round(max(0.0, min(100.0, raw_score)), 2)


def simulate_remediation(df: pd.DataFrame, findings: list[AuditFinding]) -> pd.DataFrame:
    """Simula la aplicacion del plan de remediacion Least-Privilege y Zero-Trust."""
    remediated = df.copy()
    revocations_by_user: dict[str, set[str]] = {}
    auth_fix_users: set[str] = set()
    review_fix_users: set[str] = set()
    suspend_users: set[str] = set()

    for finding in findings:
        if finding.entitlements_to_revoke:
            revocations_by_user.setdefault(finding.user_id, set()).update(
                finding.entitlements_to_revoke
            )
        if finding.rule_id == "ZT-001":
            auth_fix_users.add(finding.user_id)
        if finding.rule_id == "ZT-002":
            review_fix_users.add(finding.user_id)
        if finding.rule_id in {"ZMB-001", "ZMB-002"}:
            suspend_users.add(finding.user_id)

    new_assigned: list[list[str]] = []
    new_used: list[list[str]] = []
    new_strong_auth: list[bool] = []
    new_step_up: list[bool] = []
    new_review_days: list[int] = []
    new_days_login: list[int] = []

    for row in remediated.to_dict(orient="records"):
        uid = str(row["user_id"])
        to_remove = revocations_by_user.get(uid, set())
        updated_assigned = [ent for ent in row["assigned_entitlements"] if ent not in to_remove]
        updated_used = [ent for ent in row["entitlements_used_90d"] if ent in updated_assigned]

        new_assigned.append(updated_assigned)
        new_used.append(updated_used)
        new_strong_auth.append(True if uid in auth_fix_users else bool(row["strong_auth_enabled"]))
        new_step_up.append(True if uid in auth_fix_users else bool(row["step_up_enabled"]))
        new_review_days.append(7 if uid in review_fix_users else int(row["last_review_days"]))
        new_days_login.append(0 if uid in suspend_users else int(row["days_since_last_login"]))

    remediated["assigned_entitlements"] = new_assigned
    remediated["entitlements_used_90d"] = new_used
    remediated["strong_auth_enabled"] = new_strong_auth
    remediated["step_up_enabled"] = new_step_up
    remediated["last_review_days"] = new_review_days
    remediated["days_since_last_login"] = new_days_login
    return remediated


def run_rbac_audit(df: pd.DataFrame) -> dict[str, Any]:
    """Ejecuta la auditoria completa pre y post-remediacion y retorna metricas."""
    required_cols = {
        "user_id",
        "department",
        "role",
        "employment_status",
        "days_since_last_login",
        "strong_auth_enabled",
        "step_up_enabled",
        "last_review_days",
        "assigned_entitlements",
        "entitlements_used_90d",
    }
    missing = required_cols - set(df.columns)
    if missing:
        raise ValueError(f"Faltan columnas requeridas en el directorio IAM: {sorted(missing)}")

    findings, identity_df = _audit_dataframe(df)
    pre_health = _compute_health_score(identity_df, findings)
    over_priv_pre_pct = round(float(identity_df["over_privileged"].mean()) * 100.0, 2)

    remediated_df = simulate_remediation(df, findings)
    post_findings, post_identity_df = _audit_dataframe(remediated_df)
    post_health = _compute_health_score(post_identity_df, post_findings)
    over_priv_post_pct = round(float(post_identity_df["over_privileged"].mean()) * 100.0, 2)

    # Desglose por categoria y severidad
    category_counts: dict[str, dict[str, int]] = {}
    severity_totals: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
    for f in findings:
        category_counts.setdefault(f.category, {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "total": 0})
        category_counts[f.category][f.severity] += 1
        category_counts[f.category]["total"] += 1
        severity_totals[f.severity] += 1

    # Riesgo por departamento
    dept_summary: list[dict[str, Any]] = []
    for dept, group in identity_df.groupby("department"):
        dept_findings = [f for f in findings if f.department == dept]
        sod_count = sum(1 for f in dept_findings if f.category == "SoD Toxic Combination")
        dept_summary.append(
            {
                "department": str(dept),
                "identities": int(len(group)),
                "avg_risk_score": round(float(group["risk_score"].mean()), 2),
                "max_risk_score": int(group["risk_score"].max()),
                "sod_conflicts": int(sod_count),
                "total_findings": int(len(dept_findings)),
            }
        )
    dept_summary.sort(key=lambda item: item["avg_risk_score"], reverse=True)

    # Metricas de deteccion frente a ground truth (si existen columnas gt_*)
    detection_metrics: dict[str, dict[str, float]] = {}
    for label, gt_col, pred_col in (
        ("sod", "gt_sod", "pred_sod"),
        ("creep", "gt_creep", "pred_creep"),
        ("zombie", "gt_zombie", "pred_zombie"),
        ("auth_gap", "gt_auth_gap", "pred_auth_gap"),
    ):
        if gt_col in identity_df.columns:
            detection_metrics[label] = _compute_classification_metrics(
                identity_df[gt_col].astype(bool).tolist(),
                identity_df[pred_col].astype(bool).tolist(),
            )

    total_revocations = sum(len(items) for items in identity_df["recommended_revocations"])

    return {
        "organization": "Banco Andino Digital",
        "standards": ["NIST SP 800-207", "ISO 27001 A.5.15/A.5.18", "SOX ITGC"],
        "total_identities": int(len(identity_df)),
        "total_findings": int(len(findings)),
        "severity_totals": severity_totals,
        "category_breakdown": category_counts,
        "department_summary": dept_summary,
        "pre_remediation": {
            "health_score": pre_health,
            "grade": _health_grade(pre_health),
            "over_privileged_pct": over_priv_pre_pct,
            "avg_risk_score": round(float(identity_df["risk_score"].mean()), 2),
            "open_findings": int(len(findings)),
        },
        "post_remediation": {
            "health_score": post_health,
            "grade": _health_grade(post_health),
            "over_privileged_pct": over_priv_post_pct,
            "avg_risk_score": round(float(post_identity_df["risk_score"].mean()), 2),
            "open_findings": int(len(post_findings)),
        },
        "risk_reduction_points": round(post_health - pre_health, 2),
        "recommended_entitlement_revocations": int(total_revocations),
        "detection_metrics": detection_metrics,
        "findings": [f.to_dict() for f in findings],
        "top_risky_identities": (
            identity_df.sort_values(by="risk_score", ascending=False)
            .head(12)[
                [
                    "user_id",
                    "department",
                    "role",
                    "employment_status",
                    "risk_score",
                    "recommended_revocations",
                ]
            ]
            .to_dict(orient="records")
        ),
    }
