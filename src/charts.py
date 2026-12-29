"""Generacion de graficos ejecutivos en tema oscuro de alta resolucion."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

BG_DARK = "#0f172a"
PANEL_DARK = "#1e293b"
TEXT_LIGHT = "#f8fafc"
TEXT_MUTED = "#94a3b8"
GRID_COLOR = "#334155"

COLOR_CRITICAL = "#ef4444"
COLOR_HIGH = "#f59e0b"
COLOR_MEDIUM = "#38bdf8"
COLOR_OK = "#22c55e"
COLOR_ACCENT = "#818cf8"


def _apply_dark_style(fig: plt.Figure, ax: plt.Axes) -> None:
    fig.patch.set_facecolor(BG_DARK)
    ax.set_facecolor(PANEL_DARK)
    ax.tick_params(colors=TEXT_LIGHT, labelsize=9.5)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("left", "bottom"):
        ax.spines[spine].set_color(GRID_COLOR)
    ax.grid(color=GRID_COLOR, linestyle="--", linewidth=0.6, alpha=0.65)
    ax.set_axisbelow(True)


def generate_audit_charts(audit_result: dict[str, Any], output_dir: Path) -> list[Path]:
    """Genera los 3 PNGs de auditoria en docs/img/."""
    output_dir.mkdir(parents=True, exist_ok=True)
    generated: list[Path] = []

    generated.append(_chart_findings_by_category(audit_result, output_dir))
    generated.append(_chart_department_sod_risk(audit_result, output_dir))
    generated.append(_chart_remediation_impact(audit_result, output_dir))
    return generated


def _chart_findings_by_category(audit_result: dict[str, Any], output_dir: Path) -> Path:
    breakdown: dict[str, dict[str, int]] = audit_result["category_breakdown"]
    order = [
        "Zero-Trust Auth Gap",
        "Privilege Creep",
        "SoD Toxic Combination",
        "Zombie / Orphan Account",
    ]
    labels = [cat for cat in order if cat in breakdown]
    label_map = {
        "Zero-Trust Auth Gap": "Brechas Zero-Trust\n(Auth / Revision)",
        "Privilege Creep": "Privilege Creep\n(Permisos sin uso)",
        "SoD Toxic Combination": "Conflictos SoD\n(Pares toxicos)",
        "Zombie / Orphan Account": "Cuentas Zombie\n(Bajas / Inactivas)",
    }
    display_labels = [label_map.get(c, c) for c in labels]

    critical = np.array([breakdown[c]["CRITICAL"] for c in labels])
    high = np.array([breakdown[c]["HIGH"] for c in labels])
    medium = np.array([breakdown[c]["MEDIUM"] for c in labels])

    y = np.arange(len(labels))
    fig, ax = plt.subplots(figsize=(10.5, 5.8), dpi=180)
    _apply_dark_style(fig, ax)

    b1 = ax.barh(y, critical, color=COLOR_CRITICAL, height=0.56, label="CRITICAL")
    b2 = ax.barh(y, high, left=critical, color=COLOR_HIGH, height=0.56, label="HIGH")
    b3 = ax.barh(y, medium, left=critical + high, color=COLOR_MEDIUM, height=0.56, label="MEDIUM")

    totals = critical + high + medium
    max_total = int(totals.max()) if len(totals) > 0 else 10
    for idx, total in enumerate(totals):
        ax.text(
            total + max_total * 0.018,
            y[idx],
            f"{int(total)}",
            va="center",
            ha="left",
            color=TEXT_LIGHT,
            fontsize=10,
            fontweight="bold",
        )

    for bars in (b1, b2, b3):
        for bar in bars:
            width = bar.get_width()
            if width >= max_total * 0.07:
                ax.text(
                    bar.get_x() + width / 2.0,
                    bar.get_y() + bar.get_height() / 2.0,
                    f"{int(width)}",
                    va="center",
                    ha="center",
                    color="#0f172a",
                    fontsize=8.5,
                    fontweight="bold",
                )

    ax.set_yticks(y)
    ax.set_yticklabels(display_labels, fontsize=9.8, color=TEXT_LIGHT)
    ax.invert_yaxis()
    ax.set_xlim(0, max_total * 1.18)
    ax.set_xlabel("Numero de hallazgos", color=TEXT_LIGHT, fontsize=10, labelpad=8)
    ax.set_title(
        "Hallazgos IAM / RBAC por Categoria y Severidad (Banco Andino Digital)",
        color=TEXT_LIGHT,
        fontsize=12.5,
        fontweight="bold",
        pad=14,
    )
    fig.text(
        0.5,
        0.015,
        f"Total identidades auditadas: {audit_result['total_identities']}  |  Total hallazgos: {audit_result['total_findings']}  |  Estandares: NIST 800-207, ISO 27001, SOX ITGC",
        ha="center",
        color=TEXT_MUTED,
        fontsize=8.5,
    )
    ax.legend(
        loc="lower right",
        facecolor=BG_DARK,
        edgecolor=GRID_COLOR,
        labelcolor=TEXT_LIGHT,
        fontsize=9,
    )
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    out_path = output_dir / "01_hallazgos_rbac_por_categoria.png"
    fig.savefig(out_path, dpi=180, facecolor=BG_DARK)
    plt.close(fig)
    return out_path


def _chart_department_sod_risk(audit_result: dict[str, Any], output_dir: Path) -> Path:
    dept_rows: list[dict[str, Any]] = audit_result["department_summary"]
    depts = [row["department"] for row in dept_rows]
    avg_risk = [row["avg_risk_score"] for row in dept_rows]
    sod_conflicts = [row["sod_conflicts"] for row in dept_rows]

    x = np.arange(len(depts))
    fig, ax1 = plt.subplots(figsize=(11.2, 6.0), dpi=180)
    _apply_dark_style(fig, ax1)

    bars = ax1.bar(x - 0.18, avg_risk, width=0.36, color=COLOR_ACCENT, label="Riesgo Promedio (0-100)")
    ax1.set_ylabel("Riesgo Promedio por Identidad (0-100)", color=COLOR_ACCENT, fontsize=9.8)
    ax1.set_ylim(0, max(avg_risk) * 1.28 if avg_risk else 100)
    ax1.set_xticks(x)
    ax1.set_xticklabels(depts, rotation=22, ha="right", fontsize=9.2, color=TEXT_LIGHT)

    for bar, val in zip(bars, avg_risk):
        ax1.text(
            bar.get_x() + bar.get_width() / 2.0,
            bar.get_height() + max(avg_risk) * 0.025,
            f"{val:.1f}",
            ha="center",
            va="bottom",
            color=TEXT_LIGHT,
            fontsize=8.5,
            fontweight="bold",
        )

    ax2 = ax1.twinx()
    ax2.spines["top"].set_visible(False)
    ax2.spines["left"].set_visible(False)
    ax2.spines["right"].set_color(GRID_COLOR)
    ax2.spines["bottom"].set_color(GRID_COLOR)
    ax2.tick_params(colors=COLOR_CRITICAL, labelsize=9)

    bars2 = ax2.bar(
        x + 0.18,
        sod_conflicts,
        width=0.36,
        color=COLOR_CRITICAL,
        label="Conflictos SoD (cantidad)",
    )
    ax2.set_ylabel("Conflictos SoD Detectados", color=COLOR_CRITICAL, fontsize=9.8)
    max_sod = max(sod_conflicts) if sod_conflicts and max(sod_conflicts) > 0 else 5
    ax2.set_ylim(0, max_sod * 1.32)

    for bar, val in zip(bars2, sod_conflicts):
        ax2.text(
            bar.get_x() + bar.get_width() / 2.0,
            bar.get_height() + max_sod * 0.025,
            f"{val}",
            ha="center",
            va="bottom",
            color=COLOR_CRITICAL,
            fontsize=8.5,
            fontweight="bold",
        )

    ax1.set_title(
        "Riesgo Promedio y Conflictos SoD por Departamento Bancario",
        color=TEXT_LIGHT,
        fontsize=12.5,
        fontweight="bold",
        pad=14,
    )

    h1, l1 = ax1.get_legend_handles_labels()
    h2, l2 = ax2.get_legend_handles_labels()
    ax1.legend(
        h1 + h2,
        l1 + l2,
        loc="upper right",
        facecolor=BG_DARK,
        edgecolor=GRID_COLOR,
        labelcolor=TEXT_LIGHT,
        fontsize=9,
    )
    fig.text(
        0.5,
        0.015,
        "Los departamentos con pares toxicos (Tesoreria, Finanzas, Ingenieria, IAM) concentran mayor exposicion SOX ITGC.",
        ha="center",
        color=TEXT_MUTED,
        fontsize=8.5,
    )
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    out_path = output_dir / "02_riesgo_sod_por_departamento.png"
    fig.savefig(out_path, dpi=180, facecolor=BG_DARK)
    plt.close(fig)
    return out_path


def _chart_remediation_impact(audit_result: dict[str, Any], output_dir: Path) -> Path:
    pre = audit_result["pre_remediation"]
    post = audit_result["post_remediation"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.8, 5.4), dpi=180)
    fig.patch.set_facecolor(BG_DARK)

    for ax in (ax1, ax2):
        _apply_dark_style(fig, ax)

    # Panel 1: IAM Health Score
    stages = ["Antes de\nRemediacion", "Despues de\nRemediacion"]
    scores = [pre["health_score"], post["health_score"]]
    colors_score = [COLOR_HIGH if pre["health_score"] >= 50 else COLOR_CRITICAL, COLOR_OK]
    b1 = ax1.bar(stages, scores, width=0.52, color=colors_score)
    ax1.set_ylim(0, 112)
    ax1.set_ylabel("IAM Health Score (0-100)", color=TEXT_LIGHT, fontsize=9.8)
    ax1.set_title("IAM Health Score (Grado A-F)", color=TEXT_LIGHT, fontsize=11.2, fontweight="bold", pad=10)
    grades = [pre["grade"], post["grade"]]
    for bar, val, grade in zip(b1, scores, grades):
        ax1.text(
            bar.get_x() + bar.get_width() / 2.0,
            bar.get_height() + 2.5,
            f"{val:.1f} ({grade})",
            ha="center",
            va="bottom",
            color=TEXT_LIGHT,
            fontsize=10.5,
            fontweight="bold",
        )

    # Panel 2: % Cuentas sobre-privilegiadas
    over_vals = [pre["over_privileged_pct"], post["over_privileged_pct"]]
    b2 = ax2.bar(stages, over_vals, width=0.52, color=[COLOR_CRITICAL, COLOR_OK])
    ax2.set_ylim(0, max(over_vals) * 1.32 + 5)
    ax2.set_ylabel("% Identidades Sobre-Privilegiadas", color=TEXT_LIGHT, fontsize=9.8)
    ax2.set_title("Reduccion de Sobre-Privilegio", color=TEXT_LIGHT, fontsize=11.2, fontweight="bold", pad=10)
    for bar, val in zip(b2, over_vals):
        ax2.text(
            bar.get_x() + bar.get_width() / 2.0,
            bar.get_height() + max(over_vals) * 0.03 + 0.6,
            f"{val:.1f}%",
            ha="center",
            va="bottom",
            color=TEXT_LIGHT,
            fontsize=10.5,
            fontweight="bold",
        )

    fig.suptitle(
        "Impacto de Remediacion Least-Privilege y Zero-Trust",
        color=TEXT_LIGHT,
        fontsize=13,
        fontweight="bold",
        y=0.97,
    )
    fig.text(
        0.5,
        0.02,
        (
            f"Mejora neta: +{audit_result['risk_reduction_points']:.1f} puntos en IAM Health Score  |  "
            f"Permisos revocados en simulacion: {audit_result['recommended_entitlement_revocations']}"
        ),
        ha="center",
        color=TEXT_MUTED,
        fontsize=8.8,
    )
    fig.tight_layout(rect=(0, 0.05, 1, 0.92))
    out_path = output_dir / "03_impacto_remediacion_zerotrust.png"
    fig.savefig(out_path, dpi=180, facecolor=BG_DARK)
    plt.close(fig)
    return out_path
