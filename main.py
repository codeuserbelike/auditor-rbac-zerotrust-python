"""CLI principal del Auditor Zero-Trust, RBAC Least-Privilege y SoD."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from src.charts import generate_audit_charts
from src.data_generator import generate_synthetic_directory
from src.html_report import render_html_report
from src.rbac_auditor import run_rbac_audit


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Auditor Zero-Trust, RBAC Least-Privilege y SoD (Banco Andino Digital)."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("reports"),
        help="Directorio de salida para resumen JSON y reporte HTML.",
    )
    parser.add_argument(
        "--charts-dir",
        type=Path,
        default=Path("docs/img"),
        help="Directorio de salida para los graficos PNG.",
    )
    parser.add_argument(
        "--identities",
        type=int,
        default=350,
        help="Numero de identidades sinteticas a generar.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Semilla deterministica para la generacion de datos.",
    )
    parser.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="Retorna codigo de salida 2 si existen hallazgos CRITICAL.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    directory_df, gt_summary = generate_synthetic_directory(
        total_identities=args.identities,
        seed=args.seed,
    )
    audit_result = run_rbac_audit(directory_df)
    audit_result["ground_truth_summary"] = {
        "total_identities": gt_summary.total_identities,
        "sod_injected": gt_summary.sod_injected,
        "creep_injected": gt_summary.creep_injected,
        "zombie_injected": gt_summary.zombie_injected,
        "auth_gap_injected": gt_summary.auth_gap_injected,
        "compliant_controls": gt_summary.compliant_controls,
        "break_glass_controls": gt_summary.break_glass_controls,
    }

    args.output_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.output_dir / "resumen_rbac.json"
    html_path = args.output_dir / "reporte_rbac.html"

    json_path.write_text(
        json.dumps(audit_result, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    render_html_report(audit_result, html_path)
    chart_paths = generate_audit_charts(audit_result, args.charts_dir)

    pre = audit_result["pre_remediation"]
    post = audit_result["post_remediation"]
    sev = audit_result["severity_totals"]
    print(f"[OK] Identidades auditadas: {audit_result['total_identities']}")
    print(
        f"[OK] Hallazgos: {audit_result['total_findings']} "
        f"(CRITICAL={sev['CRITICAL']}, HIGH={sev['HIGH']}, MEDIUM={sev['MEDIUM']})"
    )
    print(
        f"[OK] IAM Health Score: {pre['health_score']} ({pre['grade']}) -> "
        f"{post['health_score']} ({post['grade']}) [+{audit_result['risk_reduction_points']} pts]"
    )
    print(f"[OK] JSON: {json_path}")
    print(f"[OK] HTML: {html_path}")
    print(f"[OK] Charts: {len(chart_paths)} PNGs en {args.charts_dir}")

    if args.fail_on_critical and sev["CRITICAL"] > 0:
        print(
            f"[ALERTA] {sev['CRITICAL']} hallazgos CRITICAL detectados (--fail-on-critical).",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
