"""Generacion de reporte ejecutivo HTML autocontenido con escape XSS estricto."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def render_html_report(audit_result: dict[str, Any], output_path: Path) -> Path:
    """Construye y escribe el reporte HTML ejecutivo sanitizado con html.escape."""
    pre = audit_result["pre_remediation"]
    post = audit_result["post_remediation"]
    sev = audit_result["severity_totals"]

    dept_rows_html = []
    for row in audit_result["department_summary"]:
        dept_rows_html.append(
            "<tr>"
            f"<td>{_esc(row['department'])}</td>"
            f"<td>{_esc(row['identities'])}</td>"
            f"<td>{_esc(row['avg_risk_score'])}</td>"
            f"<td>{_esc(row['sod_conflicts'])}</td>"
            f"<td>{_esc(row['total_findings'])}</td>"
            "</tr>"
        )

    top_rows_html = []
    for row in audit_result["top_risky_identities"]:
        revocations = ", ".join(row["recommended_revocations"]) if row["recommended_revocations"] else "N/A (auth/review)"
        top_rows_html.append(
            "<tr>"
            f"<td><code>{_esc(row['user_id'])}</code></td>"
            f"<td>{_esc(row['department'])}</td>"
            f"<td>{_esc(row['role'])}</td>"
            f"<td>{_esc(row['employment_status'])}</td>"
            f"<td><strong>{_esc(row['risk_score'])}</strong></td>"
            f"<td>{_esc(revocations)}</td>"
            "</tr>"
        )

    findings_rows_html = []
    for f in audit_result["findings"][:40]:
        badge_cls = _esc(str(f["severity"]).lower())
        findings_rows_html.append(
            "<tr>"
            f"<td><code>{_esc(f['finding_id'])}</code></td>"
            f"<td><code>{_esc(f['user_id'])}</code></td>"
            f"<td>{_esc(f['category'])}</td>"
            f"<td><span class=\"badge {badge_cls}\">{_esc(f['severity'])}</span></td>"
            f"<td>{_esc(f['control'])}</td>"
            f"<td>{_esc(f['detail'])}</td>"
            f"<td>{_esc(f['remediation_action'])}</td>"
            "</tr>"
        )

    standards_text = " | ".join(_esc(s) for s in audit_result["standards"])

    document = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Reporte Auditoria RBAC &amp; Zero-Trust — {_esc(audit_result['organization'])}</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0f172a;
      color: #f8fafc;
      margin: 0;
      padding: 2rem;
      line-height: 1.5;
    }}
    .container {{ max-width: 1180px; margin: 0 auto; }}
    header {{ border-bottom: 1px solid #334155; padding-bottom: 1rem; margin-bottom: 1.5rem; }}
    h1 {{ margin: 0 0 0.4rem 0; font-size: 1.8rem; color: #f8fafc; }}
    .subtitle {{ color: #94a3b8; font-size: 0.95rem; margin: 0; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; margin-bottom: 2rem; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 1rem 1.2rem; }}
    .card .label {{ color: #94a3b8; font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.04em; }}
    .card .value {{ font-size: 1.7rem; font-weight: 700; margin-top: 0.35rem; color: #f8fafc; }}
    .card .sub {{ color: #cbd5e1; font-size: 0.85rem; margin-top: 0.25rem; }}
    section {{ margin-bottom: 2rem; }}
    h2 {{ font-size: 1.2rem; color: #e2e8f0; border-left: 4px solid #38bdf8; padding-left: 0.6rem; }}
    table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; font-size: 0.88rem; }}
    th, td {{ padding: 0.6rem 0.75rem; border-bottom: 1px solid #334155; text-align: left; vertical-align: top; }}
    th {{ background: #0b1220; color: #cbd5e1; font-weight: 600; }}
    code {{ color: #7dd3fc; font-size: 0.85em; }}
    .badge {{ padding: 0.15rem 0.5rem; border-radius: 999px; font-weight: 700; font-size: 0.75rem; }}
    .badge.critical {{ background: #ef4444; color: #ffffff; }}
    .badge.high {{ background: #f59e0b; color: #0f172a; }}
    .badge.medium {{ background: #38bdf8; color: #0f172a; }}
    footer {{ color: #64748b; font-size: 0.82rem; border-top: 1px solid #334155; padding-top: 1rem; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>Auditoria Zero-Trust, RBAC Least-Privilege &amp; SoD</h1>
      <p class="subtitle">{_esc(audit_result['organization'])} &middot; {standards_text}</p>
    </header>

    <div class="kpis">
      <div class="card">
        <div class="label">Identidades Auditadas</div>
        <div class="value">{_esc(audit_result['total_identities'])}</div>
        <div class="sub">Empleados y cuentas de servicio</div>
      </div>
      <div class="card">
        <div class="label">Hallazgos Totales</div>
        <div class="value">{_esc(audit_result['total_findings'])}</div>
        <div class="sub">Criticos: {_esc(sev['CRITICAL'])} | Altos: {_esc(sev['HIGH'])} | Medios: {_esc(sev['MEDIUM'])}</div>
      </div>
      <div class="card">
        <div class="label">IAM Health Pre-Remediacion</div>
        <div class="value">{_esc(pre['health_score'])} ({_esc(pre['grade'])})</div>
        <div class="sub">Sobre-privilegio: {_esc(pre['over_privileged_pct'])}%</div>
      </div>
      <div class="card">
        <div class="label">IAM Health Post-Remediacion</div>
        <div class="value">{_esc(post['health_score'])} ({_esc(post['grade'])})</div>
        <div class="sub">Mejora: +{_esc(audit_result['risk_reduction_points'])} pts</div>
      </div>
    </div>

    <section>
      <h2>Riesgo por Departamento</h2>
      <table>
        <thead>
          <tr><th>Departamento</th><th>Identidades</th><th>Riesgo Promedio</th><th>Conflictos SoD</th><th>Hallazgos</th></tr>
        </thead>
        <tbody>
          {''.join(dept_rows_html)}
        </tbody>
      </table>
    </section>

    <section>
      <h2>Top 12 Identidades de Mayor Riesgo y Plan de Revocacion</h2>
      <table>
        <thead>
          <tr><th>Usuario</th><th>Departamento</th><th>Rol</th><th>Estado</th><th>Score</th><th>Permisos a Revocar</th></tr>
        </thead>
        <tbody>
          {''.join(top_rows_html)}
        </tbody>
      </table>
    </section>

    <section>
      <h2>Muestra de Hallazgos (Primeros 40)</h2>
      <table>
        <thead>
          <tr><th>ID</th><th>Usuario</th><th>Categoria</th><th>Severidad</th><th>Control</th><th>Detalle</th><th>Remediacion</th></tr>
        </thead>
        <tbody>
          {''.join(findings_rows_html)}
        </tbody>
      </table>
    </section>

    <footer>
      Generado con datos 100% sinteticos para demostracion de portafolio de gobernanza IAM / Zero-Trust.
    </footer>
  </div>
</body>
</html>
"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(document, encoding="utf-8")
    return output_path
