"""Suite de pruebas pytest para el Auditor Zero-Trust, RBAC y SoD."""

from __future__ import annotations

import ast
from pathlib import Path

import pandas as pd
import pytest

from main import main as cli_main
from src.data_generator import generate_synthetic_directory
from src.html_report import render_html_report
from src.rbac_auditor import run_rbac_audit

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _base_identity(**overrides: object) -> dict[str, object]:
    row: dict[str, object] = {
        "user_id": "USR-9001",
        "department": "Finanzas y Contabilidad",
        "role": "Analista Contable",
        "employment_status": "active",
        "days_since_last_login": 5,
        "strong_auth_enabled": True,
        "step_up_enabled": True,
        "is_break_glass": False,
        "last_review_days": 30,
        "assigned_entitlements": ["READ_GL_REPORTS", "VIEW_INVOICES"],
        "entitlements_used_90d": ["READ_GL_REPORTS", "VIEW_INVOICES"],
    }
    row.update(overrides)
    return row


def test_sod_toxic_pair_vs_compliant_split_duties() -> None:
    df = pd.DataFrame(
        [
            _base_identity(
                user_id="USR-9001",
                assigned_entitlements=["CREATE_VENDOR", "APPROVE_PAYMENT", "VIEW_INVOICES"],
                entitlements_used_90d=["CREATE_VENDOR", "APPROVE_PAYMENT", "VIEW_INVOICES"],
            ),
            _base_identity(
                user_id="USR-9002",
                assigned_entitlements=["CREATE_VENDOR", "VIEW_INVOICES"],
                entitlements_used_90d=["CREATE_VENDOR", "VIEW_INVOICES"],
            ),
            _base_identity(
                user_id="USR-9003",
                assigned_entitlements=["APPROVE_PAYMENT", "VIEW_INVOICES"],
                entitlements_used_90d=["APPROVE_PAYMENT", "VIEW_INVOICES"],
            ),
        ]
    )
    result = run_rbac_audit(df)
    sod_findings = [f for f in result["findings"] if f["category"] == "SoD Toxic Combination"]
    assert len(sod_findings) == 1
    assert sod_findings[0]["user_id"] == "USR-9001"
    assert sod_findings[0]["severity"] == "CRITICAL"


def test_zombie_terminated_and_dormant_account_detection() -> None:
    df = pd.DataFrame(
        [
            _base_identity(
                user_id="USR-9010",
                employment_status="terminated",
                days_since_last_login=20,
                assigned_entitlements=["READ_GL_REPORTS"],
                entitlements_used_90d=["READ_GL_REPORTS"],
            ),
            _base_identity(
                user_id="USR-9011",
                employment_status="active",
                days_since_last_login=130,
                assigned_entitlements=["READ_GL_REPORTS"],
                entitlements_used_90d=[],
            ),
            _base_identity(user_id="USR-9012", employment_status="active", days_since_last_login=15),
        ]
    )
    result = run_rbac_audit(df)
    zombie_findings = [f for f in result["findings"] if f["category"] == "Zombie / Orphan Account"]
    flagged_users = {f["user_id"] for f in zombie_findings}
    assert flagged_users == {"USR-9010", "USR-9011"}


def test_privilege_creep_calculation() -> None:
    df = pd.DataFrame(
        [
            _base_identity(
                user_id="USR-9020",
                assigned_entitlements=["A", "B", "C", "D", "E"],
                entitlements_used_90d=["A", "B"],  # 60% sin uso
            ),
            _base_identity(
                user_id="USR-9021",
                assigned_entitlements=["A", "B", "C", "D", "E"],
                entitlements_used_90d=["A", "B", "C", "D"],  # 20% sin uso
            ),
        ]
    )
    result = run_rbac_audit(df)
    creep_findings = [f for f in result["findings"] if f["category"] == "Privilege Creep"]
    assert len(creep_findings) == 1
    assert creep_findings[0]["user_id"] == "USR-9020"
    assert sorted(creep_findings[0]["entitlements_to_revoke"]) == ["C", "D", "E"]


def test_zerotrust_strong_auth_gap_detection() -> None:
    df = pd.DataFrame(
        [
            _base_identity(
                user_id="USR-9030",
                strong_auth_enabled=False,
                step_up_enabled=False,
                assigned_entitlements=["GRANT_IAM_ROLE", "VIEW_DIRECTORY"],
                entitlements_used_90d=["GRANT_IAM_ROLE", "VIEW_DIRECTORY"],
            ),
            _base_identity(
                user_id="USR-9031",
                strong_auth_enabled=False,
                step_up_enabled=False,
                assigned_entitlements=["READ_GL_REPORTS"],  # no privilegiado
                entitlements_used_90d=["READ_GL_REPORTS"],
            ),
        ]
    )
    result = run_rbac_audit(df)
    zt_findings = [f for f in result["findings"] if f["rule_id"] == "ZT-001"]
    assert len(zt_findings) == 1
    assert zt_findings[0]["user_id"] == "USR-9030"
    assert zt_findings[0]["severity"] == "CRITICAL"


def test_remediation_simulation_improves_health_score() -> None:
    df, _ = generate_synthetic_directory(total_identities=180, seed=42)
    result = run_rbac_audit(df)
    assert result["post_remediation"]["health_score"] > result["pre_remediation"]["health_score"]
    assert result["post_remediation"]["open_findings"] < result["pre_remediation"]["open_findings"]
    assert result["post_remediation"]["over_privileged_pct"] <= result["pre_remediation"]["over_privileged_pct"]


def test_html_report_escapes_untrusted_strings(tmp_path: Path) -> None:
    payload = "<script>alert('xss')</script>"
    df = pd.DataFrame(
        [
            _base_identity(
                user_id=payload,
                department="Riesgo & <b>Cumplimiento</b>",
                employment_status="terminated",
                assigned_entitlements=["READ_GL_REPORTS"],
                entitlements_used_90d=[],
            )
        ]
    )
    result = run_rbac_audit(df)
    out_html = tmp_path / "xss_check.html"
    render_html_report(result, out_html)
    content = out_html.read_text(encoding="utf-8")
    assert payload not in content
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in content


def test_cli_fail_on_critical_returns_exit_code_2(tmp_path: Path) -> None:
    exit_code = cli_main(
        [
            "--output-dir",
            str(tmp_path / "reports"),
            "--charts-dir",
            str(tmp_path / "charts"),
            "--identities",
            "120",
            "--fail-on-critical",
        ]
    )
    assert exit_code == 2
    assert (tmp_path / "reports" / "resumen_rbac.json").exists()
    assert (tmp_path / "reports" / "reporte_rbac.html").exists()


def test_synthetic_directory_rejects_small_sample() -> None:
    with pytest.raises(ValueError):
        generate_synthetic_directory(total_identities=10, seed=42)


def test_no_assert_statements_in_production_code() -> None:
    targets = list((PROJECT_ROOT / "src").glob("*.py")) + [PROJECT_ROOT / "main.py"]
    violations: list[str] = []
    for path in targets:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                violations.append(f"{path.name}:{node.lineno}")
    assert violations == [], f"Se encontraron assert en codigo de produccion: {violations}"
