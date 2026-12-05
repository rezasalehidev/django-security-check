"""Integration tests for template rules, auto-fixer, SARIF, and CLI."""

import json
from pathlib import Path

from django_security_check.cli import main
from django_security_check.fixer import apply_fixes
from django_security_check.formatters import format_json_report, format_sarif_report
from django_security_check.scanner import exceeds_fail_threshold, scan_django_project
from django_security_check.types import ScanOptions


def test_scans_templates_applies_fixes_and_outputs_sarif(tmp_path: Path) -> None:
    tpl_dir = tmp_path / "templates"
    tpl_dir.mkdir(parents=True)
    app_dir = tmp_path / "core"
    app_dir.mkdir(parents=True)

    (tmp_path / ".gitignore").write_text(".venv/\n", encoding="utf-8")
    (tpl_dir / "home.html").write_text(
        '<a href="{{ ext }}" target="_blank">Visit</a>\n<div>{{ bio|safe }}</div>\n',
        encoding="utf-8",
    )
    (app_dir / "settings.py").write_text("DEBUG = False\n", encoding="utf-8")

    report = scan_django_project(ScanOptions(root_dir=str(tmp_path)))
    assert report.summary is not None
    ids = {f.rule_id for f in report.findings}
    assert {"DJGIT001", "DJTPL001", "DJTPL002"} <= ids
    assert report.summary.fixable == 2
    assert exceeds_fail_threshold(report.findings, "high") is True

    sarif = json.loads(format_sarif_report(report))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)

    parsed_json = json.loads(format_json_report(report))
    assert parsed_json["summary"]["fixable"] == 2

    fix_res = apply_fixes(str(tmp_path), report.findings)
    assert fix_res.applied_count == 2
    assert ".env" in (tmp_path / ".gitignore").read_text(encoding="utf-8")
    assert 'rel="noopener noreferrer"' in (tpl_dir / "home.html").read_text(encoding="utf-8")

    # Running CLI after --fix still fails on DJTPL001 (|safe), unless ignored
    assert main([str(tmp_path), "--fail-on", "high", "--ignore", "DJTPL001"]) == 0
