"""Comprehensive unit and integration tests for v0.2.0 features."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import django_security_check as djsec
from django_security_check import (
    __version__,
    apply_fixes,
    build_baseline,
    compute_finding_fingerprint,
    filter_baseline_findings,
    format_markdown_report,
    format_pretty_report,
    format_sarif_report,
    is_file_suppressed,
    is_finding_suppressed,
    load_baseline,
    meets_min_score,
    save_baseline,
    scan_django_project,
)
from django_security_check.cli import main
from django_security_check.rules_ast import scan_python_ast_security
from django_security_check.rules_settings import scan_django_settings
from django_security_check.types import ScanOptions


def test_version_and_public_exports() -> None:
    assert __version__ == "0.2.0"
    for symbol in djsec.__all__:
        assert hasattr(djsec, symbol)


def test_detects_open_redirect_path_traversal_and_orm_kwargs() -> None:
    vulnerable = """
import os
from pathlib import Path
from django.http import FileResponse, HttpResponseRedirect
from django.shortcuts import redirect

def view_issues(request):
    next_url = request.POST.get("next")
    if next_url:
        return HttpResponseRedirect(next_url)

    fname = request.GET["file"]
    data = open(os.path.join("/srv/uploads", fname)).read()
    User.objects.filter(**request.GET.dict())
    Order.objects.create(**request.data)
    return redirect(request.GET.get("to")), FileResponse(Path(request.GET["doc"])), data
"""
    findings = scan_python_ast_security("app/views.py", vulnerable)
    ids = [f.rule_id for f in findings]
    assert ids.count("DJ009") == 2
    assert ids.count("DJ010") >= 2
    assert ids.count("DJ011") == 2


def test_allows_validated_redirects_safe_paths_and_validated_data() -> None:
    safe = """
import os
from pathlib import Path
from django.http import FileResponse
from django.shortcuts import redirect
from django.utils.http import url_has_allowed_host_and_scheme

def safe_redirect(request):
    next_url = request.GET.get("next", "/")
    if url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):
        return redirect(next_url)
    return redirect("/")

def safe_file(request):
    name = os.path.basename(request.GET["file"])
    target = (Path("/srv/uploads") / name).resolve()
    if target.is_relative_to(Path("/srv/uploads")):
        return FileResponse(open(target, "rb"))

def safe_orm(request, serializer):
    Order.objects.filter(**serializer.validated_data)
    return redirect("home")
"""
    findings = scan_python_ast_security("app/safe_views.py", safe)
    assert findings == []


def test_detects_hardcoded_db_password_and_empty_password_validators() -> None:
    settings_code = """
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": "app",
        "USER": "app",
        "PASSWORD": "super-secret-db-password",
    },
    "sqlite": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": "db.sqlite3",
        "PASSWORD": "",
    },
}
AUTH_PASSWORD_VALIDATORS = []
"""
    findings = scan_django_settings("config/settings.py", settings_code)
    assert [f.rule_id for f in findings] == ["DJSEC007", "DJSEC007"]
    assert findings[0].snippet == '"PASSWORD": "***"'


def test_allows_env_db_password_and_configured_validators() -> None:
    settings_code = """
import os

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "PASSWORD": os.environ["DB_PASSWORD"],
    }
}
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"}
]
"""
    assert scan_django_settings("config/settings.py", settings_code) == []


def test_yaml_load_auto_fix_is_deterministic_and_idempotent(tmp_path: Path) -> None:
    views = tmp_path / "views.py"
    views.write_text(
        "import yaml\n\ndef load_cfg(raw):\n    return yaml.load(raw)\n",
        encoding="utf-8",
    )
    report = scan_django_project(ScanOptions(root_dir=str(tmp_path), only_rules=("DJ004",)))
    assert len(report.findings) == 1
    assert report.findings[0].auto_fix is not None

    fix_res = apply_fixes(str(tmp_path), report.findings)
    assert fix_res.applied_count == 1
    assert "yaml.safe_load(raw)" in views.read_text(encoding="utf-8")

    # Re-scanning yields no findings
    rescan = scan_django_project(ScanOptions(root_dir=str(tmp_path), only_rules=("DJ004",)))
    assert rescan.findings == []


def test_file_level_suppressions_python_and_templates() -> None:
    py_lines = [
        '"""Webhook module."""',
        "# djsec-ignore-file DJ003",
        "@csrf_exempt",
        "def webhook(request): pass",
    ]
    assert is_file_suppressed(py_lines, "DJ003") is True
    assert is_finding_suppressed(py_lines, 3, "DJ003") is True
    assert is_finding_suppressed(py_lines, 3, "DJ001") is False

    tpl_lines = [
        "{# djsec-ignore-file #}",
        "<div>{{ trusted|safe }}</div>",
    ]
    assert is_finding_suppressed(tpl_lines, 2, "DJTPL001") is True
    assert is_finding_suppressed(tpl_lines, 2, "DJTPL002") is True


def test_baseline_workflow_line_tolerance_and_duplicate_occurrences(tmp_path: Path) -> None:
    views = tmp_path / "views.py"
    views.write_text(
        "def f(x):\n    eval(x)\n    eval(x)\n",
        encoding="utf-8",
    )
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")

    initial = scan_django_project(ScanOptions(root_dir=str(tmp_path)))
    assert len(initial.findings) == 2

    fp0 = compute_finding_fingerprint(initial.findings[0], occurrence=0)
    fp1 = compute_finding_fingerprint(initial.findings[1], occurrence=1)
    assert fp0 != fp1

    baseline_payload = build_baseline(initial)
    assert baseline_payload["tool_version"] == "0.2.0"
    baseline_path = save_baseline(tmp_path / ".djsec-baseline.json", initial)
    loaded = load_baseline(baseline_path)
    assert loaded == {fp0, fp1}

    # Shift lines down by adding comments above: baseline still suppresses both findings
    views.write_text(
        "# comment 1\n# comment 2\ndef f(x):\n    eval(x)\n    eval(x)\n",
        encoding="utf-8",
    )
    shifted = scan_django_project(
        ScanOptions(root_dir=str(tmp_path), baseline_path=".djsec-baseline.json")
    )
    assert shifted.findings == []
    assert shifted.summary is not None
    assert shifted.summary.baseline_suppressed == 2
    assert shifted.summary.score == 100

    # Add a 3rd eval(x): only the new 3rd occurrence is reported
    views.write_text(
        "# comment 1\n# comment 2\ndef f(x):\n    eval(x)\n    eval(x)\n    eval(x)\n",
        encoding="utf-8",
    )
    added = scan_django_project(
        ScanOptions(root_dir=str(tmp_path), baseline_path=".djsec-baseline.json")
    )
    assert len(added.findings) == 1
    assert added.summary is not None
    assert added.summary.baseline_suppressed == 2

    kept, suppressed = filter_baseline_findings(initial.findings, set())
    assert len(kept) == 2
    assert suppressed == 0


def test_baseline_error_handling(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_baseline(tmp_path / "missing.json")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError):
        load_baseline(bad_json)

    wrong_shape = tmp_path / "shape.json"
    wrong_shape.write_text('{"entries": "not-a-list"}', encoding="utf-8")
    with pytest.raises(TypeError):
        load_baseline(wrong_shape)


def test_markdown_pretty_sarif_and_cli_flags(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    app = tmp_path / "app"
    app.mkdir()
    (app / "views.py").write_text(
        "def run_code(x):\n    return eval(x)\n",
        encoding="utf-8",
    )
    (tmp_path / "legacy").mkdir()
    (tmp_path / "legacy" / "old.py").write_text("exec(x)\n", encoding="utf-8")

    cfg = tmp_path / "custom.toml"
    cfg.write_text(
        '[tool.django-security-check]\nignore_paths = ["legacy"]\nonly_rules = ["DJ004"]\n',
        encoding="utf-8",
    )

    report = scan_django_project(
        ScanOptions(root_dir=str(tmp_path), config_path="custom.toml")
    )
    assert len(report.findings) == 1
    assert report.summary is not None
    assert report.summary.score == 80
    assert meets_min_score(report, 80) is True
    assert meets_min_score(report, 85) is False

    sarif = json.loads(format_sarif_report(report))
    assert sarif["runs"][0]["tool"]["driver"]["version"] == "0.2.0"

    md = format_markdown_report(report)
    assert "## Django Security Check Report" in md
    assert "**80/100 (Grade B)**" in md
    assert "`DJ004`" in md

    # CLI --min-score failure
    exit_fail = main([str(tmp_path), "--config", "custom.toml", "--min-score", "90", "--format", "markdown"])
    assert exit_fail == 1
    out = capsys.readouterr().out
    assert "## Django Security Check Report" in out

    # CLI --write-baseline then --baseline
    assert main([str(tmp_path), "--config", "custom.toml", "--write-baseline", "base.json"]) == 0
    capsys.readouterr()
    assert (
        main(
            [
                str(tmp_path),
                "--config",
                "custom.toml",
                "--baseline",
                "base.json",
                "--min-score",
                "100",
                "--no-color",
            ]
        )
        == 0
    )
    pretty_out = capsys.readouterr().out
    assert "Baseline: 1 known issue(s) suppressed" in pretty_out
    assert "Baseline: 1 known issue(s) suppressed" in format_pretty_report(
        scan_django_project(
            ScanOptions(root_dir=str(tmp_path), config_path="custom.toml", baseline_path="base.json")
        ),
        use_color=False,
    )

    # CLI invalid --min-score and missing --baseline
    assert main([str(tmp_path), "--min-score", "150"]) == 2
    assert main([str(tmp_path), "--baseline", "does-not-exist.json"]) == 2

    # CLI --version
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])
    assert exc_info.value.code == 0
    assert "0.2.0" in capsys.readouterr().out
