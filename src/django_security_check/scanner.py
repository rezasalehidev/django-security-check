"""File discovery, config loading, and scan orchestration for django-security-check."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import tomllib

from .baseline import filter_baseline_findings, load_baseline
from .rules_ast import scan_python_ast_security
from .rules_settings import scan_django_settings
from .rules_templates_and_git import scan_django_template, scan_gitignore
from .suppressions import is_finding_suppressed
from .types import (
    FailThreshold,
    Grade,
    ScanOptions,
    ScanReport,
    ScanSummary,
    SecurityFinding,
    Severity,
)

_IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    "migrations",
}

_SEVERITY_ORDER: dict[Severity, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}

_SEVERITY_PENALTY: dict[Severity, int] = {
    "critical": 20,
    "high": 10,
    "medium": 4,
    "low": 1,
}


def _load_toml_config(cfg_file: Path) -> dict[str, object]:
    try:
        data = tomllib.loads(cfg_file.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    tool_cfg = data.get("tool", {})
    if isinstance(tool_cfg, dict) and isinstance(tool_cfg.get("django-security-check"), dict):
        return tool_cfg["django-security-check"]
    return data


def load_config(root: Path, explicit_path: str | None = None) -> dict[str, object]:
    """Load optional configuration from ``.djsecrc.json`` or ``pyproject.toml``."""
    if explicit_path:
        cfg_file = (root / explicit_path).resolve()
        if cfg_file.is_file():
            if cfg_file.suffix.lower() == ".toml":
                return _load_toml_config(cfg_file)
            try:
                data = json.loads(cfg_file.read_text(encoding="utf-8"))
                return data if isinstance(data, dict) else {}
            except (OSError, json.JSONDecodeError):
                return {}

    rc_file = root / ".djsecrc.json"
    if rc_file.is_file():
        try:
            data = json.loads(rc_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            tool_cfg = data.get("tool", {}).get("django-security-check", {})
            return tool_cfg if isinstance(tool_cfg, dict) else {}
        except (OSError, tomllib.TOMLDecodeError):
            return {}

    return {}


def _is_settings_file(rel_path: str) -> bool:
    parts = rel_path.split("/")
    name = parts[-1]
    return name == "settings.py" or "settings" in parts[:-1]


def _discover_files(
    root: Path, ignore_paths: tuple[str, ...] = ()
) -> list[tuple[Path, str]]:
    discovered: list[tuple[Path, str]] = []
    for current_root, dir_names, file_names in os.walk(root):
        dir_names[:] = [d for d in dir_names if d not in _IGNORED_DIRS]
        current_path = Path(current_root)

        for name in sorted(file_names):
            full = current_path / name
            rel = full.relative_to(root).as_posix()
            if any(pat in rel for pat in ignore_paths):
                continue

            if name == ".gitignore":
                discovered.append((full, "gitignore"))
            elif name.endswith((".html", ".djhtml")):
                discovered.append((full, "template"))
            elif name.endswith(".py") and not (
                name.startswith("test_") or name.endswith("_test.py")
            ):
                kind = "settings" if _is_settings_file(rel) else "python"
                discovered.append((full, kind))

    return discovered


def _compute_grade(score: int) -> Grade:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 55:
        return "D"
    return "F"


def exceeds_fail_threshold(
    findings: list[SecurityFinding], threshold: FailThreshold
) -> bool:
    """Return True when any finding meets or exceeds ``threshold``."""
    if threshold == "none":
        return False
    min_weight = _SEVERITY_ORDER[threshold]
    return any(_SEVERITY_ORDER[f.severity] >= min_weight for f in findings)


def meets_min_score(report: ScanReport, min_score: int | None) -> bool:
    """Return True when ``report`` meets or exceeds ``min_score`` (or when unset)."""
    if min_score is None:
        return True
    if report.summary is None:
        return False
    return report.summary.score >= min_score


def _str_tuple(value: object) -> tuple[str, ...]:
    if isinstance(value, (list, tuple)):
        return tuple(str(item) for item in value if str(item).strip())
    return ()


def scan_django_project(options: ScanOptions) -> ScanReport:
    """Scan a Django/DRF project directory for security vulnerabilities."""
    started = time.monotonic()
    root = Path(options.root_dir).resolve()
    cfg = load_config(root, options.config_path)

    cfg_ignore_rules = _str_tuple(cfg.get("ignore_rules"))
    cfg_only_rules = _str_tuple(cfg.get("only_rules"))
    cfg_ignore_paths = _str_tuple(cfg.get("ignore_paths"))

    ignore_rules = {r.upper() for r in (*cfg_ignore_rules, *options.ignore_rules)}
    effective_only = options.only_rules or cfg_only_rules
    only_rules = {r.upper() for r in effective_only} if effective_only else None
    ignore_paths = (*cfg_ignore_paths, *options.ignore_paths)

    files = _discover_files(root, ignore_paths)
    raw_findings: list[SecurityFinding] = []

    for full_path, kind in files:
        try:
            content = full_path.read_text(encoding="utf-8")
        except OSError:
            continue
        rel = full_path.relative_to(root).as_posix()
        lines = content.splitlines()

        if kind == "settings":
            found = [
                *scan_django_settings(rel, content),
                *scan_python_ast_security(rel, content),
            ]
        elif kind == "python":
            found = scan_python_ast_security(rel, content)
        elif kind == "template":
            found = scan_django_template(rel, content)
        elif kind == "gitignore":
            found = scan_gitignore(rel, content)
        else:
            found = []

        for item in found:
            if not is_finding_suppressed(lines, item.line, item.rule_id):
                raw_findings.append(item)

    filtered = [
        f
        for f in raw_findings
        if f.rule_id.upper() not in ignore_rules
        and (only_rules is None or f.rule_id.upper() in only_rules)
    ]
    filtered.sort(
        key=lambda f: (-_SEVERITY_ORDER[f.severity], f.file_path, f.line)
    )

    baseline_suppressed = 0
    cfg_baseline = cfg.get("baseline")
    baseline_raw = options.baseline_path or (
        str(cfg_baseline) if isinstance(cfg_baseline, str) and cfg_baseline else None
    )
    if baseline_raw:
        baseline_file = (root / baseline_raw).resolve()
        baseline_fps = load_baseline(baseline_file)
        filtered, baseline_suppressed = filter_baseline_findings(filtered, baseline_fps)

    critical = sum(1 for f in filtered if f.severity == "critical")
    high = sum(1 for f in filtered if f.severity == "high")
    medium = sum(1 for f in filtered if f.severity == "medium")
    low = sum(1 for f in filtered if f.severity == "low")
    fixable = sum(1 for f in filtered if f.auto_fix is not None)
    penalty = sum(_SEVERITY_PENALTY[f.severity] for f in filtered)
    score = max(0, 100 - penalty)

    summary = ScanSummary(
        total=len(filtered),
        critical=critical,
        high=high,
        medium=medium,
        low=low,
        fixable=fixable,
        score=score,
        grade=_compute_grade(score),
        files_scanned=len(files),
        duration_ms=int((time.monotonic() - started) * 1000),
        baseline_suppressed=baseline_suppressed,
    )
    return ScanReport(root_dir=str(root), findings=filtered, summary=summary)
