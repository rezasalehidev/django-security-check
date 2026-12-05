"""Deterministic auto-fix runner for django-security-check."""

from __future__ import annotations

from pathlib import Path

from .types import FixResult, SecurityFinding


def apply_fixes(
    root_dir: str,
    findings: list[SecurityFinding],
    *,
    dry_run: bool = False,
) -> FixResult:
    """Apply deterministic auto-fixes grouped by file."""
    root = Path(root_dir).resolve()
    grouped: dict[str, list[SecurityFinding]] = {}
    for finding in findings:
        if finding.auto_fix is not None:
            grouped.setdefault(finding.file_path, []).append(finding)

    fixed_files: list[str] = []
    applied_count = 0

    for rel_path, file_findings in grouped.items():
        full_path = root / rel_path
        try:
            original = full_path.read_text(encoding="utf-8")
        except OSError:
            continue

        updated = original
        file_applied = 0
        for finding in file_findings:
            if finding.auto_fix is None:
                continue
            next_text = finding.auto_fix.apply(updated)
            if next_text != updated:
                updated = next_text
                file_applied += 1

        if file_applied > 0 and updated != original:
            if not dry_run:
                full_path.write_text(updated, encoding="utf-8")
            fixed_files.append(rel_path)
            applied_count += file_applied

    return FixResult(fixed_files=fixed_files, applied_count=applied_count)
