"""Django HTML template and .gitignore security checks."""

from __future__ import annotations

import re

from .rules_catalog import RULE_MAP
from .types import AutoFix, SecurityFinding

_UNSAFE_TEMPLATE_RE = re.compile(r"(\|\s*safe\b|\{%\s*autoescape\s+off\s*%\})", re.IGNORECASE)
_TARGET_BLANK_RE = re.compile(
    r"(<a\b[^>]*\btarget\s*=\s*[\"']_blank[\"'])(?![^>]*\brel\s*=)",
    re.IGNORECASE,
)
_ENV_IGNORE_RE = re.compile(r"^\s*\.env(\*|\.\*)?(\s|$)", re.MULTILINE)


def _line_for_index(content: str, index: int) -> int:
    return content[:index].count("\n") + 1


def scan_django_template(file_path: str, content: str) -> list[SecurityFinding]:
    """Scan Django HTML templates for |safe, autoescape off, and target=_blank issues."""
    lines = content.splitlines()
    findings: list[SecurityFinding] = []

    for match in _UNSAFE_TEMPLATE_RE.finditer(content):
        line = _line_for_index(content, match.start())
        rule = RULE_MAP["DJTPL001"]
        findings.append(
            SecurityFinding(
                rule_id=rule.id,
                title=rule.title,
                severity=rule.severity,
                category=rule.category,
                file_path=file_path,
                line=line,
                column=1,
                snippet=lines[line - 1].strip() if line <= len(lines) else "",
                message=f"Template disables HTML escaping via `{match.group(1)}`.",
                recommendation="Sanitize HTML server-side (e.g. nh3/bleach) before marking safe, or remove `|safe`.",
                fix_example="{{ user_content }}  {# Auto-escaped by default #}",
            )
        )

    for match in _TARGET_BLANK_RE.finditer(content):
        line = _line_for_index(content, match.start())
        rule = RULE_MAP["DJTPL002"]
        findings.append(
            SecurityFinding(
                rule_id=rule.id,
                title=rule.title,
                severity=rule.severity,
                category=rule.category,
                file_path=file_path,
                line=line,
                column=1,
                snippet=lines[line - 1].strip() if line <= len(lines) else "",
                message="External <a target='_blank'> link is missing rel='noopener noreferrer'.",
                recommendation="Add `rel=\"noopener noreferrer\"` to prevent reverse tabnabbing.",
                fix_example='<a href="{{ url }}" target="_blank" rel="noopener noreferrer">Open</a>',
                auto_fix=AutoFix(
                    description='Add rel="noopener noreferrer" to target="_blank" anchor tags',
                    apply=lambda raw: _TARGET_BLANK_RE.sub(r'\1 rel="noopener noreferrer"', raw),
                ),
            )
        )

    return findings


def scan_gitignore(file_path: str, content: str) -> list[SecurityFinding]:
    """Ensure .gitignore excludes .env secret files."""
    if _ENV_IGNORE_RE.search(content):
        return []

    rule = RULE_MAP["DJGIT001"]

    def _apply_fix(raw: str) -> str:
        if _ENV_IGNORE_RE.search(raw):
            return raw
        sep = "" if (not raw or raw.endswith("\n")) else "\n"
        return f"{raw}{sep}\n# Environment secrets\n.env\n.env*.local\n"

    return [
        SecurityFinding(
            rule_id=rule.id,
            title=rule.title,
            severity=rule.severity,
            category=rule.category,
            file_path=file_path,
            line=1,
            column=1,
            snippet=".gitignore (missing .env rule)",
            message=".gitignore does not ignore .env files.",
            recommendation="Add `.env` and `.env*.local` to .gitignore.",
            fix_example=".env\n.env*.local",
            auto_fix=AutoFix(
                description="Append .env and .env*.local to .gitignore",
                apply=_apply_fix,
            ),
        )
    ]
