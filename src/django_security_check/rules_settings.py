"""Django settings.py security hardening checks."""

from __future__ import annotations

import ast
import re

from .rules_catalog import RULE_MAP
from .types import SecurityFinding

_COOKIE_SECURITY_FLAGS = {
    "SESSION_COOKIE_SECURE",
    "CSRF_COOKIE_SECURE",
    "SESSION_COOKIE_HTTPONLY",
    "SECURE_SSL_REDIRECT",
}

_INSECURE_SECRET_RE = re.compile(r"django-insecure-|changeme|secret|dev-key", re.IGNORECASE)


def _line_snippet(lines: list[str], line: int) -> str:
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()
    return ""


def _make(
    *,
    rule_id: str,
    file_path: str,
    node: ast.AST,
    lines: list[str],
    message: str,
    recommendation: str,
    fix_example: str,
    snippet_override: str | None = None,
) -> SecurityFinding:
    rule = RULE_MAP[rule_id]
    line = getattr(node, "lineno", 1)
    col = getattr(node, "col_offset", 0) + 1
    return SecurityFinding(
        rule_id=rule.id,
        title=rule.title,
        severity=rule.severity,
        category=rule.category,
        file_path=file_path,
        line=line,
        column=col,
        snippet=snippet_override or _line_snippet(lines, line),
        message=message,
        recommendation=recommendation,
        fix_example=fix_example,
    )


def _scan_databases_dict(
    dict_node: ast.Dict, file_path: str, lines: list[str]
) -> list[SecurityFinding]:
    """Detect non-empty string literal PASSWORD values inside DATABASES."""
    found: list[SecurityFinding] = []
    for val in dict_node.values:
        if not isinstance(val, ast.Dict):
            continue
        for sub_key, sub_val in zip(val.keys, val.values):
            if (
                isinstance(sub_key, ast.Constant)
                and isinstance(sub_key.value, str)
                and sub_key.value.upper() == "PASSWORD"
                and isinstance(sub_val, ast.Constant)
                and isinstance(sub_val.value, str)
                and sub_val.value.strip() != ""
            ):
                found.append(
                    _make(
                        rule_id="DJSEC007",
                        file_path=file_path,
                        node=sub_val,
                        lines=lines,
                        snippet_override='"PASSWORD": "***"',
                        message="Database password is hardcoded as a string literal in DATABASES.",
                        recommendation="Load database passwords from environment variables (e.g. `os.environ['DB_PASSWORD']` or `dj-database-url`).",
                        fix_example="'PASSWORD': os.environ['DB_PASSWORD'],",
                    )
                )
    return found


def scan_django_settings(file_path: str, content: str) -> list[SecurityFinding]:
    """Inspect Django settings files for insecure production defaults."""
    try:
        tree = ast.parse(content, filename=file_path)
    except SyntaxError:
        return []

    lines = content.splitlines()
    findings: list[SecurityFinding] = []
    cors_all_node: ast.Assign | None = None
    cors_creds_true = False

    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if not isinstance(target, ast.Name):
                continue
            name = target.id

            if name == "DEBUG" and isinstance(node.value, ast.Constant) and node.value.value is True:
                findings.append(
                    _make(
                        rule_id="DJSEC001",
                        file_path=file_path,
                        node=node,
                        lines=lines,
                        message="DEBUG = True is hardcoded in settings.",
                        recommendation="Load DEBUG from environment variables with default False.",
                        fix_example="DEBUG = os.environ.get('DJANGO_DEBUG', 'False') == 'True'",
                    )
                )

            elif name == "SECRET_KEY" and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                hint = " (django-insecure placeholder)" if _INSECURE_SECRET_RE.search(node.value.value) else ""
                findings.append(
                    _make(
                        rule_id="DJSEC002",
                        file_path=file_path,
                        node=node,
                        lines=lines,
                        snippet_override="SECRET_KEY = '***'",
                        message=f"SECRET_KEY is hardcoded as a string literal{hint}.",
                        recommendation="Read SECRET_KEY from `os.environ['DJANGO_SECRET_KEY']` in production.",
                        fix_example="SECRET_KEY = os.environ['DJANGO_SECRET_KEY']",
                    )
                )

            elif name == "ALLOWED_HOSTS" and isinstance(node.value, ast.List):
                if any(isinstance(el, ast.Constant) and el.value == "*" for el in node.value.elts):
                    findings.append(
                        _make(
                            rule_id="DJSEC003",
                            file_path=file_path,
                            node=node,
                            lines=lines,
                            message="ALLOWED_HOSTS contains '*' wildcard, disabling Host header checks.",
                            recommendation="Restrict ALLOWED_HOSTS to your explicit domain names.",
                            fix_example="ALLOWED_HOSTS = ['api.example.com', 'example.com']",
                        )
                    )

            elif name in {"CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL"}:
                if isinstance(node.value, ast.Constant) and node.value.value is True:
                    cors_all_node = node

            elif name == "CORS_ALLOW_CREDENTIALS":
                if isinstance(node.value, ast.Constant) and node.value.value is True:
                    cors_creds_true = True

            elif (
                name in _COOKIE_SECURITY_FLAGS
                and isinstance(node.value, ast.Constant)
                and node.value.value is False
            ):
                findings.append(
                    _make(
                        rule_id="DJSEC005",
                        file_path=file_path,
                        node=node,
                        lines=lines,
                        message=f"{name} = False weakens HTTPS/cookie protection.",
                        recommendation=f"Set `{name} = True` in production settings.",
                        fix_example=f"{name} = True",
                    )
                )

            elif name == "DATABASES" and isinstance(node.value, ast.Dict):
                findings.extend(_scan_databases_dict(node.value, file_path, lines))

            elif (
                name == "AUTH_PASSWORD_VALIDATORS"
                and isinstance(node.value, ast.List)
                and len(node.value.elts) == 0
            ):
                findings.append(
                    _make(
                        rule_id="DJSEC007",
                        file_path=file_path,
                        node=node,
                        lines=lines,
                        message="AUTH_PASSWORD_VALIDATORS is empty, disabling Django password strength checks.",
                        recommendation="Enable Django's built-in password validators for user accounts.",
                        fix_example="AUTH_PASSWORD_VALIDATORS = [{'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator'}]",
                    )
                )

    if cors_all_node is not None and cors_creds_true:
        findings.append(
            _make(
                rule_id="DJSEC004",
                file_path=file_path,
                node=cors_all_node,
                lines=lines,
                message="CORS allows all origins together with CORS_ALLOW_CREDENTIALS = True.",
                recommendation="Replace wildcard CORS with an explicit `CORS_ALLOWED_ORIGINS` allowlist.",
                fix_example="CORS_ALLOW_ALL_ORIGINS = False\nCORS_ALLOWED_ORIGINS = ['https://app.example.com']",
            )
        )

    return findings
