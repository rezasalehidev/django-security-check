# django-security-check

[![PyPI version](https://img.shields.io/pypi/v/django-security-check.svg)](https://pypi.org/project/django-security-check/)
[![Python versions](https://img.shields.io/pypi/pyversions/django-security-check.svg)](https://pypi.org/project/django-security-check/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**AST-powered security auditor & auto-fixer for Django and Django REST Framework (DRF).**  
`manage.py check --deploy` only inspects a handful of settings flags — `django-security-check` audits your Python views, DRF serializers, `settings.py`, Django HTML templates, and `.gitignore` to catch raw SQL injection, `mark_safe`/`|safe` XSS, `@csrf_exempt`, unsafe `pickle`/`yaml`/`subprocess`, open redirects, path traversal, ORM kwargs injection, DRF `AllowAny`/`__all__` leaks, and hardcoded secrets — complete with a **0–100 Security Score**, `--fix` remediation, **Baseline support**, **Markdown PR summaries**, and **SARIF v2.1.0** for GitHub Code Scanning.

> Zero runtime dependencies. Works both as a standalone CLI (`django-security-check` / `djsec`) and as an optional Django management command (`python manage.py security_check`).

---

## Table of Contents

- [Why django-security-check?](#why-django-security-check)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Sample Output](#sample-output)
- [Built-in Security Rules](#built-in-security-rules)
- [Baselines & Score Gates](#baselines--score-gates)
- [Django Management Command](#django-management-command)
- [Suppressions & Configuration](#suppressions--configuration)
- [GitHub Actions (SARIF & Markdown)](#github-actions-sarif--markdown)
- [Python API](#python-api)
- [Development & Publishing](#development--publishing)
- [License](#license)

---

## Why django-security-check?

- **Audits Code, Settings & Templates Together**: Covers views/serializers (Python AST), `settings.py` / `settings/*.py`, `.html`/`.djhtml` templates, and `.gitignore`.
- **Smart Low-Noise Checks**: Recognizes parameterized `cursor.execute("... %s", [param])`, `yaml.safe_load()`, `hashlib.md5(..., usedforsecurity=False)`, `url_has_allowed_host_and_scheme()`, and path containment checks.
- **Auto-Fix (`--fix`)**: Safely fixes missing `.env` rules in `.gitignore`, missing `rel="noopener noreferrer"` on external `<a target="_blank">` links, and single-argument `yaml.load()` calls to `yaml.safe_load()`.
- **Incremental Adoption (`--baseline`)**: Freeze existing findings with line-number-tolerant fingerprints so CI only blocks newly introduced vulnerabilities.

---

## Installation

```bash
# uv (recommended)
uv add --dev django-security-check

# pip
pip install django-security-check

# With optional Django management command support
pip install "django-security-check[django]"
```

Run on demand without installing:

```bash
uvx django-security-check
```

---

## Quick Start

```bash
django-security-check
# Short alias:
djsec
```

Apply safe automatic fixes:

```bash
django-security-check --fix
```

Generate a Markdown report or enforce a minimum score:

```bash
djsec --format markdown
djsec --min-score 80 --ignore-paths "legacy,fixtures"
djsec --version
```

---

## Sample Output

```text
django-security-check  (Django & DRF Security Auditor)
----------------------------------------------------------------
Scanned 32 file(s) in 18ms
Security Score: 60/100 (Grade D)
Findings: 3 total (1 critical, 1 high, 1 medium, 0 low)

  1. [CRITICAL] DJ001 Potential SQL Injection in Raw Django Query
     Location: orders/views.py:21:12
     Code:     Order.objects.raw(f"SELECT * FROM orders WHERE id = {uid}")
     Issue:    Raw SQL query passed to raw() uses string interpolation/concatenation.
     Fix:      Pass a static SQL string with `%s` placeholders and a separate parameter list.
     Example:
       cursor.execute('SELECT * FROM orders WHERE id = %s', [order_id])

  2. [HIGH] DJTPL001 Unescaped HTML via |safe or {% autoescape off %}
     Location: templates/profile.html:12:1
     Code:     <div>{{ bio|safe }}</div>
```

---

## Built-in Security Rules

| Rule ID | Severity | Category | What It Checks | Auto-Fix |
| :--- | :--- | :--- | :--- | :---: |
| `DJ001` | `critical` | Injection | f-strings / `%` / `.format()` / `+` in `.raw()`, `.extra()`, `RawSQL()`, or `cursor.execute()`. | — |
| `DJ002` | `high` | XSS | Dynamic `mark_safe()` or f-string passed directly into `format_html()`. | — |
| `DJ003` | `high` | CSRF | `@csrf_exempt` on Django views. | — |
| `DJ004` | `critical` | Injection | `pickle.loads()`, `yaml.load()` without `SafeLoader`, `eval()`, or `exec()`. | `yaml.load()` |
| `DJ005` | `critical` | Injection | `os.system()`, `os.popen()`, or `subprocess(..., shell=True)`. | — |
| `DJ006` | `high` | SSRF | `requests`/`httpx` using request input URL or disabling TLS via `verify=False`. | — |
| `DJ007` | `high` | DRF | `permission_classes = [AllowAny]` or `fields = "__all__"` on user/auth serializers. | — |
| `DJ008` | `medium` | Crypto | `hashlib.md5`/`sha1` for security or `random.*` for tokens/OTPs. | — |
| `DJ009` | `high` | Redirect | `redirect()` / `HttpResponseRedirect()` with request input and no `url_has_allowed_host_and_scheme()`. | — |
| `DJ010` | `high` | Injection | Path traversal via request input in `open()`, `os.path.join()`, `Path()`, or `FileResponse()`. | — |
| `DJ011` | `high` | DRF | Unpacking `**request.GET`/`POST`/`data` directly into ORM `.filter()`, `.exclude()`, `.create()`, or `.update()`. | — |
| `DJSEC001` | `critical` | Settings | Hardcoded `DEBUG = True`. | — |
| `DJSEC002` | `critical` | Secrets | Hardcoded `SECRET_KEY` string literal. | — |
| `DJSEC003` | `high` | Settings | Wildcard `ALLOWED_HOSTS = ["*"]`. | — |
| `DJSEC004` | `high` | Settings | `CORS_ALLOW_ALL_ORIGINS = True` combined with `CORS_ALLOW_CREDENTIALS = True`. | — |
| `DJSEC005` | `medium` | Settings | `SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE`, `SESSION_COOKIE_HTTPONLY`, or `SECURE_SSL_REDIRECT` set to `False`. | — |
| `DJSEC006` | `critical` | Secrets | Hardcoded AWS/Stripe/GitHub/OpenAI keys, private keys, or DB URIs with passwords. | — |
| `DJSEC007` | `high` | Settings | Hardcoded `DATABASES` `PASSWORD` literal or empty `AUTH_PASSWORD_VALIDATORS = []`. | — |
| `DJTPL001` | `high` | Template | `|safe` filter or `{% autoescape off %}` in templates. | — |
| `DJTPL002` | `medium` | Template | `<a target="_blank">` missing `rel="noopener noreferrer"`. | Yes |
| `DJGIT001` | `high` | Git | `.gitignore` missing `.env` / `.env*.local` exclusion rules. | Yes |

List all rules anytime:

```bash
djsec --rules
```

---

## Baselines & Score Gates

Adopt `django-security-check` on an existing project without failing CI on legacy findings:

```bash
# 1. Snapshot current findings into a baseline file
djsec --write-baseline .djsec-baseline.json

# 2. Fail CI only on new findings or if score drops below 85
djsec --baseline .djsec-baseline.json --min-score 85
```

Baseline fingerprints are computed from `(rule_id, file_path, normalized_snippet, occurrence_index)` so shifting line numbers above an existing finding do not trigger false positives.

---

## Django Management Command

Add `"django_security_check"` to `INSTALLED_APPS`:

```python
INSTALLED_APPS = [
    ...,
    "django_security_check",
]
```

Then run:

```bash
python manage.py security_check --fail-on high --min-score 80
```

---

## Suppressions & Configuration

Suppress intentional lines or entire files in Python or Django HTML templates:

```python
# djsec-ignore DJ003
@csrf_exempt
def stripe_webhook(request):
    ...
```

```python
# djsec-ignore-file DJ003, DJ007
```

```html
<div>{{ trusted_cms_html|safe }}</div> {# djsec-ignore DJTPL001 #}
```

Configure via `pyproject.toml`, `.djsecrc.json`, or `--config path/to/config.toml`:

```toml
[tool.django-security-check]
ignore_rules = ["DJ007"]
only_rules = []
ignore_paths = ["scripts", "fixtures"]
fail_on = "high"
min_score = 80
baseline = ".djsec-baseline.json"
```

---

## GitHub Actions (SARIF & Markdown)

```yaml
name: Django Security Check
on: [push, pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v4
      - run: uvx django-security-check . --format markdown --fail-on none >> $GITHUB_STEP_SUMMARY
      - run: uvx django-security-check . --format sarif --fail-on none > djsec.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: djsec.sarif
```

---

## Python API

```python
from django_security_check import (
    ScanOptions,
    apply_fixes,
    format_markdown_report,
    meets_min_score,
    save_baseline,
    scan_django_project,
)

report = scan_django_project(ScanOptions(root_dir=".", baseline_path=".djsec-baseline.json"))
print(format_markdown_report(report))
assert meets_min_score(report, 80)
```

---

## Development & Publishing

```bash
uv sync
uv run pytest
uv run ruff check src tests
uv build
```

---

## License

[MIT](./LICENSE) © rezasalehidev
