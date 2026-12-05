"""Unit tests for Django Python AST and settings.py security rules."""

from django_security_check.rules_ast import scan_python_ast_security
from django_security_check.rules_settings import scan_django_settings
from django_security_check.suppressions import is_finding_suppressed


def test_detects_sqli_xss_csrf_deserialization_ssrf_drf_and_crypto() -> None:
    code = """
import hashlib
import pickle
import random
import subprocess
import requests
from django.utils.safestring import mark_safe
from django.utils.html import format_html
from django.views.decorators.csrf import csrf_exempt

@csrf_exempt
def bad_view(request):
    uid = request.GET.get("id")
    Order.objects.raw(f"SELECT * FROM orders WHERE user_id = {uid}")
    html = mark_safe(f"<b>{uid}</b>")
    other = format_html(f"<i>{uid}</i>")
    obj = pickle.loads(request.body)
    subprocess.run(f"echo {uid}", shell=True)
    requests.get(request.GET.get("url"), verify=False)
    digest = hashlib.md5(b"abc").hexdigest()
    otp_token = str(random.randint(1000, 9999))
    return html, other, obj, digest, otp_token

class UserAccountSerializer:
    class Meta:
        fields = "__all__"

class PublicApiView:
    permission_classes = [AllowAny]
"""
    findings = scan_python_ast_security("app/views.py", code)
    ids = {f.rule_id for f in findings}
    assert {"DJ001", "DJ002", "DJ003", "DJ004", "DJ005", "DJ006", "DJ007", "DJ008"} <= ids


def test_allows_parameterized_sql_safe_yaml_and_hashlib_non_security() -> None:
    code = """
import hashlib
import yaml

def safe_fn(cursor, order_id, stream):
    cursor.execute("SELECT * FROM orders WHERE id = %s", [order_id])
    data = yaml.safe_load(stream)
    checksum = hashlib.md5(b"cache-key", usedforsecurity=False).hexdigest()
    return data, checksum
"""
    findings = scan_python_ast_security("app/safe.py", code)
    assert findings == []


def test_detects_insecure_django_settings() -> None:
    settings_code = """
DEBUG = True
SECRET_KEY = "django-insecure-hardcoded-key"
ALLOWED_HOSTS = ["*"]
CORS_ALLOW_ALL_ORIGINS = True
CORS_ALLOW_CREDENTIALS = True
SESSION_COOKIE_SECURE = False
"""
    findings = scan_django_settings("config/settings.py", settings_code)
    ids = [f.rule_id for f in findings]
    assert ids == ["DJSEC001", "DJSEC002", "DJSEC003", "DJSEC005", "DJSEC004"]


def test_inline_djsec_ignore_suppression() -> None:
    lines = [
        "# djsec-ignore DJ003",
        "@csrf_exempt",
        '<div class="raw">{{ html|safe }}</div> {# djsec-ignore DJTPL001 #}',
    ]
    assert is_finding_suppressed(lines, 2, "DJ003") is True
    assert is_finding_suppressed(lines, 3, "DJTPL001") is True
    assert is_finding_suppressed(lines, 3, "DJTPL002") is False
