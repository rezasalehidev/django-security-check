"""Python AST security rules for Django views, models, serializers, and tasks."""

from __future__ import annotations

import ast
import re

from .rules_catalog import RULE_MAP
from .types import SecurityFinding

_SQL_METHODS = {"raw", "extra", "execute"}
_HTTP_CLIENT_RECEIVERS = {"requests", "httpx"}
_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "request"}
_SENSITIVE_MODEL_NAME_RE = re.compile(r"(user|account|profile|auth|payment|billing)", re.IGNORECASE)
_RANDOM_TOKEN_CONTEXT_RE = re.compile(r"(token|secret|otp|code|key|password|pin|nonce)", re.IGNORECASE)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Private Key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Stripe Live Key", re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[0-9a-zA-Z]{30,}\b")),
    ("OpenAI API Key", re.compile(r"\bsk-(?:proj-)?[0-9a-zA-Z_-]{24,}\b")),
    (
        "Database URI with Embedded Password",
        re.compile(
            r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^:\s]+:[^@\s]{4,}@(?!localhost|127\.0\.0\.1)",
            re.IGNORECASE,
        ),
    ),
)


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _kwarg(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_dynamic_string(node: ast.AST | None) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    return bool(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    )


def _snippet(lines: list[str], line: int) -> str:
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()
    return ""


def _finding(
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
        snippet=snippet_override or _snippet(lines, line),
        message=message,
        recommendation=recommendation,
        fix_example=fix_example,
    )


def _check_sql_and_xss(
    call: ast.Call, file_path: str, lines: list[str]
) -> SecurityFinding | None:
    dotted = _dotted(call.func)
    fn_name = dotted.split(".")[-1] if dotted else ""

    if fn_name in _SQL_METHODS or fn_name == "RawSQL":
        first_arg = call.args[0] if call.args else None
        if _is_dynamic_string(first_arg):
            return _finding(
                rule_id="DJ001",
                file_path=file_path,
                node=call,
                lines=lines,
                message=f"Raw SQL query passed to {fn_name}() uses string interpolation/concatenation.",
                recommendation="Pass a static SQL string with `%s` placeholders and a separate parameter list.",
                fix_example="cursor.execute('SELECT * FROM orders WHERE id = %s', [order_id])",
            )

    if fn_name == "mark_safe":
        first_arg = call.args[0] if call.args else None
        if first_arg is not None and not isinstance(first_arg, ast.Constant):
            return _finding(
                rule_id="DJ002",
                file_path=file_path,
                node=call,
                lines=lines,
                message="mark_safe() called with a dynamic/formatted expression risks XSS.",
                recommendation="Use `format_html('<tag>{}</tag>', user_val)` so Django escapes arguments safely.",
                fix_example="return format_html('<strong>{}</strong>', username)",
            )

    if fn_name == "format_html":
        first_arg = call.args[0] if call.args else None
        if isinstance(first_arg, ast.JoinedStr):
            return _finding(
                rule_id="DJ002",
                file_path=file_path,
                node=call,
                lines=lines,
                message="Passing an f-string directly into format_html() bypasses argument auto-escaping.",
                recommendation="Pass placeholders `{}` as a literal template string and values as positional args.",
                fix_example="format_html('<p>{}</p>', user_text)",
            )
    return None


def _check_exec_and_deserialization(
    call: ast.Call, file_path: str, lines: list[str]
) -> SecurityFinding | None:
    dotted = _dotted(call.func)
    fn_name = dotted.split(".")[-1] if dotted else ""

    if dotted in {"eval", "exec"}:
        return _finding(
            rule_id="DJ004",
            file_path=file_path,
            node=call,
            lines=lines,
            message=f"{dotted}() executes arbitrary Python code strings.",
            recommendation="Replace eval()/exec() with ast.literal_eval() or json.loads().",
            fix_example="data = json.loads(raw_payload)",
        )

    if dotted in {"pickle.loads", "pickle.load", "marshal.loads"}:
        return _finding(
            rule_id="DJ004",
            file_path=file_path,
            node=call,
            lines=lines,
            message=f"{dotted}() can execute arbitrary code when deserializing untrusted data.",
            recommendation="Use JSON or signed cryptographic tokens instead of pickle.",
            fix_example="payload = json.loads(raw_bytes)",
        )

    if dotted == "yaml.load":
        loader = _kwarg(call, "Loader")
        loader_name = _dotted(loader) if loader else ""
        if "SafeLoader" not in loader_name and "CSafeLoader" not in loader_name:
            return _finding(
                rule_id="DJ004",
                file_path=file_path,
                node=call,
                lines=lines,
                message="yaml.load() without SafeLoader permits arbitrary Python object instantiation.",
                recommendation="Use `yaml.safe_load(stream)` instead.",
                fix_example="data = yaml.safe_load(stream)",
            )

    if dotted in {"os.system", "os.popen"}:
        return _finding(
            rule_id="DJ005",
            file_path=file_path,
            node=call,
            lines=lines,
            message=f"{dotted}() invokes a shell directly.",
            recommendation="Use `subprocess.run(['cmd', arg], shell=False, check=True)`.",
            fix_example="subprocess.run(['git', 'status'], shell=False, check=True)",
        )

    if dotted.startswith("subprocess.") and fn_name in {"run", "Popen", "call", "check_output"}:
        shell_kw = _kwarg(call, "shell")
        if isinstance(shell_kw, ast.Constant) and shell_kw.value is True:
            return _finding(
                rule_id="DJ005",
                file_path=file_path,
                node=call,
                lines=lines,
                message=f"{dotted}(..., shell=True) exposes the call to shell metacharacter injection.",
                recommendation="Pass an argument list and set `shell=False`.",
                fix_example="subprocess.run(['convert', src, dst], shell=False, check=True)",
            )
    return None


def _check_http_and_crypto(
    call: ast.Call, file_path: str, lines: list[str]
) -> SecurityFinding | None:
    dotted = _dotted(call.func)
    parts = dotted.split(".")

    if len(parts) == 2 and parts[0] in _HTTP_CLIENT_RECEIVERS and parts[1] in _HTTP_METHODS:
        verify_kw = _kwarg(call, "verify")
        if isinstance(verify_kw, ast.Constant) and verify_kw.value is False:
            return _finding(
                rule_id="DJ006",
                file_path=file_path,
                node=call,
                lines=lines,
                message=f"{dotted}(..., verify=False) disables TLS certificate verification.",
                recommendation="Keep TLS verification enabled (`verify=True`).",
                fix_example=f"{dotted}(url, timeout=10)",
            )
        if call.args:
            url_text = ast.unparse(call.args[0]) if hasattr(ast, "unparse") else ""
            if re.search(r"\brequest\.(?:GET|POST|data|query_params)\b", url_text):
                return _finding(
                    rule_id="DJ006",
                    file_path=file_path,
                    node=call,
                    lines=lines,
                    message=f"{dotted}() sends an outgoing request using unvalidated request input (SSRF).",
                    recommendation="Validate URL scheme (`https`) and allowlist destination hostnames before fetching.",
                    fix_example="if parsed.hostname not in ALLOWED_HOSTS: raise ValidationError('Blocked host')",
                )

    if dotted in {"hashlib.md5", "hashlib.sha1"}:
        used_for_sec = _kwarg(call, "usedforsecurity")
        if not (isinstance(used_for_sec, ast.Constant) and used_for_sec.value is False):
            return _finding(
                rule_id="DJ008",
                file_path=file_path,
                node=call,
                lines=lines,
                message=f"{dotted}() uses a weak cryptographic hash.",
                recommendation="Use `hashlib.sha256()` for digests or Django's `make_password()` for passwords.",
                fix_example="hashlib.sha256(payload).hexdigest()",
            )

    if parts[0] == "random" and len(parts) == 2 and parts[1] in {"choice", "randint", "random"}:
        snippet = _snippet(lines, getattr(call, "lineno", 1))
        if _RANDOM_TOKEN_CONTEXT_RE.search(snippet):
            return _finding(
                rule_id="DJ008",
                file_path=file_path,
                node=call,
                lines=lines,
                message=f"{dotted}() is not cryptographically secure for tokens/OTPs/secrets.",
                recommendation="Use Python's `secrets` module (`secrets.token_urlsafe(32)`).",
                fix_example="import secrets\ntoken = secrets.token_urlsafe(32)",
            )
    return None


def _check_decorators_and_drf(
    tree: ast.Module, file_path: str, lines: list[str]
) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                if _dotted(dec).endswith("csrf_exempt"):
                    findings.append(
                        _finding(
                            rule_id="DJ003",
                            file_path=file_path,
                            node=dec,
                            lines=lines,
                            message=f"View '{node.name}' disables CSRF protection via @csrf_exempt.",
                            recommendation="Remove @csrf_exempt unless strictly required for HMAC-signed webhooks.",
                            fix_example="# Verify webhook signatures explicitly or keep CsrfViewMiddleware active",
                        )
                    )
        elif isinstance(node, ast.ClassDef):
            for stmt in node.body:
                if not isinstance(stmt, ast.Assign):
                    continue
                target_names = [t.id for t in stmt.targets if isinstance(t, ast.Name)]
                if "permission_classes" in target_names:
                    val_text = ast.unparse(stmt.value) if hasattr(ast, "unparse") else ""
                    if "AllowAny" in val_text:
                        findings.append(
                            _finding(
                                rule_id="DJ007",
                                file_path=file_path,
                                node=stmt,
                                lines=lines,
                                message=f"DRF class '{node.name}' sets permission_classes with AllowAny.",
                                recommendation="Confirm this endpoint is intentionally public; otherwise require IsAuthenticated.",
                                fix_example="permission_classes = [IsAuthenticated]",
                            )
                        )
                if (
                    "fields" in target_names
                    and isinstance(stmt.value, ast.Constant)
                    and stmt.value.value == "__all__"
                    and _SENSITIVE_MODEL_NAME_RE.search(node.name)
                ):
                    findings.append(
                            _finding(
                                rule_id="DJ007",
                                file_path=file_path,
                                node=stmt,
                                lines=lines,
                                message=f"Serializer '{node.name}' uses fields = '__all__', risking mass assignment or sensitive field leaks.",
                                recommendation="Explicitly list safe serialized fields instead of '__all__'.",
                                fix_example="fields = ('id', 'username', 'email')",
                            )
                        )
    return findings


def scan_python_ast_security(file_path: str, content: str) -> list[SecurityFinding]:
    """Run AST security rules across a Django Python source file."""
    try:
        tree = ast.parse(content, filename=file_path)
    except SyntaxError:
        return []

    lines = content.splitlines()
    findings: list[SecurityFinding] = _check_decorators_and_drf(tree, file_path, lines)

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for checker in (_check_sql_and_xss, _check_exec_and_deserialization, _check_http_and_crypto):
                finding = checker(node, file_path, lines)
                if finding:
                    findings.append(finding)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            for label, pattern in _SECRET_PATTERNS:
                if pattern.search(node.value):
                    masked = f'"{node.value[:6]}***"'
                    findings.append(
                        _finding(
                            rule_id="DJSEC006",
                            file_path=file_path,
                            node=node,
                            lines=lines,
                            snippet_override=masked,
                            message=f"Hardcoded {label} literal detected in source code.",
                            recommendation="Rotate this secret immediately and load it from environment variables.",
                            fix_example="API_KEY = os.environ['API_KEY']",
                        )
                    )
                    break

    return findings
