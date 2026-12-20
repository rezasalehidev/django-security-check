"""Python AST security rules for Django views, models, serializers, and tasks."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from .rules_catalog import RULE_MAP
from .types import AutoFix, SecurityFinding

_SQL_METHODS = {"raw", "extra", "execute"}
_HTTP_CLIENT_RECEIVERS = {"requests", "httpx"}
_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "request"}
_REDIRECT_CALLS = {
    "redirect",
    "django.shortcuts.redirect",
    "HttpResponseRedirect",
    "django.http.HttpResponseRedirect",
    "HttpResponsePermanentRedirect",
    "django.http.HttpResponsePermanentRedirect",
}
_PATH_CALLS = {
    "open",
    "builtins.open",
    "os.path.join",
    "pathlib.Path",
    "Path",
    "FileResponse",
    "django.http.FileResponse",
}
_ORM_KWARGS_METHODS = {
    "filter",
    "exclude",
    "get",
    "create",
    "update",
    "get_or_create",
    "update_or_create",
}
_SENSITIVE_MODEL_NAME_RE = re.compile(r"(user|account|profile|auth|payment|billing)", re.IGNORECASE)
_RANDOM_TOKEN_CONTEXT_RE = re.compile(r"(token|secret|otp|code|key|password|pin|nonce)", re.IGNORECASE)
_REQUEST_INPUT_RE = re.compile(
    r"\brequest\.(?:GET|POST|data|query_params|FILES|COOKIES|headers|META)\b"
)
_REDIRECT_VALIDATORS = {"url_has_allowed_host_and_scheme", "is_safe_url"}
_PATH_SANITIZERS = {"os.path.basename", "basename", "secure_filename"}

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


@dataclass
class _FunctionScope:
    tainted_vars: set[str] = field(default_factory=set)
    has_redirect_check: bool = False
    has_path_check: bool = False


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
    auto_fix: AutoFix | None = None,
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
        auto_fix=auto_fix,
    )


def _walk_without_nested_scopes(node: ast.AST) -> list[ast.AST]:
    """Collect AST nodes inside a function body without descending into nested defs/classes."""
    collected: list[ast.AST] = []
    stack = list(ast.iter_child_nodes(node))
    while stack:
        curr = stack.pop()
        if isinstance(curr, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        collected.append(curr)
        stack.extend(ast.iter_child_nodes(curr))
    return collected


def _analyze_function_scope(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> _FunctionScope:
    scope = _FunctionScope()
    nodes = _walk_without_nested_scopes(fn_node)

    for node in nodes:
        if isinstance(node, ast.Call):
            dotted = _dotted(node.func)
            if any(dotted.endswith(v) for v in _REDIRECT_VALIDATORS):
                scope.has_redirect_check = True
            if dotted in {"os.path.basename", "os.path.commonpath"} or dotted.endswith(
                (".is_relative_to", ".resolve")
            ):
                scope.has_path_check = True
        elif isinstance(node, ast.Assign):
            val_text = ast.unparse(node.value)
            if _REQUEST_INPUT_RE.search(val_text) and not any(
                san in val_text for san in _PATH_SANITIZERS
            ):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        scope.tainted_vars.add(target.id)
    return scope


def _references_tainted_input(node: ast.AST | None, scope: _FunctionScope) -> bool:
    if node is None:
        return False
    text = ast.unparse(node)
    if _REQUEST_INPUT_RE.search(text):
        return True
    if not scope.tainted_vars:
        return False
    return any(
        isinstance(child, ast.Name) and child.id in scope.tainted_vars
        for child in ast.walk(node)
    )


def _is_sanitized_path_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Call):
        dotted = _dotted(node.func)
        if dotted in _PATH_SANITIZERS or dotted.endswith(".basename"):
            return True
    return isinstance(node, ast.Attribute) and node.attr == "name"


def _make_yaml_safe_load_fix(target_line: int) -> AutoFix:
    def _apply(raw: str) -> str:
        raw_lines = raw.splitlines(keepends=True)
        idx = target_line - 1
        if (
            0 <= idx < len(raw_lines)
            and "yaml.load(" in raw_lines[idx]
            and "Loader" not in raw_lines[idx]
        ):
            raw_lines[idx] = raw_lines[idx].replace("yaml.load(", "yaml.safe_load(", 1)
            return "".join(raw_lines)
        return raw

    return AutoFix(
        description="Replace yaml.load(...) with yaml.safe_load(...)",
        apply=_apply,
    )


def _check_sql_and_xss(
    call: ast.Call, file_path: str, lines: list[str], _scope: _FunctionScope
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
    call: ast.Call, file_path: str, lines: list[str], _scope: _FunctionScope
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
            auto_fix = (
                _make_yaml_safe_load_fix(getattr(call, "lineno", 1))
                if len(call.args) == 1 and not call.keywords
                else None
            )
            return _finding(
                rule_id="DJ004",
                file_path=file_path,
                node=call,
                lines=lines,
                message="yaml.load() without SafeLoader permits arbitrary Python object instantiation.",
                recommendation="Use `yaml.safe_load(stream)` instead.",
                fix_example="data = yaml.safe_load(stream)",
                auto_fix=auto_fix,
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
    call: ast.Call, file_path: str, lines: list[str], _scope: _FunctionScope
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
            url_text = ast.unparse(call.args[0])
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


def _check_redirect_and_path(
    call: ast.Call, file_path: str, lines: list[str], scope: _FunctionScope
) -> SecurityFinding | None:
    dotted = _dotted(call.func)

    if dotted in _REDIRECT_CALLS and not scope.has_redirect_check:
        target_arg = (
            call.args[0]
            if call.args
            else (_kwarg(call, "to") or _kwarg(call, "redirect_to"))
        )
        if _references_tainted_input(target_arg, scope):
            return _finding(
                rule_id="DJ009",
                file_path=file_path,
                node=call,
                lines=lines,
                message=f"{dotted}() redirects to a request-controlled URL without host validation.",
                recommendation="Validate redirect targets with `url_has_allowed_host_and_scheme()` before redirecting.",
                fix_example=(
                    "if url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):\n"
                    "    return redirect(next_url)"
                ),
            )

    if dotted in _PATH_CALLS and not scope.has_path_check:
        path_args = list(call.args)
        for kw_name in ("file", "filename", "path"):
            kw_node = _kwarg(call, kw_name)
            if kw_node is not None:
                path_args.append(kw_node)
        for arg in path_args:
            if not _is_sanitized_path_expr(arg) and _references_tainted_input(arg, scope):
                return _finding(
                    rule_id="DJ010",
                    file_path=file_path,
                    node=call,
                    lines=lines,
                    message=f"{dotted}() uses unvalidated request input in a filesystem path.",
                    recommendation="Sanitize filenames with `os.path.basename()` and verify `.resolve().is_relative_to(BASE_DIR)`.",
                    fix_example=(
                        "safe_name = os.path.basename(user_file)\n"
                        "target = (UPLOAD_ROOT / safe_name).resolve()\n"
                        "if not target.is_relative_to(UPLOAD_ROOT): raise PermissionDenied()"
                    ),
                )
    return None


def _check_orm_kwargs(
    call: ast.Call, file_path: str, lines: list[str], scope: _FunctionScope
) -> SecurityFinding | None:
    if not isinstance(call.func, ast.Attribute) or call.func.attr not in _ORM_KWARGS_METHODS:
        return None
    for kw in call.keywords:
        if kw.arg is None and _references_tainted_input(kw.value, scope):
            return _finding(
                rule_id="DJ011",
                file_path=file_path,
                node=call,
                lines=lines,
                message=f".{call.func.attr}(**...) unpacks untrusted request data directly into ORM kwargs.",
                recommendation="Explicitly allowlist permitted fields or validate input through a DRF Serializer / Django Form.",
                fix_example="allowed = {k: request.GET[k] for k in ('status', 'category') if k in request.GET}\nqs = Item.objects.filter(**allowed)",
            )
    return None


class _AstSecurityVisitor(ast.NodeVisitor):
    """AST visitor tracking function scope taint and collecting security findings."""

    def __init__(self, file_path: str, lines: list[str]) -> None:
        self.file_path = file_path
        self.lines = lines
        self.findings: list[SecurityFinding] = []
        self._scopes: list[_FunctionScope] = [_FunctionScope()]

    @property
    def _scope(self) -> _FunctionScope:
        return self._scopes[-1]

    def _visit_fn(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for dec in node.decorator_list:
            if _dotted(dec).endswith("csrf_exempt"):
                self.findings.append(
                    _finding(
                        rule_id="DJ003",
                        file_path=self.file_path,
                        node=dec,
                        lines=self.lines,
                        message=f"View '{node.name}' disables CSRF protection via @csrf_exempt.",
                        recommendation="Remove @csrf_exempt unless strictly required for HMAC-signed webhooks.",
                        fix_example="# Verify webhook signatures explicitly or keep CsrfViewMiddleware active",
                    )
                )
        self._scopes.append(_analyze_function_scope(node))
        self.generic_visit(node)
        self._scopes.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_fn(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_fn(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for stmt in node.body:
            if not isinstance(stmt, ast.Assign):
                continue
            target_names = [t.id for t in stmt.targets if isinstance(t, ast.Name)]
            if "permission_classes" in target_names:
                val_text = ast.unparse(stmt.value)
                if "AllowAny" in val_text:
                    self.findings.append(
                        _finding(
                            rule_id="DJ007",
                            file_path=self.file_path,
                            node=stmt,
                            lines=self.lines,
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
                self.findings.append(
                    _finding(
                        rule_id="DJ007",
                        file_path=self.file_path,
                        node=stmt,
                        lines=self.lines,
                        message=f"Serializer '{node.name}' uses fields = '__all__', risking mass assignment or sensitive field leaks.",
                        recommendation="Explicitly list safe serialized fields instead of '__all__'.",
                        fix_example="fields = ('id', 'username', 'email')",
                    )
                )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        for checker in (
            _check_sql_and_xss,
            _check_exec_and_deserialization,
            _check_http_and_crypto,
            _check_redirect_and_path,
            _check_orm_kwargs,
        ):
            finding = checker(node, self.file_path, self.lines, self._scope)
            if finding:
                self.findings.append(finding)
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str):
            for label, pattern in _SECRET_PATTERNS:
                if pattern.search(node.value):
                    masked = f'"{node.value[:6]}***"'
                    self.findings.append(
                        _finding(
                            rule_id="DJSEC006",
                            file_path=self.file_path,
                            node=node,
                            lines=self.lines,
                            snippet_override=masked,
                            message=f"Hardcoded {label} literal detected in source code.",
                            recommendation="Rotate this secret immediately and load it from environment variables.",
                            fix_example="API_KEY = os.environ['API_KEY']",
                        )
                    )
                    break


def scan_python_ast_security(file_path: str, content: str) -> list[SecurityFinding]:
    """Run AST security rules across a Django Python source file."""
    try:
        tree = ast.parse(content, filename=file_path)
    except SyntaxError:
        return []

    lines = content.splitlines()
    visitor = _AstSecurityVisitor(file_path, lines)
    visitor.visit(tree)
    return visitor.findings
