"""Catalog of all built-in Django & DRF security rules."""

from __future__ import annotations

from .types import RuleDefinition

RULE_DEFINITIONS: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        id="DJ001",
        title="Potential SQL Injection in Raw Django Query",
        severity="critical",
        category="injection",
        description="Using f-strings, %, .format(), or + in .raw(), .extra(), RawSQL(), or cursor.execute() instead of parameterized %s arguments.",
    ),
    RuleDefinition(
        id="DJ002",
        title="XSS Risk via mark_safe or Improper format_html",
        severity="high",
        category="xss",
        description="Passing formatted/concatenated strings to mark_safe() or an f-string to format_html() bypasses Django HTML escaping.",
    ),
    RuleDefinition(
        id="DJ003",
        title="View Disables CSRF Protection (@csrf_exempt)",
        severity="high",
        category="csrf",
        description="@csrf_exempt removes CSRF protection; keep it only on signature-verified webhook endpoints.",
    ),
    RuleDefinition(
        id="DJ004",
        title="Unsafe Deserialization or Code Execution",
        severity="critical",
        category="injection",
        description="pickle.loads(), yaml.load() without SafeLoader, eval(), or exec() allows arbitrary code execution.",
    ),
    RuleDefinition(
        id="DJ005",
        title="Command Injection Risk in subprocess / os.system",
        severity="critical",
        category="injection",
        description="os.system(), os.popen(), or subprocess(..., shell=True) with dynamic input permits shell injection.",
    ),
    RuleDefinition(
        id="DJ006",
        title="SSRF or Disabled TLS Verification in HTTP Client",
        severity="high",
        category="ssrf",
        description="Passing request-controlled URLs into requests/httpx without allowlisting, or setting verify=False.",
    ),
    RuleDefinition(
        id="DJ007",
        title="Permissive DRF Permission or Over-Exposed Serializer",
        severity="high",
        category="drf",
        description="Using AllowAny or ModelSerializer fields='__all__' on sensitive/user models exposes internal fields or endpoints.",
    ),
    RuleDefinition(
        id="DJ008",
        title="Weak Hash Algorithm or Non-CSPRNG Token Generation",
        severity="medium",
        category="crypto",
        description="hashlib.md5/sha1 for security or random.* for tokens/OTPs instead of secrets module.",
    ),
    RuleDefinition(
        id="DJ009",
        title="Unvalidated Open Redirect",
        severity="high",
        category="redirect",
        description="Passing request-controlled URLs to redirect() or HttpResponseRedirect() without url_has_allowed_host_and_scheme() allows open redirect attacks.",
    ),
    RuleDefinition(
        id="DJ010",
        title="Path Traversal Risk via Request Input",
        severity="high",
        category="injection",
        description="Using unvalidated request input in open(), os.path.join(), Path(), or FileResponse() can expose arbitrary server files.",
    ),
    RuleDefinition(
        id="DJ011",
        title="ORM Kwargs Injection or Mass Assignment via **request",
        severity="high",
        category="drf",
        description="Unpacking request.GET, request.POST, or request.data directly into ORM methods (.filter(), .exclude(), .create(), .update()) allows relationship traversal or mass assignment.",
    ),
    RuleDefinition(
        id="DJSEC001",
        title="DEBUG = True Hardcoded in Settings",
        severity="critical",
        category="settings",
        description="Hardcoded DEBUG = True exposes tracebacks, settings, and SQL queries in production.",
    ),
    RuleDefinition(
        id="DJSEC002",
        title="Hardcoded SECRET_KEY in Settings",
        severity="critical",
        category="secrets",
        description="SECRET_KEY should be loaded from environment variables or a secret manager, never committed as a string literal.",
    ),
    RuleDefinition(
        id="DJSEC003",
        title="Wildcard ALLOWED_HOSTS = ['*']",
        severity="high",
        category="settings",
        description="Wildcard ALLOWED_HOSTS disables HTTP Host header validation.",
    ),
    RuleDefinition(
        id="DJSEC004",
        title="Permissive CORS Combined with Credentials",
        severity="high",
        category="settings",
        description="CORS_ALLOW_ALL_ORIGINS = True together with CORS_ALLOW_CREDENTIALS = True exposes authenticated responses.",
    ),
    RuleDefinition(
        id="DJSEC005",
        title="Insecure Session, CSRF, or SSL Redirect Setting",
        severity="medium",
        category="settings",
        description="Explicitly disabling SESSION_COOKIE_SECURE, CSRF_COOKIE_SECURE, SESSION_COOKIE_HTTPONLY, or SECURE_SSL_REDIRECT weakens transport/cookie security.",
    ),
    RuleDefinition(
        id="DJSEC006",
        title="Hardcoded Cloud Key, Private Key, or DB Password",
        severity="critical",
        category="secrets",
        description="Live API keys, private keys, or database URIs with passwords detected in source files.",
    ),
    RuleDefinition(
        id="DJSEC007",
        title="Hardcoded Database Password or Disabled Password Validators",
        severity="high",
        category="settings",
        description="Hardcoding database credentials in DATABASES or setting AUTH_PASSWORD_VALIDATORS = [] weakens credential security.",
    ),
    RuleDefinition(
        id="DJTPL001",
        title="Unescaped HTML via |safe or {% autoescape off %}",
        severity="high",
        category="template",
        description="Disabling template autoescaping risks stored/reflected XSS when rendering user-controlled content.",
    ),
    RuleDefinition(
        id="DJTPL002",
        title="External Link Missing rel='noopener noreferrer'",
        severity="medium",
        category="template",
        description="Anchor tags with target='_blank' without rel='noopener noreferrer' allow reverse tabnabbing.",
    ),
    RuleDefinition(
        id="DJGIT001",
        title=".gitignore Does Not Exclude .env Files",
        severity="high",
        category="git",
        description="Missing .env ignore rules increases the risk of committing Django secrets.",
    ),
)

RULE_MAP: dict[str, RuleDefinition] = {rule.id: rule for rule in RULE_DEFINITIONS}
