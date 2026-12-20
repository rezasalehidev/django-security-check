"""AST-powered security auditor and auto-fixer for Django & DRF projects."""

from ._version import __version__
from .baseline import (
    build_baseline,
    compute_finding_fingerprint,
    filter_baseline_findings,
    load_baseline,
    save_baseline,
)
from .fixer import apply_fixes
from .formatters import (
    format_json_report,
    format_markdown_report,
    format_pretty_report,
    format_sarif_report,
)
from .rules_catalog import RULE_DEFINITIONS, RULE_MAP
from .scanner import exceeds_fail_threshold, meets_min_score, scan_django_project
from .suppressions import is_file_suppressed, is_finding_suppressed
from .types import (
    FailThreshold,
    FixResult,
    Grade,
    OutputFormat,
    RuleDefinition,
    ScanOptions,
    ScanReport,
    ScanSummary,
    SecurityFinding,
    Severity,
)

__all__ = [
    "RULE_DEFINITIONS",
    "RULE_MAP",
    "FailThreshold",
    "FixResult",
    "Grade",
    "OutputFormat",
    "RuleDefinition",
    "ScanOptions",
    "ScanReport",
    "ScanSummary",
    "SecurityFinding",
    "Severity",
    "__version__",
    "apply_fixes",
    "build_baseline",
    "compute_finding_fingerprint",
    "exceeds_fail_threshold",
    "filter_baseline_findings",
    "format_json_report",
    "format_markdown_report",
    "format_pretty_report",
    "format_sarif_report",
    "is_file_suppressed",
    "is_finding_suppressed",
    "load_baseline",
    "meets_min_score",
    "save_baseline",
    "scan_django_project",
]
