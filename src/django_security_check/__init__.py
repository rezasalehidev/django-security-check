"""AST-powered security auditor and auto-fixer for Django & DRF projects."""

from .fixer import apply_fixes
from .formatters import format_json_report, format_pretty_report, format_sarif_report
from .rules_catalog import RULE_DEFINITIONS, RULE_MAP
from .scanner import exceeds_fail_threshold, scan_django_project
from .types import (
    FixResult,
    RuleDefinition,
    ScanOptions,
    ScanReport,
    ScanSummary,
    SecurityFinding,
    Severity,
)

__version__ = "0.1.0"

__all__ = [
    "RULE_DEFINITIONS",
    "RULE_MAP",
    "FixResult",
    "RuleDefinition",
    "ScanOptions",
    "ScanReport",
    "ScanSummary",
    "SecurityFinding",
    "Severity",
    "__version__",
    "apply_fixes",
    "exceeds_fail_threshold",
    "format_json_report",
    "format_pretty_report",
    "format_sarif_report",
    "scan_django_project",
]
