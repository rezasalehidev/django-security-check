"""Core data types for django-security-check."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal

Severity = Literal["critical", "high", "medium", "low"]
FailThreshold = Literal["critical", "high", "medium", "low", "none"]
OutputFormat = Literal["pretty", "json", "sarif", "markdown"]
Grade = Literal["A", "B", "C", "D", "F"]


@dataclass(frozen=True)
class AutoFix:
    """Deterministic auto-fix transformation."""

    description: str
    apply: Callable[[str], str]


@dataclass(frozen=True)
class RuleDefinition:
    """Metadata describing a Django security rule."""

    id: str
    title: str
    severity: Severity
    category: str
    description: str


@dataclass(frozen=True)
class SecurityFinding:
    """Single security issue discovered in a Django project."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    file_path: str
    line: int
    column: int
    snippet: str
    message: str
    recommendation: str
    fix_example: str
    auto_fix: AutoFix | None = None


@dataclass(frozen=True)
class ScanOptions:
    """Options accepted by ``scan_django_project``."""

    root_dir: str
    ignore_rules: tuple[str, ...] = ()
    only_rules: tuple[str, ...] = ()
    ignore_paths: tuple[str, ...] = ()
    config_path: str | None = None
    baseline_path: str | None = None


@dataclass(frozen=True)
class ScanSummary:
    """Aggregated counts and security score."""

    total: int
    critical: int
    high: int
    medium: int
    low: int
    fixable: int
    score: int
    grade: Grade
    files_scanned: int
    duration_ms: int
    baseline_suppressed: int = 0


@dataclass(frozen=True)
class ScanReport:
    """Complete output returned by ``scan_django_project``."""

    root_dir: str
    findings: list[SecurityFinding] = field(default_factory=list)
    summary: ScanSummary | None = None


@dataclass(frozen=True)
class FixResult:
    """Result returned by ``apply_fixes``."""

    fixed_files: list[str]
    applied_count: int
