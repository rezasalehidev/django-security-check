"""Command-line interface for django-security-check."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ._version import __version__
from .baseline import save_baseline
from .fixer import apply_fixes
from .formatters import (
    format_json_report,
    format_markdown_report,
    format_pretty_report,
    format_sarif_report,
)
from .rules_catalog import RULE_DEFINITIONS
from .scanner import (
    exceeds_fail_threshold,
    load_config,
    meets_min_score,
    scan_django_project,
)
from .types import FailThreshold, OutputFormat, ScanOptions


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="django-security-check",
        description="AST-powered security auditor & auto-fixer for Django & DRF.",
    )
    parser.add_argument("dir", nargs="?", default=".", help="Django project root directory")
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--format",
        choices=("pretty", "json", "sarif", "markdown"),
        default="pretty",
        help="Output format (default: pretty)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default=None,
        help="Exit 1 when findings >= severity threshold (default: high)",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=None,
        help="Exit 1 when security score is below this threshold (0-100)",
    )
    parser.add_argument("--fix", action="store_true", help="Apply safe automatic fixes")
    parser.add_argument("--dry-run", action="store_true", help="Preview auto-fixes without writing")
    parser.add_argument("--ignore", default="", help="Comma-separated rule IDs to skip")
    parser.add_argument("--only", default="", help="Comma-separated rule IDs to run")
    parser.add_argument(
        "--ignore-paths",
        default="",
        help="Comma-separated path substrings to skip",
    )
    parser.add_argument("--config", default=None, help="Path to JSON or TOML config file")
    parser.add_argument(
        "--baseline",
        default=None,
        help="Path to baseline JSON file to suppress known findings",
    )
    parser.add_argument(
        "--write-baseline",
        default=None,
        help="Write current findings as a baseline JSON file and exit 0",
    )
    parser.add_argument("--rules", action="store_true", help="List all built-in security rules")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    return parser


def _split_csv(value: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in value.split(",") if item.strip())


def _print_rules() -> None:
    print("\nBuilt-in Django Security Rules:\n")
    for rule in RULE_DEFINITIONS:
        print(f"  {rule.id:<10} [{rule.severity.upper():<8}] {rule.title}")
        print(f"             {rule.description}")
    print()


def _resolve_min_score(cli_val: int | None, cfg: dict[str, object]) -> int | None:
    raw = cli_val if cli_val is not None else cfg.get("min_score")
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int) or not (0 <= raw <= 100):
        raise ValueError("--min-score must be an integer between 0 and 100.")
    return raw


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning exit status code."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.rules:
        _print_rules()
        return 0

    root = Path(args.dir).resolve()
    cfg = load_config(root, args.config)
    threshold: FailThreshold = args.fail_on or cfg.get("fail_on") or "high"  # type: ignore[assignment]
    ignore = _split_csv(args.ignore)
    only = _split_csv(args.only)
    ignore_paths = _split_csv(args.ignore_paths)

    try:
        min_score = _resolve_min_score(args.min_score, cfg)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.write_baseline:
        baseline_report = scan_django_project(
            ScanOptions(
                root_dir=str(root),
                ignore_rules=ignore,
                only_rules=only,
                ignore_paths=ignore_paths,
                config_path=args.config,
            )
        )
        out_path = save_baseline((root / args.write_baseline).resolve(), baseline_report)
        print(f"Wrote baseline ({len(baseline_report.findings)} finding(s)) to {out_path}.")
        return 0

    scan_opts = ScanOptions(
        root_dir=str(root),
        ignore_rules=ignore,
        only_rules=only,
        ignore_paths=ignore_paths,
        config_path=args.config,
        baseline_path=args.baseline,
    )
    try:
        report = scan_django_project(scan_opts)
    except (FileNotFoundError, TypeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.fix or args.dry_run:
        fix_res = apply_fixes(str(root), report.findings, dry_run=args.dry_run)
        if args.format == "pretty":
            verb = "[Dry Run] Would apply" if args.dry_run else "Applied"
            print(
                f"\n{verb} {fix_res.applied_count} fix(es) across {len(fix_res.fixed_files)} file(s)."
            )
        if args.fix and fix_res.applied_count > 0:
            report = scan_django_project(scan_opts)

    fmt: OutputFormat = args.format
    if fmt == "json":
        print(format_json_report(report))
    elif fmt == "sarif":
        print(format_sarif_report(report))
    elif fmt == "markdown":
        print(format_markdown_report(report))
    else:
        use_color = (not args.no_color) and sys.stdout.isatty()
        print(format_pretty_report(report, use_color=use_color))

    failed_severity = exceeds_fail_threshold(report.findings, threshold)
    failed_score = not meets_min_score(report, min_score)
    return 1 if (failed_severity or failed_score) else 0


if __name__ == "__main__":
    raise SystemExit(main())
