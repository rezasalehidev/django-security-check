"""Optional Django management command: `python manage.py security_check`."""

from __future__ import annotations

from pathlib import Path

try:
    from django.conf import settings
    from django.core.management.base import BaseCommand, CommandError
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "django-security-check management command requires Django. Install with: pip install 'django-security-check[django]'"
    ) from exc

from ...baseline import save_baseline
from ...fixer import apply_fixes
from ...formatters import (
    format_json_report,
    format_markdown_report,
    format_pretty_report,
    format_sarif_report,
)
from ...scanner import exceeds_fail_threshold, meets_min_score, scan_django_project
from ...types import ScanOptions


class Command(BaseCommand):
    """Audit Django codebase, settings, and templates for security vulnerabilities."""

    help = "Scan Django views, settings, DRF serializers, and templates for security flaws."

    def add_arguments(self, parser) -> None:
        parser.add_argument(
            "--format",
            choices=("pretty", "json", "sarif", "markdown"),
            default="pretty",
        )
        parser.add_argument(
            "--fail-on",
            choices=("critical", "high", "medium", "low", "none"),
            default="high",
        )
        parser.add_argument("--min-score", type=int, default=None)
        parser.add_argument("--fix", action="store_true")
        parser.add_argument("--ignore", default="")
        parser.add_argument("--ignore-paths", default="")
        parser.add_argument("--baseline", default=None)
        parser.add_argument("--write-baseline", default=None)

    def handle(self, *args, **options) -> None:
        root_dir = str(getattr(settings, "BASE_DIR", "."))
        ignore = tuple(i.strip() for i in options["ignore"].split(",") if i.strip())
        ignore_paths = tuple(i.strip() for i in options["ignore_paths"].split(",") if i.strip())

        if options["write_baseline"]:
            baseline_report = scan_django_project(
                ScanOptions(
                    root_dir=root_dir,
                    ignore_rules=ignore,
                    ignore_paths=ignore_paths,
                )
            )
            out_path = save_baseline(
                (Path(root_dir) / options["write_baseline"]).resolve(), baseline_report
            )
            self.stdout.write(
                f"Wrote baseline ({len(baseline_report.findings)} finding(s)) to {out_path}."
            )
            return

        scan_opts = ScanOptions(
            root_dir=root_dir,
            ignore_rules=ignore,
            ignore_paths=ignore_paths,
            baseline_path=options["baseline"],
        )
        report = scan_django_project(scan_opts)

        if options["fix"]:
            apply_fixes(root_dir, report.findings)
            report = scan_django_project(scan_opts)

        fmt = options["format"]
        if fmt == "json":
            self.stdout.write(format_json_report(report))
        elif fmt == "sarif":
            self.stdout.write(format_sarif_report(report))
        elif fmt == "markdown":
            self.stdout.write(format_markdown_report(report))
        else:
            self.stdout.write(format_pretty_report(report, use_color=self.stdout.isatty()))

        if exceeds_fail_threshold(report.findings, options["fail_on"]) or not meets_min_score(
            report, options["min_score"]
        ):
            raise CommandError("Django security check failed threshold.")
