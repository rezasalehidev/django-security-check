"""Optional Django management command: `python manage.py security_check`."""

from __future__ import annotations

try:
    from django.conf import settings
    from django.core.management.base import BaseCommand, CommandError
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "django-security-check management command requires Django. Install with: pip install 'django-security-check[django]'"
    ) from exc

from ...fixer import apply_fixes
from ...formatters import format_json_report, format_pretty_report, format_sarif_report
from ...scanner import exceeds_fail_threshold, scan_django_project
from ...types import ScanOptions


class Command(BaseCommand):
    """Audit Django codebase, settings, and templates for security vulnerabilities."""

    help = "Scan Django views, settings, DRF serializers, and templates for security flaws."

    def add_arguments(self, parser) -> None:
        parser.add_argument("--format", choices=("pretty", "json", "sarif"), default="pretty")
        parser.add_argument(
            "--fail-on",
            choices=("critical", "high", "medium", "low", "none"),
            default="high",
        )
        parser.add_argument("--fix", action="store_true")
        parser.add_argument("--ignore", default="")

    def handle(self, *args, **options) -> None:
        root_dir = str(getattr(settings, "BASE_DIR", "."))
        ignore = tuple(i.strip() for i in options["ignore"].split(",") if i.strip())
        report = scan_django_project(ScanOptions(root_dir=root_dir, ignore_rules=ignore))

        if options["fix"]:
            apply_fixes(root_dir, report.findings)
            report = scan_django_project(ScanOptions(root_dir=root_dir, ignore_rules=ignore))

        fmt = options["format"]
        if fmt == "json":
            self.stdout.write(format_json_report(report))
        elif fmt == "sarif":
            self.stdout.write(format_sarif_report(report))
        else:
            self.stdout.write(format_pretty_report(report, use_color=self.stdout.isatty()))

        if exceeds_fail_threshold(report.findings, options["fail_on"]):
            raise CommandError("Django security check failed threshold.")
