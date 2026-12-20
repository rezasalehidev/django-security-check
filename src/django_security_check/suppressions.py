"""Inline and file-level suppression helpers for Python and Django HTML templates."""

from __future__ import annotations

import re

_LINE_SUPPRESSION_RE = re.compile(
    r"(?:#|<!--|\{#)\s*djsec-ignore(?!-file\b)(?:\s+([A-Z0-9_,\s-]+?))?(?:\s*-->|\s*#\})?$",
    re.IGNORECASE,
)
_FILE_SUPPRESSION_RE = re.compile(
    r"(?:#|<!--|\{#)\s*djsec-ignore-file(?:\s+([A-Z0-9_,\s-]+?))?(?:\s*-->|\s*#\})?$",
    re.IGNORECASE,
)
_FILE_HEADER_LIMIT = 15


def _parse_rule_spec(pattern: re.Pattern[str], line_text: str) -> set[str] | str | None:
    match = pattern.search(line_text.strip())
    if not match:
        return None
    raw = (match.group(1) or "").strip()
    if not raw:
        return "all"
    ids = {part.strip().upper() for part in re.split(r"[,\s]+", raw) if part.strip()}
    return ids if ids else "all"


def _matches_spec(spec: set[str] | str | None, target_rule: str) -> bool:
    if spec == "all":
        return True
    return isinstance(spec, set) and target_rule in spec


def is_file_suppressed(lines: list[str], rule_id: str) -> bool:
    """Return True if a file header contains a matching ``djsec-ignore-file`` directive."""
    target = rule_id.upper()
    for line_text in lines[:_FILE_HEADER_LIMIT]:
        if _matches_spec(_parse_rule_spec(_FILE_SUPPRESSION_RE, line_text), target):
            return True
    return False


def is_finding_suppressed(lines: list[str], line: int, rule_id: str) -> bool:
    """Return True if a finding at 1-based ``line`` is suppressed via ``djsec-ignore``."""
    target = rule_id.upper()
    if is_file_suppressed(lines, target):
        return True
    for idx in (line - 1, line - 2):
        if 0 <= idx < len(lines) and _matches_spec(
            _parse_rule_spec(_LINE_SUPPRESSION_RE, lines[idx]), target
        ):
            return True
    return False
