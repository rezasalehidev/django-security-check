"""Inline suppression helpers for Python and Django HTML templates."""

from __future__ import annotations

import re

_SUPPRESSION_RE = re.compile(
    r"(?:#|<!--|\{#)\s*djsec-ignore(?:\s+([A-Z0-9_,\s-]+?))?(?:\s*-->|\s*#\})?$",
    re.IGNORECASE,
)


def _parse_ids(line_text: str) -> set[str] | str | None:
    match = _SUPPRESSION_RE.search(line_text.strip())
    if not match:
        return None
    raw = (match.group(1) or "").strip()
    if not raw:
        return "all"
    ids = {part.strip().upper() for part in re.split(r"[,\s]+", raw) if part.strip()}
    return ids if ids else "all"


def is_finding_suppressed(lines: list[str], line: int, rule_id: str) -> bool:
    """Return True if a finding at 1-based ``line`` is suppressed via ``djsec-ignore``."""
    target = rule_id.upper()
    for idx in (line - 1, line - 2):
        if 0 <= idx < len(lines):
            parsed = _parse_ids(lines[idx])
            if parsed == "all":
                return True
            if isinstance(parsed, set) and target in parsed:
                return True
    return False
