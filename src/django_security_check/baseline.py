"""Baseline fingerprinting and filtering for incremental security adoption."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

from ._version import __version__
from .types import ScanReport, SecurityFinding


def _normalized_key(finding: SecurityFinding) -> tuple[str, str, str]:
    normalized_snippet = " ".join(finding.snippet.split())
    return (finding.rule_id.upper(), finding.file_path, normalized_snippet)


def compute_finding_fingerprint(finding: SecurityFinding, occurrence: int = 0) -> str:
    """Compute a line-number-tolerant SHA-256 fingerprint for a finding."""
    rule_id, file_path, normalized_snippet = _normalized_key(finding)
    raw = f"{rule_id}|{file_path}|{normalized_snippet}|{occurrence}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def assign_fingerprints(findings: list[SecurityFinding]) -> list[tuple[str, SecurityFinding]]:
    """Assign unique, deterministic fingerprints to a list of findings."""
    seen: Counter[tuple[str, str, str]] = Counter()
    result: list[tuple[str, SecurityFinding]] = []
    for finding in findings:
        key = _normalized_key(finding)
        idx = seen[key]
        seen[key] += 1
        result.append((compute_finding_fingerprint(finding, occurrence=idx), finding))
    return result


def build_baseline(report: ScanReport) -> dict[str, object]:
    """Build a JSON-serializable baseline payload from a scan report."""
    entries = [
        {
            "fingerprint": fp,
            "rule_id": finding.rule_id,
            "file_path": finding.file_path,
            "severity": finding.severity,
            "line": finding.line,
        }
        for fp, finding in assign_fingerprints(report.findings)
    ]
    return {
        "version": 1,
        "tool": "django-security-check",
        "tool_version": __version__,
        "entries": entries,
    }


def save_baseline(path: str | Path, report: ScanReport) -> Path:
    """Write a baseline JSON file to disk and return the resolved path."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = build_baseline(report)
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return target


def load_baseline(path: str | Path) -> set[str]:
    """Load baseline finding fingerprints from a JSON file."""
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"Baseline file not found: {target}")
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid baseline JSON in {target}: {exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        msg = f"Invalid baseline format in {target}: expected object with 'entries' list"
        raise TypeError(msg)

    fingerprints: set[str] = set()
    for entry in data["entries"]:
        if isinstance(entry, dict) and isinstance(entry.get("fingerprint"), str):
            fingerprints.add(entry["fingerprint"])
    return fingerprints


def filter_baseline_findings(
    findings: list[SecurityFinding],
    baseline_fingerprints: set[str],
) -> tuple[list[SecurityFinding], int]:
    """Filter out findings matching ``baseline_fingerprints`` and return ``(new_findings, suppressed_count)``."""
    if not baseline_fingerprints:
        return list(findings), 0

    kept: list[SecurityFinding] = []
    suppressed = 0
    for fp, finding in assign_fingerprints(findings):
        if fp in baseline_fingerprints:
            suppressed += 1
        else:
            kept.append(finding)
    return kept, suppressed
