from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from .adapters import KNOWN, discover_sessions
from .audit import scan_sessions
from .detectors import trufflehog
from .detectors.engine import Scanner
from .reader import ENCODING
from .results import Registry

PLACEHOLDER = re.compile(r"\[REDACTED_([A-Z_]+?)_\d{3}\]")


def _located(summary: dict) -> int:
    return summary.get("also_found_by_native", 0) + summary.get("only_trufflehog", 0)


def count_placeholders(files: list[Path]) -> Counter:
    found: Counter = Counter()
    for file in files:
        with open(file, **ENCODING) as handle:
            for line in handle:
                if "[REDACTED_" in line:
                    for match in PLACEHOLDER.finditer(line):
                        found[match.group(1)] += 1
    return found


def _sessions(path: Path) -> list:
    """Sanitized output from `redact` keeps one folder per agent; use that agent's own rules for it."""
    sessions = []
    if path.is_dir():
        for agent in KNOWN:
            if (path / agent).is_dir():
                sessions += discover_sessions([agent], paths=[path / agent])
    return sessions or discover_sessions(paths=[path])


def verify_path(path: Path, strict: bool = False, use_trufflehog: bool = True) -> dict:
    """Rescan sanitized output with the same detectors, plus TruffleHog if available.

    This is a regression check, not a proof: the native detectors are the ones that did the
    redaction, so anything they cannot see is invisible here too. TruffleHog is the only
    independent opinion in the loop.
    """
    sessions = _sessions(path)
    files = [f for s in sessions for f in s.files]
    registry, scanner = Registry(), Scanner(strict=strict)

    external = None
    binary = trufflehog.find_binary() if use_trufflehog else None
    if binary:
        external = trufflehog.run(binary, files, registry.fingerprint)
        scanner.add_literals(external.literals)

    result = scan_sessions(sessions, scanner, registry, external)

    name_hits = Counter()
    for file in files:
        for part in file.relative_to(path).parts if path.is_dir() else (file.name,):
            for hit in scanner.scan(part):
                if hit.actionable:
                    name_hits[hit.category] += 1

    by_status = result["findings"]["occurrences_by_status"]
    unredacted = by_status.get("confirmed", 0) + by_status.get("suspected", 0)
    result["verification"] = {
        "path_checked": path.name,
        "files": len(files),
        "unredacted_occurrences": unredacted,
        "unredacted_unique": sum(
            1 for g in result["groups"] if g["status"] in ("confirmed", "suspected")
        ),
        "flagged_for_review_occurrences": by_status.get("review", 0),
        "file_name_findings": dict(name_hits),
        "placeholders_present": dict(count_placeholders(files)),
        "invalid_json_lines": result["totals"]["malformed_lines"],
        # Only values TruffleHog reported inside strings this tool reads count against the output.
        # The rest sit in fields it skips on purpose (signatures, encrypted reasoning, attachments).
        "trufflehog_unique_remaining": _located(result["trufflehog"]) if external else None,
        "trufflehog_in_unscanned_fields": result["trufflehog"].get("not_located_in_scanned_strings") if external else None,
    }
    return result
