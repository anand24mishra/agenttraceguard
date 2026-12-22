from __future__ import annotations

import time
from collections import Counter, defaultdict
from datetime import datetime, timezone

from . import __version__
from .adapters import Session, get_adapter
from .detectors.engine import Scanner
from .detectors.trufflehog import TruffleResult
from .processor import FileStats, process_file
from .results import Registry

SEVERITY_ORDER = ["critical", "high", "medium", "low"]


def scan_sessions(
    sessions: list[Session], scanner: Scanner, registry: Registry, trufflehog: TruffleResult | None = None
) -> dict:
    """Scan every file of every session and return a JSON-safe summary (no secret values)."""
    started = time.perf_counter()
    totals = FileStats()
    per_session = []
    for session in sessions:
        adapter = get_adapter(session.agent)
        session_stats = FileStats()
        for file in session.files:
            stats = process_file(file, adapter, session.session_id, scanner, registry)
            for name in vars(totals):
                setattr(session_stats, name, getattr(session_stats, name) + getattr(stats, name))
        for name in vars(totals):
            setattr(totals, name, getattr(totals, name) + getattr(session_stats, name))
        per_session.append((session, session_stats))
    elapsed = time.perf_counter() - started
    result = summarise(sessions, per_session, totals, registry, elapsed, scanner.strict)
    result["trufflehog"] = trufflehog_summary(trufflehog, scanner, registry)
    return result


def trufflehog_summary(th: TruffleResult | None, scanner: Scanner, registry: Registry) -> dict:
    if th is None:
        return {"ran": False}
    located = {registry.fingerprint(v): agreed for v, agreed in scanner.literals_seen.items()}
    reported = set(th.unique)
    located_reported = reported & set(located)
    return {
        "ran": not th.error,
        "error": th.error,
        "version": th.version,
        "network_denied_by_os": th.network_denied,
        "seconds": th.seconds,
        "detections": th.detections,
        "unique": len(reported),
        "by_detector": dict(th.by_detector.most_common()),
        "also_found_by_native": sum(1 for fp in located_reported if located[fp]),
        "only_trufflehog": sum(1 for fp in located_reported if not located[fp]),
        "placeholder_or_too_short": len(reported & th.skipped),
        "not_located_in_scanned_strings": len(reported - set(located) - th.skipped),
    }


def summarise(sessions, per_session, totals: FileStats, registry: Registry, elapsed: float, strict: bool) -> dict:
    groups = list(registry.groups.values())
    by_session_unique: Counter[str] = Counter()
    for group in groups:
        for session_id in group.sessions:
            by_session_unique[session_id] += 1

    agents: dict[str, dict] = defaultdict(lambda: {"sessions": 0, "bytes": 0, "occurrences": 0, "unique": 0})
    for session, stats in per_session:
        agents[session.agent]["sessions"] += 1
        agents[session.agent]["bytes"] += stats.bytes
    for (agent, _cat, _sev, _status), count in registry.occurrences.items():
        agents[agent]["occurrences"] += count
    for group in groups:
        for agent in group.agents:
            agents[agent]["unique"] += 1

    def tally(key) -> dict:
        occ: Counter[str] = Counter()
        for k, count in registry.occurrences.items():
            occ[key(k)] += count
        return dict(occ)

    unique_by_category = Counter(g.category for g in groups)
    unique_by_severity = Counter(g.severity for g in groups)
    unique_by_status = Counter(g.status for g in groups)

    ignored: dict[str, Counter] = {"placeholder": Counter(), "false_positive": Counter()}
    for (rule, status, reason), count in registry.ignored.items():
        ignored[status][f"{rule}:{reason}"] += count

    code = [g for g in groups if g.category == "PRIVATE_CODE"]
    attachments = [g for g in groups if g.category == "ATTACHMENT"]
    return {
        "tool": "agenttraceguard",
        "version": __version__,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "strict": strict,
        "totals": {
            "sessions": len(sessions),
            "files": sum(len(s.files) for s in sessions),
            "bytes": totals.bytes,
            "lines": totals.lines,
            "malformed_lines": totals.malformed,
            "strings_scanned": totals.leaves,
            "opaque_bytes_skipped": totals.opaque_bytes,
            "seconds": round(elapsed, 2),
        },
        "findings": {
            "occurrences": sum(registry.occurrences.values()),
            "unique": len(groups),
            "occurrences_by_category": tally(lambda k: k[1]),
            "occurrences_by_severity": tally(lambda k: k[2]),
            "occurrences_by_status": tally(lambda k: k[3]),
            "unique_by_category": dict(unique_by_category),
            "unique_by_severity": {s: unique_by_severity.get(s, 0) for s in SEVERITY_ORDER},
            "unique_by_status": dict(unique_by_status),
            "unique_by_engine": dict(Counter("both" if "both" in g.engines else "+".join(sorted(g.engines)) for g in groups)),
        },
        "private_code": {"unique_blocks": len(code), "unique_bytes": sum(g.length for g in code)},
        "attachments": {"unique": len(attachments), "unique_bytes": sum(g.length for g in attachments)},
        "agents": dict(agents),
        "ignored": {
            status: {"occurrences": sum(counter.values()), "by_reason": dict(counter.most_common())}
            for status, counter in ignored.items()
        },
        "sessions": [
            {
                "agent": session.agent,
                "id": session.session_id,
                "files": len(session.files),
                "bytes": stats.bytes,
                "unique_findings": by_session_unique.get(session.session_id, 0),
            }
            for session, stats in per_session
        ],
        "groups": [
            {
                "fingerprint": g.fingerprint,
                "category": g.category,
                "rules": sorted(g.rules),
                "severity": g.severity,
                "status": g.status,
                "length": g.length,
                "shape": g.shape,
                "occurrences": g.occurrences,
                "agents": sorted(g.agents),
                "sessions": len(g.sessions),
                "engines": sorted(g.engines),
                "examples": g.examples,
            }
            for g in sorted(groups, key=lambda g: (SEVERITY_ORDER.index(g.severity), -g.occurrences))
        ],
    }
