from __future__ import annotations

import hashlib
import hmac
import os
import re
from collections import Counter
from dataclasses import dataclass, field

from .models import Hit

MAX_EXAMPLES = 3


def shape_of(value: str, limit: int = 12) -> str:
    """Character-class outline such as 'a4A2d6': enough to triage a finding, not to recover it."""
    out: list[str] = []
    last = ""
    for ch in value:
        cls = "a" if ch.islower() else "A" if ch.isupper() else "d" if ch.isdigit() else "#"
        if out and cls == last:
            out[-1] = out[-1][0] + str(int(out[-1][1:] or 1) + 1)
        else:
            out.append(cls)
        last = cls
        if len(out) > limit:
            return "".join(out) + "..."
    return "".join(out)


def json_path(path: tuple) -> str:
    return re.sub(r"^\.", "", "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in path))


@dataclass
class Group:
    fingerprint: str
    category: str
    rules: set[str]
    severity: str
    status: str
    length: int
    shape: str
    occurrences: int = 0
    agents: set[str] = field(default_factory=set)
    sessions: set[str] = field(default_factory=set)
    engines: set[str] = field(default_factory=set)
    examples: list[dict] = field(default_factory=list)


class Registry:
    """Counts findings without ever storing the values behind them.

    Values are identified by a salted HMAC. The salt is random per run and never
    written out, so the fingerprints in a report cannot be used to test guesses
    against it.
    """

    def __init__(self, salt: bytes | None = None):
        self.salt = salt or os.urandom(16)
        self.groups: dict[str, Group] = {}
        self.ignored: Counter[tuple[str, str, str]] = Counter()
        self.occurrences: Counter[tuple[str, str, str, str]] = Counter()

    def fingerprint(self, norm: str) -> str:
        return hmac.new(self.salt, norm.encode("utf-8", "surrogateescape"), hashlib.sha256).hexdigest()[:12]

    def add(self, hit: Hit, agent: str, session: str, location: dict) -> None:
        if not hit.actionable:
            self.ignored[(hit.rule, hit.status, hit.reason)] += 1
            return
        fp = self.fingerprint(hit.norm)
        group = self.groups.get(fp)
        if group is None:
            length = hit.end - hit.start
            outline = shape_of(hit.value) if length <= 300 else "block"
            group = self.groups[fp] = Group(fp, hit.category, set(), hit.severity, hit.status, length, outline)
        group.rules.add(hit.rule)
        group.engines.add(hit.engine)
        group.occurrences += 1
        group.agents.add(agent)
        group.sessions.add(session)
        if hit.status == "confirmed":
            group.status = "confirmed"
        if len(group.examples) < MAX_EXAMPLES:
            group.examples.append(location)
        self.occurrences[(agent, hit.category, hit.severity, hit.status)] += 1
