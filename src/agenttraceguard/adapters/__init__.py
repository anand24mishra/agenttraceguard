from __future__ import annotations

from pathlib import Path

from .base import Adapter, Session
from .claude import ClaudeAdapter
from .codex import CodexAdapter
from .generic import GenericAdapter
from .pi import PiAdapter

KNOWN = {cls.name: cls for cls in (ClaudeAdapter, CodexAdapter, PiAdapter)}
# Hermes keeps sessions in a database; its JSONL export is read with the generic adapter.
AGENT_CHOICES = [*KNOWN, "hermes", "generic"]


def get_adapter(name: str, home: Path | None = None) -> Adapter:
    if name in KNOWN:
        return KNOWN[name](home)
    return GenericAdapter(name, home)


def discover_sessions(
    agents: list[str] | None = None,
    paths: list[Path] | None = None,
    last: int | None = None,
    home: Path | None = None,
) -> list[Session]:
    """Newest-first sessions for the chosen agents, or for explicit paths."""
    sessions: list[Session] = []
    if paths:
        name = agents[0] if agents and agents[0] != "all" else "generic"
        adapter = get_adapter(name, home)
        for path in paths:
            sessions.extend(adapter.find_sessions(path.expanduser()))
    else:
        wanted = agents if agents and "all" not in agents else list(KNOWN)
        for name in wanted:
            sessions.extend(get_adapter(name, home).discover())
    sessions.sort(key=lambda s: s.mtime, reverse=True)
    return sessions[:last] if last else sessions


__all__ = ["Adapter", "Session", "AGENT_CHOICES", "KNOWN", "discover_sessions", "get_adapter"]
