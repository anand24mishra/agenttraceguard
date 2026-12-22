from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Session:
    agent: str
    session_id: str
    path: Path
    root: Path
    related: list[Path] = field(default_factory=list)

    @property
    def files(self) -> list[Path]:
        return [self.path, *self.related]

    @property
    def size(self) -> int:
        return sum(f.stat().st_size for f in self.files if f.exists())

    @property
    def mtime(self) -> float:
        return max(f.stat().st_mtime for f in self.files if f.exists())


class Adapter:
    name = "generic"
    description = ""

    def __init__(self, home: Path | None = None):
        self.home = home or Path.home()

    def default_roots(self) -> list[Path]:
        return []

    def find_sessions(self, root: Path) -> list[Session]:
        return [
            Session(self.name, p.stem, p, root)
            for p in sorted(root.rglob("*.jsonl"))
            if p.is_file()
        ]

    def discover(self, roots: list[Path] | None = None) -> list[Session]:
        sessions: list[Session] = []
        for root in roots if roots is not None else self.default_roots():
            if root.is_dir():
                sessions.extend(self.find_sessions(root))
        return sessions


def env_dir(var: str) -> Path | None:
    value = os.environ.get(var)
    return Path(value).expanduser() if value else None
