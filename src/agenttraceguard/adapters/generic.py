from __future__ import annotations

from pathlib import Path

from .base import Adapter, Session

LOG_SUFFIXES = {".jsonl", ".json", ".txt", ".log", ".md"}


class GenericAdapter(Adapter):
    """Any directory of JSON, JSONL or text logs, such as an exported Hermes session."""

    def __init__(self, name: str = "generic", home: Path | None = None):
        super().__init__(home)
        self.name = name

    def find_sessions(self, root: Path) -> list[Session]:
        if root.is_file():
            return [Session(self.name, root.stem, root, root.parent)]
        return [
            Session(self.name, p.stem, p, root)
            for p in sorted(root.rglob("*"))
            if p.is_file() and p.suffix.lower() in LOG_SUFFIXES
        ]
