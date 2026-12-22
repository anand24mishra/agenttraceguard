from __future__ import annotations

from pathlib import Path

from .base import Adapter, Session


class PiAdapter(Adapter):
    name = "pi"
    description = "Pi (~/.pi/agent/sessions/--<path>--/<timestamp>_<id>.jsonl)"

    def default_roots(self) -> list[Path]:
        return [self.home / ".pi" / "agent" / "sessions"]

    def find_sessions(self, root: Path) -> list[Session]:
        return [
            Session(self.name, p.stem.split("_", 1)[-1], p, root)
            for p in sorted(root.glob("*/*.jsonl"))
        ]
