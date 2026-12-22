from __future__ import annotations

import re
from pathlib import Path

from .base import Adapter, Session, env_dir

ROLLOUT_ID = re.compile(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.jsonl$")


class CodexAdapter(Adapter):
    name = "codex"
    description = "Codex CLI (~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl)"

    def default_roots(self) -> list[Path]:
        codex_home = env_dir("CODEX_HOME") or self.home / ".codex"
        return [codex_home / "sessions", codex_home / "archived_sessions"]

    def find_sessions(self, root: Path) -> list[Session]:
        sessions = []
        for path in sorted(root.rglob("rollout-*.jsonl")):
            match = ROLLOUT_ID.search(path.name)
            sessions.append(Session(self.name, match.group(1) if match else path.stem, path, root))
        return sessions
