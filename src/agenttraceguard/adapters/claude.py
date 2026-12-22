from __future__ import annotations

from pathlib import Path

from .base import Adapter, Session, env_dir


class ClaudeAdapter(Adapter):
    name = "claude"
    description = "Claude Code (~/.claude/projects/<project>/<session>.jsonl)"

    def default_roots(self) -> list[Path]:
        config_dir = env_dir("CLAUDE_CONFIG_DIR") or self.home / ".claude"
        return [config_dir / "projects"]

    def find_sessions(self, root: Path) -> list[Session]:
        # Subagent transcripts live in <project>/<session-id>/subagents/ and are
        # part of their parent session, not sessions of their own.
        sessions: dict[tuple[Path, str], Session] = {}
        for main in sorted(root.glob("*/*.jsonl")):
            sessions[(main.parent, main.stem)] = Session(self.name, main.stem, main, root)
        for nested in sorted(root.glob("*/*/**/*.jsonl")):
            project, session_id = nested.relative_to(root).parts[:2]
            key = (root / project, session_id)
            if key in sessions:
                sessions[key].related.append(nested)
            else:
                sessions[key] = Session(self.name, session_id, nested, root)
        return list(sessions.values())
