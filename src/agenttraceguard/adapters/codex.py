from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..walk import flatten_text
from .base import OPAQUE_KEYS, Adapter, Session, ToolEvent, env_dir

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

    def leaf_kind(self, record: Any, path: tuple) -> str:
        keys = [str(p).lower() for p in path if isinstance(p, str)]
        if keys and keys[-1] in OPAQUE_KEYS:
            return "opaque"
        if keys[:1] != ["payload"]:
            return "meta"
        payload = record.get("payload") if isinstance(record, dict) else None
        field = keys[1] if len(keys) > 1 else ""
        if field == "output":
            return "tool_output"
        if field in ("arguments", "input", "command", "cmd"):
            return "tool_input"
        if field == "summary":
            return "reasoning"
        if field == "content" and isinstance(payload, dict) and payload.get("type") == "message":
            return "user_text" if payload.get("role") == "user" else "text"
        if field in ("last_agent_message", "message"):
            return "text"
        return "meta"

    def tool_events(self, record: Any) -> list[ToolEvent]:
        payload = record.get("payload") if isinstance(record, dict) else None
        if not isinstance(payload, dict) or not payload.get("call_id"):
            return []
        kind = str(payload.get("type", ""))
        if kind.endswith("_call_output"):
            return [("result", payload["call_id"], "")]
        if kind.endswith("_call"):
            body = payload.get("arguments", payload.get("input", payload.get("action")))
            return [("call", payload["call_id"], flatten_text(body))]
        return []
