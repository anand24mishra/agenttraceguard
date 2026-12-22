from __future__ import annotations

from pathlib import Path
from typing import Any

from ..walk import flatten_text
from .base import OPAQUE_KEYS, Adapter, Session, ToolEvent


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

    # Layout from the Pi session-format docs; no Pi install was available to check it against.
    def leaf_kind(self, record: Any, path: tuple) -> str:
        keys = [str(p).lower() for p in path if isinstance(p, str)]
        if keys and keys[-1] in OPAQUE_KEYS:
            return "opaque"
        message = record.get("message") if isinstance(record, dict) else None
        if not isinstance(message, dict) or keys[:1] != ["message"]:
            return "meta"
        role = message.get("role")
        field = keys[-1] if keys else ""
        if "arguments" in keys:
            return "tool_input"
        if keys[-1:] == ["data"] and "content" in keys:
            return "attachment"
        if role == "bashExecution":
            return "tool_input" if field == "command" else "tool_output" if field == "output" else "meta"
        if role == "toolResult" and "content" in keys:
            return "tool_output"
        if field == "thinking":
            return "reasoning"
        if field in ("text", "content"):
            return "user_text" if role == "user" else "text"
        return "meta"

    def tool_events(self, record: Any) -> list[ToolEvent]:
        message = record.get("message") if isinstance(record, dict) else None
        if not isinstance(message, dict):
            return []
        if message.get("role") == "toolResult" and message.get("toolCallId"):
            return [("result", message["toolCallId"], "")]
        content = message.get("content")
        if message.get("role") == "assistant" and isinstance(content, list):
            return [
                ("call", block["id"], flatten_text(block.get("arguments")))
                for block in content
                if isinstance(block, dict) and block.get("type") == "toolCall" and block.get("id")
            ]
        return []
