from __future__ import annotations

from pathlib import Path
from typing import Any

from ..walk import flatten_text
from .base import OPAQUE_KEYS, Adapter, Session, ToolEvent, env_dir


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

    def leaf_kind(self, record: Any, path: tuple) -> str:
        keys = [str(p).lower() for p in path if isinstance(p, str)]
        if keys and keys[-1] in OPAQUE_KEYS:
            return "opaque"
        if keys[-1:] == ["data"] and "source" in keys:
            return "attachment"  # base64 image or document
        if keys[-2:] == ["file", "base64"] and "tooluseresult" in keys:
            return "attachment"  # the Read tool returns images as base64 here
        if "tooluseresult" in keys:
            return "tool_output"
        if "message" in keys and "content" in keys:
            # message.content[i].<field>: the field name tells the block type apart.
            after = path[path.index("content") + 1:]
            if len(after) >= 2 and isinstance(after[0], int):
                block_field = after[1]
                if block_field == "text":
                    role = (record.get("message") or {}).get("role")
                    return "user_text" if role == "user" else "text"
                if block_field == "thinking":
                    return "reasoning"
                if block_field == "input":
                    return "tool_input"
                if block_field == "content":
                    return "tool_output"
            if not after:
                return "user_text" if (record.get("message") or {}).get("role") == "user" else "text"
        if record.get("type") == "call-started" and "input" in keys:
            return "tool_input"
        if keys and keys[-1] in ("lastprompt",):
            return "user_text"
        return "meta"

    def tool_events(self, record: Any) -> list[ToolEvent]:
        if not isinstance(record, dict):
            return []
        if record.get("type") == "call-started" and record.get("toolUseId"):
            return [("call", record["toolUseId"], flatten_text(record.get("input")))]
        message = record.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        events: list[ToolEvent] = []
        if isinstance(content, list):
            for block in content:
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "tool_use" and block.get("id"):
                    events.append(("call", block["id"], flatten_text(block.get("input"))))
                elif block.get("type") == "tool_result" and block.get("tool_use_id"):
                    events.append(("result", block["tool_use_id"], ""))
        return events
