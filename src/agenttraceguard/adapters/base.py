from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Values the agents store but that are not text anyone could have typed: encrypted
# reasoning, provider signatures, request digests. Scanning them only produces noise.
OPAQUE_KEYS = {
    "signature", "thinkingsignature", "textsignature", "thoughtsignature",
    "encrypted_content", "requestdigest", "shapehash", "comp_hash",
}
TOOL_OUTPUT_KEYS = {"output", "stdout", "stderr", "tooluseresult", "tool_result", "toolresult", "result"}
TOOL_INPUT_KEYS = {"input", "arguments", "command", "cmd", "args"}
REASONING_KEYS = {"thinking", "reasoning", "summary"}

# (event, call_id, text): "call" carries the flattened tool input, "result" has no text.
ToolEvent = tuple[str, str, str]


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

    def leaf_kind(self, record: Any, path: tuple) -> str:
        """Coarse role of a string: opaque, tool_output, tool_input, reasoning, text or meta."""
        keys = [str(p).lower() for p in path if isinstance(p, str)]
        if keys and keys[-1] in OPAQUE_KEYS:
            return "opaque"
        if any(k in TOOL_OUTPUT_KEYS for k in keys):
            return "tool_output"
        if any(k in TOOL_INPUT_KEYS for k in keys):
            return "tool_input"
        if any(k in REASONING_KEYS for k in keys):
            return "reasoning"
        return "text" if keys and keys[-1] in ("text", "content", "message") else "meta"

    def tool_events(self, record: Any) -> list[ToolEvent]:
        return []

    def discover(self, roots: list[Path] | None = None) -> list[Session]:
        sessions: list[Session] = []
        for root in roots if roots is not None else self.default_roots():
            if root.is_dir():
                sessions.extend(self.find_sessions(root))
        return sessions


def env_dir(var: str) -> Path | None:
    value = os.environ.get(var)
    return Path(value).expanduser() if value else None
