import json
from pathlib import Path

import pytest


def write_jsonl(path: Path, records: list) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in records))
    return path


@pytest.fixture
def fake_home(tmp_path, monkeypatch):
    """A home directory with one session of each supported agent."""
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.delenv("CODEX_HOME", raising=False)

    claude = home / ".claude" / "projects" / "-Users-dev-app"
    write_jsonl(claude / "aaaa1111-0000-4000-8000-000000000001.jsonl", [{"type": "user"}])
    write_jsonl(claude / "aaaa1111-0000-4000-8000-000000000001" / "subagents" / "agent-1.jsonl", [{"type": "user"}])
    write_jsonl(claude / "bbbb2222-0000-4000-8000-000000000002.jsonl", [{"type": "user"}])

    codex = home / ".codex" / "sessions" / "2026" / "11" / "27"
    write_jsonl(codex / "rollout-2026-11-27T02-05-53-01a21992-5ff8-7c41-89f0-b33b2473e8f5.jsonl", [{"type": "session_meta"}])

    pi = home / ".pi" / "agent" / "sessions" / "--Users-dev-app--"
    write_jsonl(pi / "2026-11-27T10-00-00-000Z_abcd1234.jsonl", [{"type": "session"}])
    return home
