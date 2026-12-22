import os
import time

from agenttraceguard.adapters import discover_sessions
from agenttraceguard.cli import main


def test_discovers_all_agents(fake_home):
    sessions = discover_sessions()
    assert sorted(s.agent for s in sessions) == ["claude", "claude", "codex", "pi"]


def test_claude_subagent_files_belong_to_parent_session(fake_home):
    claude = [s for s in discover_sessions(["claude"])]
    parent = next(s for s in claude if s.session_id.startswith("aaaa1111"))
    assert len(parent.related) == 1
    assert len(claude) == 2


def test_codex_session_id_comes_from_filename(fake_home):
    (session,) = discover_sessions(["codex"])
    assert session.session_id == "01a21992-5ff8-7c41-89f0-b33b2473e8f5"


def test_last_returns_most_recent_first(fake_home):
    old = next(s for s in discover_sessions(["claude"]) if s.session_id.startswith("bbbb"))
    os.utime(old.path, (time.time() - 10_000, time.time() - 10_000))
    newest_two = discover_sessions(["claude", "codex"], last=2)
    assert all(not s.session_id.startswith("bbbb") for s in newest_two)


def test_custom_path_uses_generic_adapter(tmp_path):
    (tmp_path / "a.jsonl").write_text("{}\n")
    (tmp_path / "b.txt").write_text("hello\n")
    (tmp_path / "ignore.bin").write_bytes(b"\0")
    sessions = discover_sessions(paths=[tmp_path])
    assert sorted(s.path.name for s in sessions) == ["a.jsonl", "b.txt"]


def test_missing_agent_directories_are_not_an_error(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    assert discover_sessions() == []


def test_discover_command_prints_table(fake_home, capsys):
    assert main(["discover"]) == 0
    out = capsys.readouterr().out
    assert "claude" in out and "codex" in out and "pi" in out
