import json

import synthetic as syn
from agenttraceguard.adapters import discover_sessions
from agenttraceguard.audit import scan_sessions
from agenttraceguard.detectors.engine import Scanner
from agenttraceguard.results import Registry
from conftest import write_jsonl


def scan(paths, agent=None):
    sessions = discover_sessions([agent] if agent else None, paths=paths)
    registry = Registry()
    return scan_sessions(sessions, Scanner(), registry), registry


def claude_session(tmp_path, commands, name="s1"):
    records = []
    for i, command in enumerate(commands):
        records.append({
            "type": "assistant",
            "message": {"role": "assistant", "content": [{"type": "tool_use", "id": f"t{i}", "name": "Bash", "input": {"command": command}}]},
        })
    return write_jsonl(tmp_path / "proj" / f"{name}.jsonl", records)


def test_finds_secret_in_nested_tool_input(tmp_path):
    claude_session(tmp_path, [f"export AWS_ACCESS_KEY_ID={syn.aws_access_key()}"])
    result, _ = scan([tmp_path], "claude")
    assert result["findings"]["unique"] == 1
    assert result["findings"]["unique_by_category"] == {"AWS_CREDENTIAL": 1}
    example = result["groups"][0]["examples"][0]
    assert example["path"] == "message.content[0].input.command"


def test_unique_and_total_counts_differ_for_repeated_credentials(tmp_path):
    token = syn.github_token()
    claude_session(tmp_path, [f"git push https://x:{token}@example.net/r", f"echo {token}", f"echo {token}"])
    result, _ = scan([tmp_path], "claude")
    assert result["findings"]["unique"] == 1
    assert result["findings"]["occurrences"] == 3


def test_same_secret_across_sessions_is_one_unique_finding(tmp_path):
    token = syn.github_token()
    claude_session(tmp_path, [f"echo {token}"], "a")
    claude_session(tmp_path, [f"echo {token}"], "b")
    result, _ = scan([tmp_path], "claude")
    assert result["findings"]["unique"] == 1
    (group,) = result["groups"]
    assert group["sessions"] == 2


def test_results_never_contain_the_secret_value(tmp_path):
    values = [syn.github_token(), syn.aws_access_key(), syn.database_url(), syn.private_key()]
    claude_session(tmp_path, [f"echo {v}" for v in values])
    result, _ = scan([tmp_path], "claude")
    dumped = json.dumps(result)
    for value in values:
        assert value not in dumped
        assert value[:20] not in dumped


def test_malformed_lines_are_scanned_as_text_and_counted(tmp_path):
    token = syn.github_token()
    path = tmp_path / "broken.jsonl"
    path.write_text('{"ok": 1}\n{"truncated": "' + token + '\n\nnot json at all\n')
    result, _ = scan([tmp_path])
    assert result["totals"]["malformed_lines"] == 2
    assert result["findings"]["unique"] == 1


def test_plain_text_and_json_files(tmp_path):
    (tmp_path / "notes.txt").write_text(f"remember {syn.github_token()}\n")
    (tmp_path / "dump.json").write_text(json.dumps({"a": {"b": [{"password": "hunter2-" + syn.high_entropy()[:12]}]}}))
    result, _ = scan([tmp_path])
    assert result["findings"]["unique"] == 2


def test_opaque_blobs_are_skipped(tmp_path):
    blob = syn.high_entropy("blob") * 3
    write_jsonl(tmp_path / "c" / "x.jsonl", [{"type": "assistant", "message": {"role": "assistant", "content": [
        {"type": "thinking", "thinking": "ok", "signature": blob}]}}])
    result, _ = scan([tmp_path], "claude")
    assert result["findings"]["unique"] == 0
    assert result["totals"]["opaque_bytes_skipped"] == len(blob)


def test_large_session_streams_and_finds_every_planted_secret(tmp_path):
    path = tmp_path / "big.jsonl"
    planted = {syn.github_token(f"g{i}") for i in range(5)}
    filler = {"type": "user", "message": {"role": "user", "content": "ordinary text " * 50}}
    with open(path, "w") as handle:
        for i in range(30_000):
            handle.write(json.dumps(filler) + "\n")
            if i % 6000 == 0:
                handle.write(json.dumps({"type": "user", "message": {"role": "user", "content": f"token {syn.github_token(f'g{i // 6000}')}"}}) + "\n")
    assert path.stat().st_size > 20_000_000
    result, _ = scan([tmp_path])
    assert result["findings"]["unique"] == len(planted)
    assert result["totals"]["lines"] == 30_005


def test_group_length_is_the_size_of_the_matched_text_not_its_identity_key(tmp_path):
    code = "\n".join(["import os", "def run(items):", "    total = 0", "    for i in items:", "        total += i.price",
                      "    return total", "class A:", "    def b(self):", "        return self.c()", "    def c(self):", "        return 1"] * 3)
    write_jsonl(tmp_path / "p" / "s.jsonl", [{"type": "user", "message": {"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "t", "content": code}]}}])
    result, _ = scan([tmp_path], "claude")
    assert result["private_code"] == {"unique_blocks": 1, "unique_bytes": len(code)}
