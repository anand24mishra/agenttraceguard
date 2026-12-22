import base64
import json
import os
import stat

import pytest

import synthetic as syn
from agenttraceguard.adapters import discover_sessions
from agenttraceguard.detectors.engine import Scanner
from agenttraceguard.redaction import Redactor, UnsafeOutput, redact_sessions
from agenttraceguard.results import Registry
from conftest import write_jsonl


def redact(source, output, strict=False, agent=None):
    sessions = discover_sessions([agent] if agent else None, paths=[source])
    return redact_sessions(sessions, output, Scanner(strict=strict), Registry(), Redactor())


def read_records(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


@pytest.fixture
def session_dir(tmp_path):
    token, email = syn.github_token(), "maria.lopez@acme-corp.io"
    records = [
        {"type": "user", "timestamp": "2026-03-01T10:00:00Z", "uuid": "u-1",
         "message": {"role": "user", "content": [{"type": "text", "text": f"my email is {email}, token {token}"}]}},
        {"type": "assistant", "timestamp": "2026-03-01T10:00:05Z", "uuid": "u-2",
         "message": {"role": "assistant", "content": [
             {"type": "text", "text": f"using {token} now"},
             {"type": "tool_use", "id": "toolu_abc12345", "name": "Bash",
              "input": {"command": f"git push https://x:{token}@github.com/acme-labs/ledger.git", "description": "push"}}]}},
        {"type": "user", "timestamp": "2026-03-01T10:00:09Z", "uuid": "u-3",
         "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_abc12345",
                                                  "content": "pushed 3 objects\nall good"}]},
         "toolUseResult": {"stdout": "pushed 3 objects", "stderr": ""}},
    ]
    source = tmp_path / "in"
    write_jsonl(source / "-Users-priya.nair-work" / "sess1.jsonl", records)
    # a record that mentions the home directory of the same user
    with open(source / "-Users-priya.nair-work" / "sess1.jsonl", "a") as handle:
        handle.write(json.dumps({"type": "system", "cwd": "/Users/priya.nair/work/ledger", "note": "plain line"}) + "\n")
    return source, token, email


def test_secrets_are_replaced_with_consistent_numbered_placeholders(session_dir, tmp_path):
    source, token, email = session_dir
    redact(source, tmp_path / "out")
    out_file = next((tmp_path / "out").rglob("*.jsonl"))
    text = out_file.read_text()
    assert token not in text and email not in text and "priya.nair" not in text
    records = read_records(out_file)
    first = records[0]["message"]["content"][0]["text"]
    second = records[1]["message"]["content"][0]["text"]
    assert "[REDACTED_EMAIL_001]" in first
    assert "[REDACTED_GITHUB_TOKEN_001]" in first and "[REDACTED_GITHUB_TOKEN_001]" in second
    assert records[3]["cwd"] == "[REDACTED_LOCAL_PATH_001]/work/ledger"


def test_structure_roles_ids_timestamps_and_tool_calls_survive(session_dir, tmp_path):
    source, *_ = session_dir
    redact(source, tmp_path / "out")
    original = read_records(next(source.rglob("*.jsonl")))
    sanitized = read_records(next((tmp_path / "out").rglob("*.jsonl")))
    assert len(original) == len(sanitized)
    for before, after in zip(original, sanitized):
        assert before["type"] == after["type"]
        assert before.get("timestamp") == after.get("timestamp") and before.get("uuid") == after.get("uuid")
    tool_use = sanitized[1]["message"]["content"][1]
    assert tool_use["id"] == "toolu_abc12345" and tool_use["name"] == "Bash"
    assert tool_use["input"]["command"].startswith("git push https://x:[REDACTED_")
    assert sanitized[2]["message"]["content"][0]["content"] == "pushed 3 objects\nall good"
    assert sanitized[1]["message"]["role"] == "assistant"


def test_unchanged_lines_are_copied_byte_for_byte(tmp_path):
    source = tmp_path / "in"
    source.mkdir()
    odd = '{"b":1,   "a" : [1,2,  3], "s": "caf\\u00e9"}'
    (source / "s.jsonl").write_text(odd + "\n" + json.dumps({"k": syn.github_token()}) + "\n")
    redact(source, tmp_path / "out")
    assert (tmp_path / "out" / "generic" / "s.jsonl").read_text().splitlines()[0] == odd


def test_originals_are_never_modified(session_dir, tmp_path):
    source, *_ = session_dir
    before = {p: p.read_bytes() for p in source.rglob("*") if p.is_file()}
    result = redact(source, tmp_path / "out")
    assert result["redaction"]["originals_unchanged"] is True
    assert {p: p.read_bytes() for p in source.rglob("*") if p.is_file()} == before


def test_output_overlapping_input_is_refused(session_dir):
    source, *_ = session_dir
    for bad in (source, source / "sanitized", source.parent):
        with pytest.raises(UnsafeOutput):
            redact(source, bad)


def test_directory_names_are_scrubbed_and_permissions_are_private(session_dir, tmp_path):
    source, *_ = session_dir
    out = tmp_path / "out"
    redact(source, out)
    names = [str(p.relative_to(out)) for p in out.rglob("*")]
    assert not any("priya" in n for n in names)
    assert any("REDACTED_USER_" in n for n in names)
    file = next(out.rglob("*.jsonl"))
    assert stat.S_IMODE(os.stat(file).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o700


def test_malformed_and_plain_text_lines_are_redacted_too(tmp_path):
    token = syn.github_token()
    source = tmp_path / "in"
    source.mkdir()
    (source / "bad.jsonl").write_text('{"ok": true}\n{"cut": "' + token + '\nplain ' + token + "\n")
    (source / "notes.txt").write_text(f"reminder {token}\n")
    redact(source, tmp_path / "out")
    for name in ("bad.jsonl", "notes.txt"):
        assert token not in (tmp_path / "out" / "generic" / name).read_text()
    assert (tmp_path / "out" / "generic" / "bad.jsonl").read_text().splitlines()[0] == '{"ok": true}'


def test_whole_file_json_and_json_keys(tmp_path):
    token = syn.github_token()
    source = tmp_path / "in"
    source.mkdir()
    (source / "d.json").write_text(json.dumps({"files": {"/Users/priya.nair/a.py": {"auth": f"Bearer {token}"}}}))
    redact(source, tmp_path / "out")
    data = json.loads((tmp_path / "out" / "generic" / "d.json").read_text())
    assert list(data["files"]) == ["[REDACTED_LOCAL_PATH_001]/a.py"]
    assert token not in json.dumps(data)


def test_encoded_secrets_are_redacted_and_share_a_placeholder_with_the_plain_form(tmp_path):
    token = syn.github_token()
    encoded = base64.b64encode(f"GITHUB_TOKEN={token}".encode()).decode()
    source = tmp_path / "in"
    write_jsonl(source / "s.jsonl", [{"a": f"plain {token}"}, {"b": f"blob {encoded}"}])
    redact(source, tmp_path / "out")
    plain, blob = read_records(tmp_path / "out" / "generic" / "s.jsonl")
    assert plain["a"] == "plain [REDACTED_GITHUB_TOKEN_001]"
    assert blob["b"] == "blob [REDACTED_GITHUB_TOKEN_001]"


def test_strict_mode_redacts_source_blocks_and_full_paths(tmp_path):
    code = "\n".join(["import os", "def run(items):", "    total = 0", "    for i in items:", "        total += i.price * i.qty",
                      "    return total", "", "class A:", "    def b(self):", "        return self.c()", "    def c(self):", "        return 1"] * 3)
    source = tmp_path / "in"
    write_jsonl(source / "proj" / "s.jsonl", [{"type": "user", "message": {"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "t", "content": code}, {"type": "text", "text": "edit /Users/priya.nair/work/ledger/core.py"}]}}])
    redact(source, tmp_path / "default", agent="claude")
    redact(source, tmp_path / "strict", strict=True, agent="claude")
    default = (tmp_path / "default" / "claude" / "proj" / "s.jsonl").read_text()
    strict = (tmp_path / "strict" / "claude" / "REDACTED_DIR_001" / "s.jsonl").read_text()
    assert "class A:" in default and "/work/ledger/core.py" in default
    assert "class A:" not in strict and "[REDACTED_PRIVATE_CODE_001]" in strict
    assert "ledger" not in strict


def test_dry_numbering_is_per_run_not_global(tmp_path):
    source = tmp_path / "in"
    write_jsonl(source / "a.jsonl", [{"x": "mail a.person@acme-corp.io"}, {"x": "mail other.person@acme-corp.io"}])
    redact(source, tmp_path / "out1")
    texts = [r["x"] for r in read_records(tmp_path / "out1" / "generic" / "a.jsonl")]
    assert texts == ["mail [REDACTED_EMAIL_001]", "mail [REDACTED_EMAIL_002]"]


def test_short_usernames_do_not_rewrite_file_names(tmp_path):
    source = tmp_path / "in"
    write_jsonl(source / "proj" / "abcd-a-4a1f.jsonl", [{"cmd": "cd /home/a/work && ls", "t": "see /Users/priya.nair/x"}])
    redact(source, tmp_path / "out", agent="claude")
    names = [p.name for p in (tmp_path / "out").rglob("*.jsonl")]
    assert names == ["abcd-a-4a1f.jsonl"]
    assert "/home/a" not in next((tmp_path / "out").rglob("*.jsonl")).read_text()


def test_images_are_flagged_by_default_and_replaced_in_strict_mode(tmp_path):
    image = base64.b64encode(bytes(range(256)) * 8).decode()
    source = tmp_path / "in"
    write_jsonl(source / "proj" / "s.jsonl", [{"type": "user", "message": {"role": "user", "content": [
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": image}}]}}])
    result = redact(source, tmp_path / "default", agent="claude")
    assert image in next((tmp_path / "default").rglob("s.jsonl")).read_text()
    assert result["findings"]["occurrences_by_category"] == {"ATTACHMENT": 1}
    redact(source, tmp_path / "strict", strict=True, agent="claude")
    strict = next((tmp_path / "strict").rglob("s.jsonl")).read_text()
    assert image not in strict and "[REDACTED_ATTACHMENT_001]" in strict
    assert '"media_type":"image/png"' in strict


def test_dotted_opaque_token_is_redacted_whole(tmp_path):
    head, tail = syn.high_entropy("dh")[:30], syn.high_entropy("dt")
    token = f"{head}.{tail}"
    source = tmp_path / "in"
    write_jsonl(source / "s.jsonl", [{"out": f'login: {{"token":"{token}",\n"x":1}}'}])
    redact(source, tmp_path / "out")
    text = (tmp_path / "out" / "generic" / "s.jsonl").read_text()
    assert head not in text and tail not in text
