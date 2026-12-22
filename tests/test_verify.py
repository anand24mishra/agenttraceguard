import json

import synthetic as syn
from agenttraceguard.cli import main
from agenttraceguard.detectors import trufflehog
from agenttraceguard.verify import verify_path
from conftest import write_jsonl


def test_clean_output_verifies(tmp_path, capsys):
    out = tmp_path / "out"
    write_jsonl(out / "s.jsonl", [{"a": "contact [REDACTED_EMAIL_001] about [REDACTED_API_KEY_001]"}, {"b": "normal text only"}])
    result = verify_path(out, use_trufflehog=False)
    info = result["verification"]
    assert info["unredacted_occurrences"] == 0
    assert info["placeholders_present"] == {"EMAIL": 1, "API_KEY": 1}


def test_leftover_secret_is_reported(tmp_path):
    out = tmp_path / "out"
    write_jsonl(out / "s.jsonl", [{"a": f"oops {syn.github_token()}"}])
    info = verify_path(out, use_trufflehog=False)["verification"]
    assert info["unredacted_occurrences"] == 1 and info["unredacted_unique"] == 1


def test_username_in_file_name_is_reported(tmp_path):
    out = tmp_path / "out" / "-Users-priya.nair-work"
    write_jsonl(out / "s.jsonl", [{"a": "hello there"}])
    info = verify_path(tmp_path / "out", use_trufflehog=False)["verification"]
    assert info["file_name_findings"] == {"LOCAL_PATH": 1}


def test_review_flags_are_counted_separately_from_unredacted(tmp_path):
    code = "\n".join(["import os", "def run(items):", "    total = 0", "    for i in items:", "        total += i.price",
                      "    return total", "class A:", "    def b(self):", "        return self.c()", "    def c(self):", "        return 1"] * 3)
    write_jsonl(tmp_path / "out" / "s.jsonl", [{"output": code}])
    info = verify_path(tmp_path / "out", use_trufflehog=False)["verification"]
    assert info["unredacted_occurrences"] == 0 and info["flagged_for_review_occurrences"] == 1


def test_redact_then_verify_round_trip_is_clean(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("AGENTTRACEGUARD_HOME", str(tmp_path / "state"))
    source = tmp_path / "in"
    values = [syn.github_token(), syn.aws_access_key(), syn.database_url(), "dana.ruiz@acme-corp.io", "/Users/dana.ruiz/code/app"]
    write_jsonl(source / "s.jsonl", [{"n": i, "text": f"value {v}", "cmd": {"run": f"echo {v}"}} for i, v in enumerate(values)])
    assert main(["redact", "--input", str(source), "--output", str(tmp_path / "out"), "--no-trufflehog"]) == 0
    assert main(["verify", "--path", str(tmp_path / "out"), "--no-trufflehog"]) == 0
    sanitized = (tmp_path / "out" / "generic" / "s.jsonl").read_text()
    for value in values:
        assert value not in sanitized
    assert [json.loads(l)["n"] for l in sanitized.splitlines()] == list(range(5))


def test_verify_exits_nonzero_when_findings_remain(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTTRACEGUARD_HOME", str(tmp_path / "state"))
    write_jsonl(tmp_path / "out" / "s.jsonl", [{"a": syn.github_token()}])
    assert main(["verify", "--path", str(tmp_path / "out"), "--no-trufflehog"]) == 1


def test_trufflehog_is_an_independent_check_on_sanitized_output(tmp_path):
    if trufflehog.find_binary() is None:
        return
    write_jsonl(tmp_path / "out" / "s.jsonl", [{"a": "postgres connection [REDACTED_DATABASE_URL_001] ok"}])
    result = verify_path(tmp_path / "out")
    assert result["verification"]["trufflehog_unique_remaining"] == 0


def test_verify_uses_the_agent_rules_for_agent_folders(tmp_path):
    noisy = syn.high_entropy("img") * 20
    write_jsonl(tmp_path / "out" / "claude" / "proj" / "s.jsonl", [{"type": "user", "message": {"role": "user", "content": [
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": noisy}}]}}])
    info = verify_path(tmp_path / "out", use_trufflehog=False)["verification"]
    assert info["unredacted_occurrences"] == 0 and info["flagged_for_review_occurrences"] == 1


def test_redaction_placeholders_in_names_are_not_reported_as_usernames(tmp_path):
    write_jsonl(tmp_path / "out" / "claude" / "-Users-REDACTED_USER_001-work" / "s.jsonl", [{"a": "hello there"}])
    assert verify_path(tmp_path / "out", use_trufflehog=False)["verification"]["file_name_findings"] == {}
