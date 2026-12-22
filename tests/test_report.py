import json
import os
import stat

import synthetic as syn
from agenttraceguard.cli import main
from conftest import write_jsonl


def pipeline(tmp_path, monkeypatch):
    state = tmp_path / "state"
    monkeypatch.setenv("AGENTTRACEGUARD_HOME", str(state))
    source = tmp_path / "in"
    token = syn.github_token()
    write_jsonl(source / "s.jsonl", [
        {"type": "user", "text": f"deploy with {token} as dana.ruiz@acme-corp.io in /Users/dana.ruiz/app"},
        {"type": "user", "text": f"again {token}"},
    ])
    assert main(["scan", "--path", str(source), "--no-trufflehog"]) == 0
    assert main(["redact", "--input", str(source), "--output", str(tmp_path / "out"), "--no-trufflehog"]) == 0
    assert main(["verify", "--path", str(tmp_path / "out"), "--no-trufflehog"]) == 0
    return state, token


def test_markdown_report_has_measured_before_and_after(tmp_path, monkeypatch, capsys):
    state, token = pipeline(tmp_path, monkeypatch)
    assert main(["report", "--format", "markdown"]) == 0
    text = (state / "report.md").read_text()
    assert "## Before and after redaction" in text
    assert "| GITHUB_TOKEN | 2 | 0 |" in text
    assert "| **total** | **4** | **0** |" in text
    assert "not a guarantee" in text.lower() or "not guaranteed" in text.lower()


def test_reports_never_contain_secret_values_or_usernames(tmp_path, monkeypatch):
    state, token = pipeline(tmp_path, monkeypatch)
    main(["report", "--format", "markdown"])
    main(["report", "--format", "json"])
    for name in ("report.md", "report.json", "scan.json", "redact.json", "verify.json"):
        text = (state / name).read_text()
        assert token not in text and "dana.ruiz" not in text and "acme-corp" not in text, name


def test_report_json_is_valid_and_files_are_private(tmp_path, monkeypatch):
    state, _ = pipeline(tmp_path, monkeypatch)
    main(["report", "--format", "json"])
    data = json.loads((state / "report.json").read_text())
    assert set(data) == {"scan", "redact", "verify"}
    for name in ("report.json", "scan.json", "redact.json", "verify.json"):
        assert stat.S_IMODE(os.stat(state / name).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(state).st_mode) == 0o700


def test_report_without_a_scan_explains_itself(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("AGENTTRACEGUARD_HOME", str(tmp_path / "empty"))
    assert main(["report"]) == 1
    assert "run `agenttraceguard scan`" in capsys.readouterr().err
