import json

import pytest

import synthetic as syn
from agenttraceguard.adapters import discover_sessions
from agenttraceguard.audit import scan_sessions
from agenttraceguard.detectors import trufflehog
from agenttraceguard.detectors.engine import Scanner
from agenttraceguard.results import Registry

needs_trufflehog = pytest.mark.skipif(trufflehog.find_binary() is None, reason="trufflehog not installed")


def test_literals_are_matched_anywhere_and_flagged_as_agreement():
    scanner = Scanner()
    only_th = "Zq8vN3mXr7LpW2dKs9TfYh4B"
    agreed = syn.github_token()
    scanner.add_literals({only_th: "Custom", agreed: "Github"})
    hits = [h for h in scanner.scan(f"a {only_th} b {agreed} c") if h.actionable]
    by_value = {h.value: h for h in hits}
    assert by_value[only_th].engine == "trufflehog" and by_value[only_th].status == "suspected"
    assert by_value[agreed].engine == "both" and by_value[agreed].status == "confirmed"
    assert scanner.literals_seen == {only_th: False, agreed: True}


def test_category_mapping():
    assert trufflehog.category_for("Github") == "GITHUB_TOKEN"
    assert trufflehog.category_for("Postgres") == "DATABASE_URL"
    assert trufflehog.category_for("AWS") == "AWS_CREDENTIAL"
    assert trufflehog.category_for("SomethingNew") == "API_KEY"


@needs_trufflehog
def test_trufflehog_run_returns_fingerprints_and_literals_not_stored_in_results(tmp_path):
    url = syn.database_url("th")
    (tmp_path / "s.jsonl").write_text(json.dumps({"cmd": f"psql {url}"}) + "\n")
    registry = Registry()
    result = trufflehog.run(trufflehog.find_binary(), [tmp_path / "s.jsonl"], registry.fingerprint)
    assert result.detections >= 1 and not result.error
    assert all(len(fp) == 12 for fp in result.unique)
    assert any(url.startswith(v) or v in url for v in result.literals)

    scanner = Scanner()
    scanner.add_literals(result.literals)
    sessions = discover_sessions(paths=[tmp_path])
    summary = scan_sessions(sessions, scanner, registry, result)
    dumped = json.dumps(summary)
    assert url not in dumped and syn._chars("th", 16) not in dumped
    assert summary["trufflehog"]["ran"] is True
    assert summary["findings"]["unique"] >= 1


@needs_trufflehog
def test_trufflehog_is_run_with_verification_disabled():
    command, _ = trufflehog._command("trufflehog", [])
    assert "--no-verification" in command and "--no-update" in command
