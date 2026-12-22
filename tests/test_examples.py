from pathlib import Path

from agenttraceguard.adapters import discover_sessions
from agenttraceguard.detectors.engine import Scanner
from agenttraceguard.redaction import Redactor, redact_sessions
from agenttraceguard.results import Registry

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_checked_in_sanitized_example_matches_current_output(tmp_path):
    sessions = discover_sessions(["claude"], paths=[EXAMPLES / "claude-projects"])
    redact_sessions(sessions, tmp_path / "out", Scanner(), Registry(), Redactor())
    fresh = {p.relative_to(tmp_path / "out"): p.read_text() for p in (tmp_path / "out").rglob("*.jsonl")}
    shipped = {p.relative_to(EXAMPLES / "sanitized"): p.read_text() for p in (EXAMPLES / "sanitized").rglob("*.jsonl")}
    assert fresh == shipped, "regenerate examples/sanitized with the command in examples/README.md"
