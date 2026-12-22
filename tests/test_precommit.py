import subprocess
import sys
from pathlib import Path

import pytest

CHECK = Path(__file__).resolve().parent.parent / "tools" / "precommit_check.py"


def run_hook(repo: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(CHECK)], cwd=repo, capture_output=True, text=True)


@pytest.fixture
def repo(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "tester@example.org"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "tester"], cwd=tmp_path, check=True)
    return tmp_path


def stage(repo: Path, name: str, content: str):
    target = repo / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)
    subprocess.run(["git", "add", name], cwd=repo, check=True)


def test_clean_commit_passes(repo):
    stage(repo, "src/a.py", "print('hello')\n")
    assert run_hook(repo).returncode == 0


def test_blocks_session_jsonl(repo):
    stage(repo, "data/session.jsonl", '{"type":"user"}\n')
    result = run_hook(repo)
    assert result.returncode == 1
    assert "session.jsonl" in result.stderr


def test_allows_example_jsonl(repo):
    stage(repo, "examples/sample.jsonl", '{"type":"user"}\n')
    assert run_hook(repo).returncode == 0


def test_blocks_secret_shaped_string_outside_tests(repo):
    stage(repo, "src/config.py", 'KEY = "AKIA' + "QYLPMN5HHHFPZAM2" + '"\n')
    assert run_hook(repo).returncode == 1


def test_allows_secret_shaped_string_in_tests(repo):
    stage(repo, "tests/test_x.py", 'KEY = "AKIA' + "QYLPMN5HHHFPZAM2" + '"\n')
    assert run_hook(repo).returncode == 0


def test_blocks_local_home_path(repo):
    stage(repo, "docs/notes.md", f"see {Path.home()}/project\n")
    result = run_hook(repo)
    assert result.returncode == 1
    assert "local identity" in result.stderr
