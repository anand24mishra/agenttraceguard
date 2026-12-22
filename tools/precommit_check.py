"""Refuse commits that would leak session data or the author's local identity.

Runs from .githooks/pre-commit. Standalone on purpose: it has to work before
the package is installed, and it must not depend on code that is being changed
in the same commit.
"""
import getpass
import re
import subprocess
import sys
from pathlib import Path

SAFE_DIRS = ("tests/", "examples/", "docs/")

BLOCKED_PATHS = [
    (re.compile(r"\.jsonl$"), "session-style JSONL (only examples/ and tests/fixtures/ may hold synthetic ones)"),
    (re.compile(r"(^|/)(sessions|sanitized|audit|reports)/"), "audit or session output directory"),
    (re.compile(r"\.scan\.json$"), "scan result"),
    (re.compile(r"(^|/)\.env($|\.)"), "env file"),
    (re.compile(r"\.(pem|key|p12)$|(^|/)id_(rsa|ed25519|ecdsa)$"), "key material"),
]
JSONL_ALLOWED = re.compile(r"^(examples/[^/]+|tests/fixtures/[^/]+)\.jsonl$")

SECRET_SHAPES = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z2-7]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{20,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
]


def git(*args: str) -> str:
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout


def local_identity() -> list[str]:
    terms = {getpass.getuser(), str(Path.home())}
    try:
        email = git("config", "user.email").strip()
        if email:
            terms.add(email)
    except subprocess.CalledProcessError:
        pass
    return [t for t in terms if len(t) >= 4]


def main() -> int:
    staged = [p for p in git("diff", "--cached", "--name-only", "--diff-filter=ACM").splitlines() if p]
    identity = local_identity()
    problems: list[str] = []

    for path in staged:
        for pattern, why in BLOCKED_PATHS:
            if pattern.search(path) and not (path.endswith(".jsonl") and JSONL_ALLOWED.match(path)):
                problems.append(f"{path}: blocked ({why})")

        blob = subprocess.run(["git", "show", f":{path}"], capture_output=True).stdout
        if b"\0" in blob[:8192]:
            continue
        text = blob.decode("utf-8", errors="replace")

        for term in identity:
            if term in text:
                problems.append(f"{path}: contains local identity string (length {len(term)})")
        if not path.startswith(SAFE_DIRS):
            for shape in SECRET_SHAPES:
                if shape.search(text):
                    problems.append(f"{path}: secret-shaped string matching {shape.pattern[:30]}...")

    if problems:
        print("pre-commit safety check failed:", file=sys.stderr)
        for line in problems:
            print(f"  {line}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
