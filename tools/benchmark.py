"""Throughput and recall on a synthetic Claude-shaped corpus. No real logs involved.

    python tools/benchmark.py --size-mb 200

Each planted secret is unique, so recall is planted-found / planted-total exactly.
"""
import argparse
import json
import random
import resource
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "src")]

import synthetic as syn  # noqa: E402
from agenttraceguard.adapters import discover_sessions  # noqa: E402
from agenttraceguard.audit import scan_sessions  # noqa: E402
from agenttraceguard.detectors.engine import Scanner  # noqa: E402
from agenttraceguard.redaction import Redactor, redact_sessions  # noqa: E402
from agenttraceguard.results import Registry  # noqa: E402
from agenttraceguard.verify import verify_path  # noqa: E402

PLANTED = [
    ("GITHUB_TOKEN", lambda i: f"git push https://x:{syn.github_token(f'g{i}')}@host.test/r.git"),
    ("AWS_CREDENTIAL", lambda i: f"export AWS_ACCESS_KEY_ID={syn.aws_access_key(f'a{i}')}"),
    ("DATABASE_URL", lambda i: f"psql {syn.database_url(f'd{i}')} -c 'select 1'"),
    ("API_KEY", lambda i: f"curl -H 'x-api-key: {syn.high_entropy(f'k{i}')}' https://svc.test"),
    ("EMAIL", lambda i: f"reach me at user{i}.name@corp-{i}.io please"),
    ("LOCAL_PATH", lambda i: f"cd /Users/person{i}/work/app && make"),
]
WORDS = "build the module and run tests then check logs for errors in the worker pool before deploy".split()


def filler(rng: random.Random, kb: int) -> str:
    return " ".join(rng.choice(WORDS) for _ in range(kb * 160))


def build_corpus(root: Path, size_mb: int, plant_every: int = 400) -> dict[str, int]:
    rng = random.Random(7)
    project = root / "-work-app"
    project.mkdir(parents=True)
    planted = {name: 0 for name, _ in PLANTED}
    written, n, session = 0, 0, 0
    handle = None
    while written < size_mb * 1_000_000:
        if handle is None or n % 2000 == 0:
            if handle:
                handle.close()
            session += 1
            handle = open(project / f"{session:08d}-0000-4000-8000-000000000000.jsonl", "w")
        text = filler(rng, 2)
        if n % plant_every == 0:
            name, make = PLANTED[(n // plant_every) % len(PLANTED)]
            text += " " + make(n)
            planted[name] += 1
        record = {"type": "user", "uuid": f"u{n}", "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": f"toolu_{n:020d}", "content": text}]}}
        line = json.dumps(record) + "\n"
        handle.write(line)
        written += len(line)
        n += 1
    handle.close()
    return planted


def peak_mb() -> float:
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return usage / (1024 * 1024 if sys.platform == "darwin" else 1024)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--size-mb", type=int, default=100)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        planted = build_corpus(tmp / "in", args.size_mb)
        sessions = discover_sessions(["claude"], paths=[tmp / "in"])
        size = sum(s.size for s in sessions) / 1e6

        started = time.perf_counter()
        scan = scan_sessions(sessions, Scanner(), Registry())
        scan_s = time.perf_counter() - started

        started = time.perf_counter()
        redact_sessions(sessions, tmp / "out", Scanner(), Registry(), Redactor())
        redact_s = time.perf_counter() - started

        verify = verify_path(tmp / "out", use_trufflehog=False)
        found = scan["findings"]["unique_by_category"]
        print(f"corpus {size:.0f} MB in {len(sessions)} sessions, {sum(planted.values())} planted secrets")
        print(f"scan   {scan_s:6.1f} s  {size / scan_s:5.1f} MB/s")
        print(f"redact {redact_s:6.1f} s  {size / redact_s:5.1f} MB/s")
        print(f"peak memory {peak_mb():.0f} MB")
        for name, count in planted.items():
            print(f"  {name:<15} planted {count:>4}  found {found.get(name, 0):>4}")
        print(f"remaining after redaction: {verify['verification']['unredacted_occurrences']}")


if __name__ == "__main__":
    main()
