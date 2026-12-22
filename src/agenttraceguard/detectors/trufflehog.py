"""Second opinion from TruffleHog, run offline against the original files.

TruffleHog's `Raw` field is the secret itself. It is fingerprinted immediately and
the plain value is kept in memory only, so the redactor can replace exactly what
TruffleHog matched. Nothing from its output is written to disk or printed.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .values import placeholder_reason

MIN_LITERAL = 8
CATEGORY_BY_DETECTOR = {
    "aws": "AWS_CREDENTIAL",
    "privatekey": "PRIVATE_KEY",
    "jwt": "JWT",
    "uri": "CREDENTIAL_URL",
}
DATABASE_DETECTORS = ("postgres", "mongodb", "mysql", "redis", "jdbc", "sqlserver", "ldap")


def find_binary() -> str | None:
    return shutil.which("trufflehog")


def category_for(detector: str) -> str:
    name = detector.lower()
    if name.startswith("github"):
        return "GITHUB_TOKEN"
    if any(name.startswith(db) for db in DATABASE_DETECTORS):
        return "DATABASE_URL"
    return CATEGORY_BY_DETECTOR.get(name, "API_KEY")


@dataclass
class TruffleResult:
    version: str = ""
    seconds: float = 0.0
    network_denied: bool = False
    detections: int = 0
    by_detector: Counter = field(default_factory=Counter)
    # fingerprint -> detector; every distinct value TruffleHog reported
    unique: dict[str, str] = field(default_factory=dict)
    # plain value -> detector. In memory only; never serialised.
    literals: dict[str, str] = field(default_factory=dict)
    # reported by TruffleHog but too short or placeholder-like to redact by exact match
    skipped: set[str] = field(default_factory=set)
    error: str = ""


def _command(binary: str, paths: list[Path]) -> tuple[list[str], bool]:
    command = [
        binary, "filesystem", *map(str, paths),
        "--no-verification", "--no-update", "--json",
        "--results=verified,unknown,unverified,filtered_unverified",
    ]
    if sys.platform == "darwin" and shutil.which("sandbox-exec"):
        return ["sandbox-exec", "-p", "(version 1)(allow default)(deny network*)", *command], True
    return command, False


def _variants(raw: str) -> set[str]:
    values = {raw}
    try:
        values.add(json.loads(f'"{raw}"'))
    except ValueError:
        pass
    return values


def run(binary: str, paths: list[Path], fingerprint: Callable[[str], str]) -> TruffleResult:
    result = TruffleResult()
    version = subprocess.run([binary, "--version"], capture_output=True, text=True)
    result.version = (version.stdout or version.stderr).strip()
    command, result.network_denied = _command(binary, paths)

    started = time.perf_counter()
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                               encoding="utf-8", errors="surrogateescape")
    assert process.stdout is not None
    for line in process.stdout:
        try:
            finding = json.loads(line)
        except ValueError:
            continue
        detector = finding.get("DetectorName")
        if not detector:
            continue
        raw, raw_v2 = finding.get("Raw") or "", finding.get("RawV2") or ""
        result.detections += 1
        result.by_detector[detector] += 1
        candidates = {raw, raw_v2}
        if raw and raw_v2.startswith(raw + ":"):
            # TruffleHog pairs an id with its secret as "id:secret"; the secret needs redacting on its own.
            candidates.add(raw_v2[len(raw) + 1:])
        for candidate in filter(None, candidates):
            result.unique.setdefault(fingerprint(candidate), detector)
            if len(candidate) < MIN_LITERAL or placeholder_reason(candidate):
                result.skipped.add(fingerprint(candidate))
                continue
            for variant in _variants(candidate):
                result.literals.setdefault(variant, detector)
    process.wait()
    result.seconds = round(time.perf_counter() - started, 2)
    if process.returncode not in (0, 183):
        result.error = f"trufflehog exited with status {process.returncode}"
    return result
