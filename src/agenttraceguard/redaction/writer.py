from __future__ import annotations

import getpass
import hashlib
import os
import shutil
import time
from pathlib import Path

from ..adapters import Session, get_adapter
from ..audit import summarise
from ..detectors.engine import Scanner
from ..processor import FileStats, process_file
from ..reader import ENCODING
from ..results import Registry
from .redactor import Redactor


class UnsafeOutput(Exception):
    pass


def guard_output(output: Path, sessions: list[Session]) -> None:
    """Refuse any output location that could overwrite or sit inside the originals."""
    target = output.resolve()
    for session in sessions:
        for file in session.files:
            real = file.resolve()
            if target == real or target in real.parents or real in target.parents:
                raise UnsafeOutput(f"output {output} overlaps input {file}")
        root = session.root.resolve()
        if target == root or target in root.parents or root in target.parents:
            raise UnsafeOutput(f"output {output} overlaps input directory {session.root}")


def snapshot(files: list[Path]) -> dict[Path, tuple[int, int]]:
    return {f: (f.stat().st_size, f.stat().st_mtime_ns) for f in files}


def _private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)


def redact_sessions(
    sessions: list[Session], output: Path, scanner: Scanner, registry: Registry, redactor: Redactor
) -> dict:
    guard_output(output, sessions)
    files = [f for s in sessions for f in s.files]
    before = snapshot(files)
    redactor.usernames.add(getpass.getuser())
    _private_dir(output)

    started = time.perf_counter()
    totals = FileStats()
    per_session = []
    written = []
    for session in sessions:
        adapter = get_adapter(session.agent)
        session_stats = FileStats()
        for file in session.files:
            try:
                relative = file.relative_to(session.root)
            except ValueError:
                relative = Path(file.name)
            scratch = output / f".partial-{os.getpid()}"
            with open(scratch, "w", **ENCODING) as handle:
                os.chmod(scratch, 0o600)
                stats = process_file(file, adapter, session.session_id, scanner, registry, redactor.apply, handle)
            if scanner.strict:
                folders = [redactor.alias_dir(p) for p in relative.parts[:-1]]
            else:
                folders = [redactor.scrub_name(p) for p in relative.parts[:-1]]
            parts = [session.agent, *folders, redactor.scrub_name(relative.parts[-1])]
            destination = output.joinpath(*parts)
            _private_dir(destination.parent)
            shutil.move(scratch, destination)
            digest = hashlib.sha256(destination.read_bytes()).hexdigest()
            written.append({"path": "/".join(parts), "bytes": destination.stat().st_size, "sha256": digest})
            for name in vars(totals):
                setattr(session_stats, name, getattr(session_stats, name) + getattr(stats, name))
        for name in vars(totals):
            setattr(totals, name, getattr(totals, name) + getattr(session_stats, name))
        per_session.append((session, session_stats))
    elapsed = time.perf_counter() - started

    result = summarise(sessions, per_session, totals, registry, elapsed, scanner.strict)
    result["redaction"] = {
        "output_files": written,
        "replacements": sum(redactor.replacements.values()),
        "replacements_by_category": dict(redactor.replacements),
        "unique_placeholders_by_category": redactor.unique_placeholders(),
        "originals_unchanged": snapshot(files) == before,
    }
    return result
