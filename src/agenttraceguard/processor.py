from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable, TextIO

from .adapters.base import Adapter
from .detectors.contextual import is_sensitive_command
from .detectors.engine import Scanner
from .models import Hit
from .reader import dump_record, read_lines
from .results import Registry, json_path
from .walk import walk_strings

# (text, hits) -> redacted text
Redact = Callable[[str, list[Hit]], str]


@dataclass
class FileStats:
    bytes: int = 0
    lines: int = 0
    malformed: int = 0
    leaves: int = 0
    opaque_bytes: int = 0


def process_file(
    path: Path,
    adapter: Adapter,
    session: str,
    scanner: Scanner,
    registry: Registry,
    redact: Redact | None = None,
    out: TextIO | None = None,
) -> FileStats:
    """Scan one file in a single streaming pass, optionally writing a redacted copy to `out`."""
    stats = FileStats(bytes=path.stat().st_size)
    suffix = path.suffix.lower()
    sensitive_calls: set[str] = set()

    def found(hits: list[Hit], location: dict) -> None:
        for hit in hits:
            registry.add(hit, adapter.name, session, location)

    for line in read_lines(path):
        stats.lines += 1
        output = line.text

        if line.is_json:
            record = line.record
            changed = False
            sensitive = False
            for event, call_id, call_text in adapter.tool_events(record):
                if event == "call" and is_sensitive_command(call_text):
                    sensitive_calls.add(call_id)
                elif event == "result" and call_id in sensitive_calls:
                    sensitive = True

            def visit(where: tuple, text: str, is_key: bool) -> str:
                nonlocal changed
                stats.leaves += 1
                kind = "key" if is_key else adapter.leaf_kind(record, where)
                if kind == "opaque":
                    stats.opaque_bytes += len(text)
                    return text
                key = "" if is_key else next((p for p in reversed(where) if isinstance(p, str)), "")
                hits = scanner.scan(text, kind, key, sensitive)
                if not hits:
                    return text
                found(hits, {"file": path.name, "line": line.number, "path": json_path(where)})
                if not redact:
                    return text
                new = redact(text, hits)
                changed = changed or new != text
                return new

            record = walk_strings(record, visit)
            if changed:
                output = dump_record(record, whole_file=suffix == ".json")
        elif line.text.strip():
            if suffix == ".jsonl":
                stats.malformed += 1
            hits = scanner.scan(line.text, "text")
            if hits:
                found(hits, {"file": path.name, "line": line.number, "path": ""})
                if redact:
                    output = redact(line.text, hits)

        if out:
            out.write(output + line.eol)
    return stats
