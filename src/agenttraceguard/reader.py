from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

# surrogateescape keeps undecodable bytes intact so redacted copies stay byte-faithful
# everywhere except the redacted spans.
ENCODING = {"encoding": "utf-8", "errors": "surrogateescape", "newline": ""}


@dataclass
class Line:
    number: int
    text: str
    eol: str
    record: Any = None
    is_json: bool = False


def split_eol(raw: str) -> tuple[str, str]:
    body = raw.rstrip("\r\n")
    return body, raw[len(body):]


def parse_json(text: str) -> tuple[Any, bool]:
    stripped = text.lstrip()
    if not stripped or stripped[0] not in '{["':
        return None, False
    try:
        return json.loads(stripped), True
    except (ValueError, RecursionError):
        return None, False


def read_lines(path: Path) -> Iterator[Line]:
    """Yield one Line per physical line; JSONL lines come parsed, anything else as text.

    Malformed JSON lines are not an error: they are yielded as plain text so their
    contents are still scanned and redacted.
    """
    suffix = path.suffix.lower()
    with open(path, **ENCODING) as handle:
        if suffix == ".json":
            body = handle.read()
            record, ok = parse_json(body)
            if ok:
                yield Line(1, body, "", record, True)
                return
            for number, raw in enumerate(body.splitlines(keepends=True), 1):
                text, eol = split_eol(raw)
                yield Line(number, text, eol)
            return
        for number, raw in enumerate(handle, 1):
            text, eol = split_eol(raw)
            if suffix == ".jsonl":
                record, ok = parse_json(text)
                yield Line(number, text, eol, record, ok)
            else:
                yield Line(number, text, eol)


def dump_record(record: Any, whole_file: bool = False) -> str:
    if whole_file:
        return json.dumps(record, ensure_ascii=False, indent=2)
    return json.dumps(record, ensure_ascii=False, separators=(",", ":"))
