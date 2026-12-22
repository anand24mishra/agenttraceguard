"""Heuristic for source code pasted into traces by tool output, file writes and prompts.

There is no way to know whether code is proprietary, so a block is only ever flagged for
review, or redacted wholesale in strict mode.
"""
from __future__ import annotations

import hashlib
import re

from ..models import Hit

MIN_LINES = 10
MIN_CHARS = 400
MIN_CODE_RATIO = 0.5
CODE_KINDS = {"tool_output", "tool_input", "user_text"}

# Our own placeholders end in "]", which the line heuristics read as code. Without this a
# redacted env listing looks like source code when it is rescanned.
PLACEHOLDER = re.compile(r"\[REDACTED_[A-Z_]+_\d{3}\]")

LINE_NUMBER_PREFIX = re.compile(r"^\s*\d+[→\t|:]\s?")
KEYWORD_START = re.compile(
    r"^\s*(?:def|class|import|from|function|const|let|var|public|private|protected|package|using|namespace|fn|func|"
    r"impl|struct|enum|interface|return|if|else|elif|for|while|try|except|catch|switch|case|async|await|export|"
    r"#include|@\w+)\b"
)
CODE_TAIL = re.compile(r"[{};,:(\[\])]\s*$|=>|->|==|!=|&&|\|\||::|\w\(.*\)")


def looks_like_code(text: str) -> bool:
    text = PLACEHOLDER.sub("x", text)
    lines = [LINE_NUMBER_PREFIX.sub("", line) for line in text.splitlines() if line.strip()]
    if len(lines) < MIN_LINES:
        return False
    codey = sum(1 for line in lines if KEYWORD_START.match(line) or CODE_TAIL.search(line))
    return codey / len(lines) >= MIN_CODE_RATIO


def code_block_hit(text: str, kind: str, strict: bool) -> Hit | None:
    if kind not in CODE_KINDS or len(text) < MIN_CHARS or not looks_like_code(text):
        return None
    digest = hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()[:16]
    return Hit(0, len(text), "PRIVATE_CODE", "source-code-block", "medium", "suspected" if strict else "review",
               text, norm=digest, reason="needs_manual_review", priority=1000)


def command_output_hit(text: str, strict: bool) -> Hit | None:
    if len(PLACEHOLDER.sub("", text).strip()) < 20:
        return None
    digest = hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()[:16]
    return Hit(0, len(text), "COMMAND_OUTPUT", "sensitive-command-output", "high", "suspected" if strict else "review",
               text, norm=digest, reason="needs_manual_review", priority=1001)


def attachment_hit(text: str, strict: bool) -> Hit:
    """Embedded images and documents. They cannot be read, so they can only be counted or removed."""
    digest = hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()[:16]
    return Hit(0, len(text), "ATTACHMENT", "embedded-attachment", "medium", "suspected" if strict else "review",
               text, norm=digest, reason="not_inspected", priority=1000)
