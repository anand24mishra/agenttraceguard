"""Entropy fallback for secrets that have no recognisable prefix.

Entropy alone is a poor signal in agent traces: they are full of commit hashes,
UUIDs, lockfile integrity strings and base64 blobs. Everything those produce is
classified here and reported as a false positive rather than silently dropped, so
the audit can say how much noise the filter removed.
"""
from __future__ import annotations

import re

from ..models import Hit
from .encoded import decode_base64_text
from .values import char_classes, shannon

TOKEN = re.compile(r"[A-Za-z0-9+_\-=]{28,}")
UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
HEX = re.compile(r"[0-9a-fA-F]{28,}")
INTEGRITY = re.compile(r"sha(?:1|256|384|512)-", re.IGNORECASE)
SLUG = re.compile(r"[a-z0-9]+(?:[\-_][a-z0-9]+){2,}")
MAX_TOKEN = 256
MIN_ENTROPY = 4.0


def classify(token: str) -> tuple[str, str] | None:
    """(status, reason) for a token, or None when it is not even a candidate."""
    if len(token) > MAX_TOKEN:
        return "false_positive", "encoded_blob"
    if UUID.fullmatch(token):
        return "false_positive", "uuid"
    if HEX.fullmatch(token):
        return "false_positive", "hex_digest"
    if INTEGRITY.match(token):
        return "false_positive", "integrity_hash"
    if not any(c.isdigit() for c in token):
        return None
    if SLUG.fullmatch(token):
        return "false_positive", "slug"
    if char_classes(token) < 3 or shannon(token) < MIN_ENTROPY:
        return None
    if decode_base64_text(token) is not None:
        return "false_positive", "base64_text"
    return "suspected", ""


def entropy_hits(text: str) -> list[Hit]:
    hits: list[Hit] = []
    for match in TOKEN.finditer(text):
        verdict = classify(match.group())
        if verdict is None:
            continue
        status, reason = verdict
        start, end = match.span()
        if status == "suspected":
            if (start and text[start - 1] == "/") or text[end : end + 1] == "/":
                status, reason = "false_positive", "path_segment"
            elif re.match(r"\.[A-Za-z0-9]{1,5}\b", text[end : end + 7]):
                status, reason = "false_positive", "file_name"
        hits.append(Hit(start, end, "HIGH_ENTROPY", "high-entropy-string", "medium", status,
                        match.group(), reason=reason, priority=10))
    return hits
