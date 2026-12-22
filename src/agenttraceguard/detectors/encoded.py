"""Secrets hidden inside base64 or percent-encoding.

The decoded text goes through the same pattern rules; if anything is found the
whole encoded token is reported, under the inner finding's category and identity,
so one credential seen both plain and encoded counts as one unique finding.
"""
from __future__ import annotations

import base64
import binascii
import re
from typing import Callable
from urllib.parse import unquote

from ..models import Hit

BASE64 = re.compile(r"(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{24,4096}={0,2}(?![A-Za-z0-9+/_\-=])")
PERCENT = re.compile(r"[^\s\"'<>]*%[0-9A-Fa-f]{2}[^\s\"'<>]*")
Inner = Callable[[str], list[Hit]]


def _printable(data: bytes) -> str | None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < 12 or sum(c.isprintable() or c in "\n\t" for c in text) / len(text) < 0.95:
        return None
    return text


def decode_base64_text(token: str) -> str | None:
    """The text a token decodes to, or None if it is not base64 for readable text."""
    standard = token.replace("-", "+").replace("_", "/")
    try:
        decoded = base64.b64decode(standard + "=" * (-len(standard) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    return _printable(decoded)


def _wrap(outer_start: int, outer_end: int, token: str, inner_hits: list[Hit], tag: str) -> Hit | None:
    inner_hits = [h for h in inner_hits if h.actionable]
    if not inner_hits:
        return None
    best = max(inner_hits, key=lambda h: (h.priority, h.end - h.start))
    return Hit(outer_start, outer_end, best.category, f"{tag}:{best.rule}", best.severity, "suspected",
               token, norm=best.norm, priority=best.priority - 1)


def encoded_hits(text: str, inner: Inner) -> list[Hit]:
    hits: list[Hit] = []
    for match in BASE64.finditer(text):
        token = match.group()
        if not any(c.isdigit() for c in token) and not any(c.isupper() for c in token):
            continue
        decoded_text = decode_base64_text(token)
        if decoded_text is None:
            continue
        hit = _wrap(*match.span(), token, inner(decoded_text), "base64")
        if hit:
            hits.append(hit)
    if "%" in text:
        for match in PERCENT.finditer(text):
            token = match.group()
            decoded_text = unquote(token)
            if decoded_text == token:
                continue
            hit = _wrap(*match.span(), token, inner(decoded_text), "urlencoded")
            if hit:
                hits.append(hit)
    return hits
