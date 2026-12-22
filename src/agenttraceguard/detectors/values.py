"""Judging whether a matched value is a real secret, a placeholder or ordinary code."""
from __future__ import annotations

import math
import re
from collections import Counter

PLACEHOLDER = re.compile(
    r"example|placeholder|your[_\-]?(?:api|key|token|secret|pass)|<[^<>\s]{1,40}>|\$\{|\{\{|%s|"
    r"change[_\-]?me|redacted|dummy|fake|sample|x{5,}|\*{3,}|\.{3,}|insert[_\-]|replace[_\-]?me|"
    r"secret[_\-]?here|token[_\-]?here|key[_\-]?here|todo",
    re.IGNORECASE,
)
TRIVIAL = {
    "password", "passwd", "pass", "secret", "token", "apikey", "api_key", "changeit", "admin",
    "root", "postgres", "mysql", "test", "testing", "demo", "default", "none", "null", "true",
    "false", "undefined", "empty", "string", "bearer", "basic", "123456", "12345678", "qwerty",
}
PLACEHOLDER_REASONS = {"placeholder_text", "trivial_value", "repeated_characters", "sequential_characters"}
SEQUENCE = "abcdefghijklmnopqrstuvwxyz0123456789"
CODE_REFERENCE = re.compile(
    r"^(?:\$[A-Za-z_{(]|%[A-Za-z(]|(?:self|this|os|process|config|args|env|settings|options|opts|params|"
    r"request|req|ctx|cfg|secrets|vars|var|data)[.\[(]|[A-Za-z_][\w]*(?:\.[A-Za-z_]\w*)+$|[A-Za-z_]\w*\()"
)
IDENTIFIER = re.compile(r"^(?:[a-z][a-z0-9]*(?:_[a-z0-9]+)*|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*|[A-Za-z]+)$")
PLAIN_WORDS = re.compile(r"[A-Za-z]+(?:[ _.\-][A-Za-z]+)*")
ENV_NAME = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")
CAMEL = re.compile(r"^(?:[A-Z][a-z]+)+$|^[a-z]+(?:[A-Z][a-z0-9]*)+$")


def shannon(text: str) -> float:
    if not text:
        return 0.0
    total = len(text)
    return -sum(n / total * math.log2(n / total) for n in Counter(text).values())


def char_classes(text: str) -> int:
    return sum(
        (
            any(c.islower() for c in text),
            any(c.isupper() for c in text),
            any(c.isdigit() for c in text),
            any(not c.isalnum() for c in text),
        )
    )


def placeholder_reason(value: str) -> str | None:
    if PLACEHOLDER.search(value):
        return "placeholder_text"
    if value.lower() in TRIVIAL:
        return "trivial_value"
    if len(value) >= 8 and len(set(value)) <= 3:
        return "repeated_characters"
    lowered = value.lower()
    for start in range(0, max(1, len(lowered) - 9)):
        chunk = lowered[start : start + 10]
        if len(chunk) == 10 and chunk in SEQUENCE:
            return "sequential_characters"
    return None


def credential_value_problem(value: str, min_length: int = 8) -> str | None:
    """Why a value found next to a secret-looking key is probably not a secret, if it isn't."""
    if len(value) < min_length:
        return "too_short"
    reason = placeholder_reason(value)
    if reason:
        return reason
    if value.isdigit():
        return "number"
    if value.startswith(("/", "./", "~/", "-", "http://localhost")):
        return "path_or_flag"
    # Attribute access is short; a long dotted string is far more likely to be an opaque token.
    if len(value) < 64 and CODE_REFERENCE.match(value):
        return "code_reference"
    if len(value) < 48 and ENV_NAME.fullmatch(value):
        return "env_var_name"
    if len(value) < 40 and PLAIN_WORDS.fullmatch(value):
        return "plain_words"
    if CAMEL.match(value) and not any(c.isdigit() for c in value):
        return "identifier"
    if IDENTIFIER.match(value) and not any(c.isdigit() for c in value) and len(value) < 24:
        return "identifier"
    if shannon(value) < 2.5 and len(value) < 20:
        return "low_entropy"
    return None
