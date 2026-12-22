"""Provider-specific and structural secret patterns.

Rules carry lowercase `keywords` so a rule only runs on text that contains one of
them, the same prefilter gitleaks uses. Without it every string pays for every regex.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass
from typing import Callable

from ..models import Hit
from .values import PLACEHOLDER_REASONS, credential_value_problem, placeholder_reason

Validator = Callable[[str], str | None]


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: str
    regex: re.Pattern
    keywords: tuple[str, ...]
    group: int = 0
    status: str = "confirmed"
    priority: int = 100
    validate: Validator | None = None
    trim: str = ""


def _rx(pattern: str, flags: int = 0) -> re.Pattern:
    return re.compile(pattern, flags)


def _not_placeholder(value: str) -> str | None:
    return placeholder_reason(value)


def _credential(value: str) -> str | None:
    return credential_value_problem(value, min_length=12)


def _pem_body(value: str) -> str | None:
    body = re.sub(r"-----[^-]+-----|\\n|\s", "", value)
    return None if len(body) >= 40 else "pem_header_only"


def _b64url_decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _jwt(value: str) -> str | None:
    try:
        header = json.loads(_b64url_decode(value.split(".")[0]))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return "not_a_jwt"
    return None if isinstance(header, dict) and "alg" in header else "not_a_jwt"


def _basic_auth(value: str) -> str | None:
    try:
        decoded = base64.b64decode(value + "=" * (-len(value) % 4), validate=True).decode("utf-8")
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return "not_basic_auth"
    user, sep, password = decoded.partition(":")
    if not sep or not user or not password:
        return "not_basic_auth"
    return placeholder_reason(password)


def _cookie_string(value: str) -> str | None:
    # Shell one-liners such as "A=1; B=2; C=3" look the same; real cookie strings carry long opaque values.
    longest = max(len(pair.partition("=")[2]) for pair in value.split("; "))
    return None if longest >= 16 else "short_values"


def _url_password(value: str) -> str | None:
    match = re.match(r"[a-z][a-z0-9+.\-:]*://[^:/@\s]+:([^@\s/]+)@(.+)", value, re.IGNORECASE)
    if not match:
        return None
    password, host = match.groups()
    reason = placeholder_reason(password)
    if reason == "trivial_value" and re.match(r"(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])\b", host):
        return "local_default_credential"
    return reason


DB_SCHEMES = r"(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver|clickhouse|cockroachdb)"
ASSIGN_QUOTE = r"""\\*["']?"""
VALUE_QUOTE = r"""\\*["'`]?"""

RULES: list[Rule] = [
    Rule("aws-access-key-id", "AWS_CREDENTIAL", "critical",
         _rx(r"\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|AROA|APKA)[A-Z2-7]{16}\b"),
         ("akia", "asia", "abia", "acca", "agpa", "aida", "aipa", "anpa", "anva", "aroa", "apka"),
         validate=_not_placeholder),
    Rule("aws-secret-access-key", "AWS_CREDENTIAL", "critical",
         _rx(r"(?:aws_secret_access_key|secret_access_key|aws_secret_key|secretaccesskey)" + ASSIGN_QUOTE
             + r"\s*[=:]\s*" + ASSIGN_QUOTE + r"([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])", re.IGNORECASE),
         ("secret_access_key", "aws_secret_key", "secretaccesskey"), group=1, validate=_not_placeholder),
    Rule("github-token", "GITHUB_TOKEN", "critical",
         _rx(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"), ("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
         validate=_not_placeholder),
    Rule("github-fine-grained-pat", "GITHUB_TOKEN", "critical",
         _rx(r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b"), ("github_pat_",), validate=_not_placeholder),
    Rule("gitlab-pat", "API_KEY", "critical", _rx(r"\bglpat-[A-Za-z0-9_\-]{20,}\b"), ("glpat-",),
         validate=_not_placeholder),
    Rule("slack-token", "API_KEY", "critical", _rx(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}\b"), ("xox",),
         validate=_not_placeholder),
    Rule("slack-webhook", "API_KEY", "high",
         _rx(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{16,}"), ("hooks.slack.com",)),
    Rule("stripe-key", "API_KEY", "critical", _rx(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b"),
         ("sk_live", "sk_test", "rk_live", "rk_test"), validate=_not_placeholder),
    Rule("google-api-key", "API_KEY", "high", _rx(r"\bAIza[0-9A-Za-z_\-]{35}\b"), ("aiza",),
         validate=_not_placeholder),
    Rule("google-oauth-secret", "API_KEY", "critical", _rx(r"\bGOCSPX-[A-Za-z0-9_\-]{20,}\b"), ("gocspx-",)),
    Rule("google-access-token", "API_KEY", "high", _rx(r"\bya29\.[0-9A-Za-z_\-]{30,}"), ("ya29.",)),
    Rule("anthropic-key", "API_KEY", "critical", _rx(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"), ("sk-ant-",),
         validate=_not_placeholder),
    Rule("openai-key", "API_KEY", "critical",
         _rx(r"(?<![A-Za-z0-9])sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}"), ("sk-",),
         validate=_credential),
    Rule("huggingface-token", "API_KEY", "critical", _rx(r"\bhf_[A-Za-z0-9]{30,}\b"), ("hf_",),
         validate=_not_placeholder),
    Rule("npm-token", "API_KEY", "critical", _rx(r"\bnpm_[A-Za-z0-9]{36}\b"), ("npm_",), validate=_not_placeholder),
    Rule("pypi-token", "API_KEY", "critical", _rx(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}"), ("pypi-",)),
    Rule("sendgrid-key", "API_KEY", "critical",
         _rx(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"), ("sg.",)),
    Rule("telegram-bot-token", "API_KEY", "high", _rx(r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b"), (":aa",)),
    Rule("mailgun-key", "API_KEY", "high", _rx(r"\bkey-[0-9a-f]{32}\b"), ("key-",), validate=_not_placeholder),
    Rule("digitalocean-token", "API_KEY", "critical", _rx(r"\bdop_v1_[a-f0-9]{64}\b"), ("dop_v1_",)),
    Rule("shopify-token", "API_KEY", "critical", _rx(r"\bshp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}\b"), ("shpat_", "shpss_", "shpca_", "shppa_")),
    Rule("azure-storage-key", "API_KEY", "critical", _rx(r"AccountKey=([A-Za-z0-9+/]{86}==)"), ("accountkey=",), group=1),
    Rule("private-key-block", "PRIVATE_KEY", "critical",
         _rx(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----|\Z)"),
         ("private key",), validate=_pem_body),
    Rule("jwt", "JWT", "high",
         _rx(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*"), ("eyj",),
         priority=90, validate=_jwt),
    Rule("database-url", "DATABASE_URL", "critical",
         _rx(r"\b" + DB_SCHEMES + r"://[^\s:/@'\"<>]+:[^\s@'\"<>/]+@[^\s'\"<>]+", re.IGNORECASE),
         ("postgres", "mysql", "mariadb", "mongodb", "redis", "amqp", "mssql", "sqlserver", "clickhouse", "cockroach"),
         priority=95, validate=_url_password, trim=".,;:)]}"),
    Rule("url-credentials", "CREDENTIAL_URL", "high",
         _rx(r"\b[a-z][a-z0-9+.\-]{1,15}://[^\s:/@'\"<>]+:[^\s@'\"<>/]+@[^\s'\"<>]+", re.IGNORECASE),
         ("://",), priority=85, validate=_url_password, trim=".,;:)]}"),
    Rule("basic-auth-header", "PASSWORD", "high",
         _rx(r"\bbasic\s+([A-Za-z0-9+/]{12,}={0,2})", re.IGNORECASE), ("basic ",), group=1,
         priority=80, validate=_basic_auth),
    Rule("bearer-token", "BEARER_TOKEN", "high",
         _rx(r"\bbearer\s+([A-Za-z0-9._~+/=\-]{20,})", re.IGNORECASE), ("bearer ",), group=1,
         status="suspected", priority=60, validate=_credential),
    Rule("api-key-header", "API_KEY", "high",
         _rx(r"\b(?:x-api-key|x-auth-token|api-key|apikey)" + ASSIGN_QUOTE + r"[ \t]*[:=][ \t]*" + ASSIGN_QUOTE
             + r"([A-Za-z0-9._~+/=\-]{16,})", re.IGNORECASE),
         ("x-api-key", "x-auth-token", "api-key", "apikey"), group=1, status="suspected", priority=55,
         validate=_credential),
    Rule("secret-query-param", "API_KEY", "high",
         _rx(r"[?&](?:api_?key|access_token|auth_token|token|client_secret|secret|password|passwd|sig|signature)=([^&\s\"'<>]{8,})",
             re.IGNORECASE),
         ("token=", "key=", "secret=", "password=", "passwd=", "sig=", "signature="), group=1, status="suspected",
         priority=55, validate=_credential),
    Rule("cli-secret-flag", "PASSWORD", "high",
         _rx(r"(?<![A-Za-z0-9])--?(?:password|passwd|pwd|token|secret|api-?key|access-?key|auth-?token)(?:=|\s+)[\"']?"
             r"([^\s\"'`$<>|;&()]{6,})", re.IGNORECASE),
         ("password", "passwd", "pwd", "token", "secret", "api-key", "apikey", "access-key", "auth-token"),
         group=1, status="suspected", priority=55, validate=_credential),
    Rule("cookie-header", "COOKIE", "high",
         _rx(r"\b(?:set-)?cookie[\"']?[ \t]*[:=][ \t]*[\"']?([^\r\n\"'<>]{20,})", re.IGNORECASE),
         ("cookie",), group=1, status="suspected", priority=110, validate=_credential),
    Rule("cookie-string", "COOKIE", "high",
         _rx(r"(?:[A-Za-z0-9_\-.]{2,40}=[^;\s\"']{1,2048}; ){2,}[A-Za-z0-9_\-.]{2,40}=[^;\s\"']{1,2048}"),
         ("; ",), status="suspected", priority=110, validate=_cookie_string),
    Rule("curl-user-password", "PASSWORD", "high",
         _rx(r"\bcurl\b[^\n]*?\s(?:-u|--user)\s+[\"']?[^:\s\"']+:([^\s\"']+)", re.IGNORECASE),
         ("curl",), group=1, status="suspected", priority=55, validate=_credential),
]

KEYWORD_RULES: dict[str, list[int]] = {}
for _index, _rule in enumerate(RULES):
    for _word in _rule.keywords:
        KEYWORD_RULES.setdefault(_word, []).append(_index)

# The key keyword is located first and the rest is matched from there. A single regex that starts
# with a variable-length key prefix backtracks badly on long tool output.
ASSIGNMENT_KEYWORD = re.compile(
    r"pass(?:word|wd|phrase)?|pwd|secret|token|api[_\-]?key|apikey|access[_\-]?key|private[_\-]?key|credential"
    r"|client[_\-]?secret",
    re.IGNORECASE,
)
ASSIGNMENT_TAIL = re.compile(
    r"[A-Za-z0-9_.\-]{0,20}" + ASSIGN_QUOTE + r"[ \t]*(?::=|=>|=|:)[ \t]*" + VALUE_QUOTE
    + r"(?P<value>[^\s\"'`,;&()<>\\\[\]{}]{6,2048})"
)
ASSIGNMENT_KEYWORDS = ("pass", "pwd", "secret", "token", "key", "credential")
NOT_A_SECRET_KEY = re.compile(r"(?:tokens|token_count|token_type|passed|passing|keyboard|keyword|keybind|key_name)", re.IGNORECASE)


def key_category(key: str) -> str:
    lowered = key.lower()
    if "pass" in lowered or "pwd" in lowered:
        return "PASSWORD"
    if "private" in lowered:
        return "PRIVATE_KEY"
    if "cookie" in lowered:
        return "COOKIE"
    return "API_KEY"


def _edges_ok(text: str, start: int, end: int) -> bool:
    """Keyword stands alone or at a camelCase/underscore edge: accept accessToken, reject tokenize and bypass."""
    before = text[start - 1] if start else ""
    after = text[end] if end < len(text) else ""
    if before.isalpha() and not (before.islower() and text[start].isupper()):
        return False
    return not (after.isalpha() and not after.isupper())


def pattern_hits(text: str, lowered: str) -> list[Hit]:
    active: set[int] = set()
    for word, indexes in KEYWORD_RULES.items():
        if word in lowered:
            active.update(indexes)
    hits: list[Hit] = []
    for index in sorted(active):
        rule = RULES[index]
        for match in rule.regex.finditer(text):
            start, end = match.span(rule.group)
            if start < 0:
                continue
            if rule.trim:
                while end > start and text[end - 1] in rule.trim:
                    end -= 1
            value = text[start:end]
            problem = rule.validate(value) if rule.validate else None
            if problem in ("pem_header_only", "not_a_jwt", "not_basic_auth"):
                status = "false_positive"
            elif problem:
                status = "placeholder"
            else:
                status = rule.status
            hits.append(Hit(start, end, rule.category, rule.id, rule.severity, status, value,
                            reason=problem or "", priority=rule.priority))
    return hits


def assignment_hits(text: str, lowered: str) -> list[Hit]:
    if not any(word in lowered for word in ASSIGNMENT_KEYWORDS):
        return []
    hits: list[Hit] = []
    for keyword in ASSIGNMENT_KEYWORD.finditer(text):
        if not _edges_ok(text, keyword.start(), keyword.end()):
            continue
        tail = ASSIGNMENT_TAIL.match(text, keyword.end())
        if not tail:
            continue
        key = text[max(0, keyword.start() - 40) : keyword.end() + len(tail.group(0)) - len(tail.group("value"))]
        value = tail.group("value")
        if NOT_A_SECRET_KEY.search(key):
            continue
        category = key_category(keyword.group())
        problem = credential_value_problem(value, min_length=6 if category == "PASSWORD" else 8)
        if problem == "too_short":
            continue
        status = "suspected" if not problem else "placeholder" if problem in PLACEHOLDER_REASONS else "false_positive"
        start, end = tail.span("value")
        hits.append(Hit(start, end, category, "secret-assignment", "high", status, value,
                        reason=problem or "", priority=50))
    return hits
