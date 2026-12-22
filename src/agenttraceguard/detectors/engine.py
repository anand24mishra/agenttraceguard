from __future__ import annotations

import re
from bisect import bisect_left, insort

from ..models import Hit
from .trufflehog import category_for
from .code import CODE_KINDS, attachment_hit, code_block_hit, command_output_hit
from .contextual import email_hits, env_hits, identity_key_hit, path_hits, phone_hits, repo_url_hits
from .encoded import encoded_hits
from .entropy import entropy_hits
from .patterns import assignment_hits, key_category, pattern_hits
from .values import credential_value_problem, PLACEHOLDER_REASONS

MIN_LENGTH = 6
MIN_ATTACHMENT = 512
SECRET_KEY = re.compile(
    r"(?:^|_)(?:pass(?:word|wd|phrase)?|pwd|secret|token|api_?key|apikey|access_?key|private_?key|"
    r"authorization|credentials?|bearer|cookie|client_?secret)(?:$|_)|(?:^|_)auth$"
)
NOT_SECRET_KEY = re.compile(r"token_(?:type|count|usage|limit)|auth_(?:type|method|url)|has_|_name$|_url$|_path$|_file$")
CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
MAX_KEY_VALUE = 512
# Structural identifiers that make up a large share of a trace and cannot hold a secret.
BENIGN_ID = re.compile(
    r"(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|(?:msg|toolu|req|call|resp|chatcmpl|run|rs|fc|srvtoolu)_[A-Za-z0-9]{8,64}"
    r"|\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:\d\d)?)"
)
ID_KEY = re.compile(r"(?:^id$|_id$|Id$|ID$|[Uu]uid$)")
ID_VALUE = re.compile(r"[A-Za-z0-9_\-:.]{6,100}")
CACHE_MIN_LENGTH = 200
CACHE_MAX_CHARS = 64_000_000


def normalise_key(key: str) -> str:
    return CAMEL_BOUNDARY.sub("_", key).replace("-", "_").lower()


def key_context_hit(key: str, text: str) -> Hit | None:
    """A whole string value stored under a key that names a secret."""
    snake = normalise_key(key)
    if not SECRET_KEY.search(snake) or NOT_SECRET_KEY.search(snake):
        return None
    if len(text) > MAX_KEY_VALUE or "\n" in text or text.count(" ") > 3:
        return None
    problem = credential_value_problem(text)
    if problem == "too_short":
        return None
    category = key_category(snake)
    status = "suspected" if not problem else "placeholder" if problem in PLACEHOLDER_REASONS else "false_positive"
    return Hit(0, len(text), category, "secret-key-name", "high", status, text, reason=problem or "", priority=50)


def resolve(hits: list[Hit]) -> list[Hit]:
    """Keep the strongest hit wherever spans overlap; ignored hits survive only in the gaps."""
    kept: list[tuple[int, int]] = []
    chosen: list[Hit] = []

    def free(hit: Hit) -> bool:
        index = bisect_left(kept, (hit.start, hit.end))
        if index and kept[index - 1][1] > hit.start:
            return False
        return not (index < len(kept) and kept[index][0] < hit.end)

    ordered = sorted(hits, key=lambda h: (not h.actionable, -h.priority, -(h.end - h.start), h.start))
    for hit in ordered:
        if free(hit):
            insort(kept, (hit.start, hit.end))
            chosen.append(hit)
    return sorted(chosen, key=lambda h: h.start)


class Scanner:
    def __init__(self, strict: bool = False, keep: frozenset[str] = frozenset()):
        self.strict = strict
        self.keep = keep  # categories reported for review but never redacted
        # Traces repeat earlier messages in every API request, so long strings recur.
        self._cache: dict[tuple[str, str], list[Hit]] = {}
        self._cached_chars = 0
        self._literals: dict[str, str] = {}
        self._literal_pattern: re.Pattern | None = None
        self.literals_seen: dict[str, bool] = {}  # value -> also matched by a native detector

    def add_literals(self, literals: dict[str, str]) -> None:
        """Exact values reported by an external scanner, matched anywhere they occur."""
        self._literals = literals
        self._cache.clear()
        if literals:
            ordered = sorted(literals, key=len, reverse=True)
            self._literal_pattern = re.compile("|".join(re.escape(v) for v in ordered))

    def _inner(self, text: str) -> list[Hit]:
        lowered = text.lower()
        return pattern_hits(text, lowered) + assignment_hits(text, lowered)

    def scan(self, text: str, kind: str = "text", key: str = "", sensitive: bool = False) -> list[Hit]:
        """Hits for one string. `sensitive` marks output of a command that prints secrets (env, cat .env...)."""
        if len(text) < MIN_LENGTH:
            return []
        if kind == "attachment" or (text.startswith("data:") and ";base64," in text[:64]):
            return [attachment_hit(text, self.strict)] if len(text) >= MIN_ATTACHMENT else []
        if len(text) <= 64 and BENIGN_ID.fullmatch(text):
            # Trace-internal ids are noise, unless the key says they identify an account or device.
            hit = identity_key_hit(key, text) if key else None
            return [hit] if hit else []
        if key and ID_KEY.search(key) and ID_VALUE.fullmatch(text):
            hit = identity_key_hit(key, text)
            return [hit] if hit else []
        block_kind = kind if kind in CODE_KINDS else ""
        if len(text) < CACHE_MIN_LENGTH:
            return self._scan(text, block_kind, key, sensitive)
        cache_key = (text, key, block_kind, sensitive)
        cached = self._cache.get(cache_key)
        if cached is None:
            cached = self._scan(text, block_kind, key, sensitive)
            if self._cached_chars > CACHE_MAX_CHARS:
                self._cache.clear()
                self._cached_chars = 0
            self._cache[cache_key] = cached
            self._cached_chars += len(text)
        return cached

    def _scan(self, text: str, kind: str, key: str, sensitive: bool) -> list[Hit]:
        lowered = text.lower()
        hits = pattern_hits(text, lowered)
        hits += assignment_hits(text, lowered)
        hits += entropy_hits(text)
        hits += encoded_hits(text, self._inner)
        hits += email_hits(text)
        hits += phone_hits(text)
        hits += path_hits(text, self.strict)
        hits += repo_url_hits(text)
        hits += env_hits(text, sensitive, self.strict)
        if key:
            for hit in (key_context_hit(key, text), identity_key_hit(key, text)):
                if hit:
                    hits.append(hit)
        if self._literal_pattern:
            hits += self._literal_hits(text, hits)
        resolved = resolve(hits)
        if sensitive and kind == "tool_output":
            hit = command_output_hit(text, self.strict)
            if hit:
                resolved.append(hit)
        if kind:
            hit = code_block_hit(text, kind, self.strict)
            if hit:
                resolved.append(hit)
        if self.keep:
            for hit in resolved:
                if hit.category in self.keep and hit.redacts:
                    hit.status = "review"
        return resolved

    def _literal_hits(self, text: str, native: list[Hit]) -> list[Hit]:
        found = []
        for match in self._literal_pattern.finditer(text):
            value = match.group()
            detector = self._literals[value]
            # An unverified TruffleHog match is only "suspected" until a native detector agrees.
            hit = Hit(*match.span(), category_for(detector), f"trufflehog:{detector}", "high", "suspected", value,
                      priority=100, engine="trufflehog")
            overlapping = [n for n in native if n.actionable and n.start < hit.end and hit.start < n.end]
            for other in overlapping:
                other.engine = hit.engine = "both"
                hit.status = "confirmed"
            self.literals_seen[value] = self.literals_seen.get(value, False) or bool(overlapping)
            found.append(hit)
        return found
