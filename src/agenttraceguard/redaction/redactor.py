from __future__ import annotations

import re
from collections import Counter

from ..detectors.engine import resolve
from ..models import Hit


class Redactor:
    """Replaces hits with numbered placeholders that stay stable for the whole run.

    The value-to-number map lives only in memory. It is what makes "[REDACTED_EMAIL_001]"
    mean the same address everywhere, and it is deliberately never written to disk.
    """

    def __init__(self) -> None:
        self._numbers: dict[tuple[str, str], int] = {}
        self._per_category: Counter[str] = Counter()
        self.replacements: Counter[str] = Counter()
        self.usernames: set[str] = set()
        self._user_numbers: dict[str, int] = {}
        self._dir_numbers: dict[str, int] = {}

    def placeholder(self, hit: Hit) -> str:
        key = (hit.category, hit.norm)
        number = self._numbers.get(key)
        if number is None:
            self._per_category[hit.category] += 1
            number = self._numbers[key] = self._per_category[hit.category]
        return f"[REDACTED_{hit.category}_{number:03d}]"

    def apply(self, text: str, hits: list[Hit]) -> str:
        chosen = resolve([h for h in hits if h.redacts])
        for hit in reversed(chosen):
            text = text[: hit.start] + self.placeholder(hit) + text[hit.end :]
            self.replacements[hit.category] += 1
            if hit.category == "LOCAL_PATH" and not hit.norm.startswith(("/", "\\")) and ":" not in hit.norm:
                self.usernames.add(hit.norm)
        return text

    def unique_placeholders(self) -> dict[str, int]:
        return dict(self._per_category)

    def scrub_name(self, name: str) -> str:
        """Remove known usernames from a file or directory name.

        Whole tokens only, and never very short ones: a stray one-letter "username" taken from
        text like /home/a/ would otherwise rewrite every "a" in every file name.
        """
        for user in sorted(self.usernames, key=len, reverse=True):
            if len(user) < 3:
                continue
            pattern = re.compile(rf"(?<![A-Za-z0-9]){re.escape(user)}(?![A-Za-z0-9])")
            if pattern.search(name):
                number = self._user_numbers.setdefault(user, len(self._user_numbers) + 1)
                name = pattern.sub(f"REDACTED_USER_{number:03d}", name)
        return name

    def alias_dir(self, name: str) -> str:
        """Strict mode: project directory names often carry project and personal names."""
        number = self._dir_numbers.setdefault(name, len(self._dir_numbers) + 1)
        return f"REDACTED_DIR_{number:03d}"
