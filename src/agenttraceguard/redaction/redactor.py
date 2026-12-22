from __future__ import annotations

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
        """Remove known usernames from a file or directory name."""
        for user in sorted(self.usernames, key=len, reverse=True):
            if user in name:
                number = self._user_numbers.setdefault(user, len(self._user_numbers) + 1)
                name = name.replace(user, f"REDACTED_USER_{number:03d}")
        return name
