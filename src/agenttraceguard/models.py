from __future__ import annotations

from dataclasses import dataclass

SEVERITIES = ("critical", "high", "medium", "low")

# confirmed: a distinctive format (provider prefix, PEM block, credentialed URL).
# suspected: matched on context or entropy and may be wrong.
# review: flagged for a human but not redacted unless strict mode is on.
# placeholder / false_positive: recognised and deliberately left alone.
REDACTED = ("confirmed", "suspected")
ACTIONABLE = (*REDACTED, "review")


@dataclass(slots=True)
class Hit:
    start: int
    end: int
    category: str
    rule: str
    severity: str
    status: str
    value: str
    norm: str = ""
    reason: str = ""
    priority: int = 0
    engine: str = "native"

    def __post_init__(self):
        if not self.norm:
            self.norm = self.value

    @property
    def actionable(self) -> bool:
        return self.status in ACTIONABLE

    @property
    def redacts(self) -> bool:
        return self.status in REDACTED
