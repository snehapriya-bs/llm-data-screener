"""Shared data models for the screening pipeline."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class Action(str, Enum):
    ALLOW = "allow"
    REDACT = "redact"
    BLOCK = "block"


@dataclass
class Finding:
    """A single detection produced by a screener."""
    screener: str          # e.g. "pii", "secrets", "toxicity", "injection"
    entity_type: str       # e.g. "EMAIL_ADDRESS", "API_KEY", "TOXIC", "INJECTION"
    start: int             # char offset (‑1 if not span-based)
    end: int
    text: str              # the matched substring (may be empty for doc-level)
    score: float           # confidence 0..1

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScreenResult:
    action: Action
    risk: float
    redacted_text: str
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action.value,
            "risk": round(self.risk, 4),
            "redacted_text": self.redacted_text,
            "findings": [f.to_dict() for f in self.findings],
        }
