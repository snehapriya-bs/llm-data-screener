"""Orchestrates all screeners, computes risk, decides action, redacts."""
from __future__ import annotations

from app.models import Action, Finding, ScreenResult
from app.screeners import injection, pii, secrets, toxicity

# Weight per screener when aggregating into a single risk score.
_WEIGHTS = {
    "secrets": 1.0,
    "injection": 0.9,
    "pii": 0.6,
    "toxicity": 0.7,
}

# Thresholds for the final action.
_BLOCK_THRESHOLD = 0.8
_REDACT_THRESHOLD = 0.01  # any PII/secret finding triggers redaction


def _score(findings: list[Finding]) -> float:
    if not findings:
        return 0.0
    # Risk = max weighted finding score (conservative, interpretable).
    return max(_WEIGHTS.get(f.screener, 0.5) * f.score for f in findings)


def _redact(text: str, findings: list[Finding]) -> str:
    # Only span-based findings (pii/secrets) get masked in place.
    spans = sorted(
        [f for f in findings if f.start >= 0 and f.end > f.start],
        key=lambda f: f.start,
        reverse=True,
    )
    for f in spans:
        text = text[: f.start] + f"[{f.entity_type}]" + text[f.end:]
    return text


def screen(text: str) -> ScreenResult:
    findings: list[Finding] = []
    findings += pii.screen(text)
    findings += secrets.screen(text)
    findings += toxicity.screen(text)
    findings += injection.screen(text)

    risk = _score(findings)

    has_block_trigger = any(
        f.screener in {"secrets", "injection"} for f in findings
    ) or risk >= _BLOCK_THRESHOLD

    if has_block_trigger:
        action = Action.BLOCK
    elif findings:
        action = Action.REDACT
    else:
        action = Action.ALLOW

    redacted = _redact(text, findings) if action != Action.ALLOW else text
    return ScreenResult(action=action, risk=risk, redacted_text=redacted, findings=findings)
