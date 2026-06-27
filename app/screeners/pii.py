"""PII detection.

Primary: Microsoft Presidio (if installed). Falls back to a lightweight
regex engine so the project runs even before heavy deps are installed.
"""
from __future__ import annotations

import re

from app.models import Finding

# ---- Regex fallback patterns -------------------------------------------------
_REGEX_PATTERNS: dict[str, re.Pattern] = {
    "EMAIL_ADDRESS": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
    "PHONE_NUMBER": re.compile(r"\b(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}\b"),
    "CREDIT_CARD": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    "US_SSN": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "IP_ADDRESS": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
}

_presidio_analyzer = None


def _get_presidio():
    global _presidio_analyzer
    if _presidio_analyzer is not None:
        return _presidio_analyzer
    try:
        from presidio_analyzer import AnalyzerEngine
        _presidio_analyzer = AnalyzerEngine()
    except Exception:
        _presidio_analyzer = False  # mark as unavailable
    return _presidio_analyzer


def _luhn_ok(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if not 13 <= len(digits) <= 16:
        return False
    checksum, parity = 0, len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def screen(text: str) -> list[Finding]:
    analyzer = _get_presidio()
    if analyzer:
        results = analyzer.analyze(text=text, language="en")
        findings = []
        for r in results:
            findings.append(
                Finding(
                    screener="pii",
                    entity_type=r.entity_type,
                    start=r.start,
                    end=r.end,
                    text=text[r.start:r.end],
                    score=float(r.score),
                )
            )
        return findings

    # ---- regex fallback ----
    findings: list[Finding] = []
    for entity_type, pattern in _REGEX_PATTERNS.items():
        for m in pattern.finditer(text):
            if entity_type == "CREDIT_CARD" and not _luhn_ok(m.group()):
                continue
            findings.append(
                Finding(
                    screener="pii",
                    entity_type=entity_type,
                    start=m.start(),
                    end=m.end(),
                    text=m.group(),
                    score=0.85,
                )
            )
    return findings
