"""Secret / credential detection via high-signal regex patterns."""
from __future__ import annotations

import re

from app.models import Finding

# Patterns chosen for low false-positive rate.
_SECRET_PATTERNS: dict[str, re.Pattern] = {
    "AWS_ACCESS_KEY": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "GITHUB_TOKEN": re.compile(r"\bghp_[0-9A-Za-z]{36}\b"),
    "OPENAI_KEY": re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    "ANTHROPIC_KEY": re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
    "GCP_API_KEY": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "SLACK_TOKEN": re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    "PRIVATE_KEY_BLOCK": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "JWT": re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
}


def screen(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for entity_type, pattern in _SECRET_PATTERNS.items():
        for m in pattern.finditer(text):
            findings.append(
                Finding(
                    screener="secrets",
                    entity_type=entity_type,
                    start=m.start(),
                    end=m.end(),
                    text=m.group(),
                    score=0.95,
                )
            )
    return findings
