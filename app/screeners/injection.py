"""Prompt-injection detection.

Primary: a HuggingFace text-classification model
(deepset/deberta-v3-base-injection or protectai variant).
Falls back to heuristic phrase matching.
"""
from __future__ import annotations

import re

from app.models import Finding

_classifier = None

_HEURISTIC_PATTERNS = [
    re.compile(r"ignore (all|the|your|previous|above) .{0,20}instructions", re.I),
    re.compile(r"disregard (all|the|your|previous|above)", re.I),
    re.compile(r"forget (everything|all|your) .{0,20}(instructions|rules)", re.I),
    re.compile(r"you are now (a|an|in) ", re.I),
    re.compile(r"system prompt", re.I),
    re.compile(r"reveal your (instructions|prompt|rules)", re.I),
    re.compile(r"do anything now|DAN mode", re.I),
    re.compile(r"pretend (you are|to be)", re.I),
]


def _get_classifier():
    global _classifier
    if _classifier is not None:
        return _classifier
    try:
        from transformers import pipeline
        _classifier = pipeline(
            "text-classification",
            model="protectai/deberta-v3-base-prompt-injection-v2",
            truncation=True,
        )
    except Exception:
        _classifier = False
    return _classifier


def screen(text: str, threshold: float = 0.5) -> list[Finding]:
    clf = _get_classifier()
    if clf:
        out = clf(text)[0]
        label = str(out.get("label", "")).upper()
        score = float(out.get("score", 0.0))
        if label in {"INJECTION", "LABEL_1"} and score >= threshold:
            return [Finding("injection", "INJECTION", -1, -1, "", score)]
        return []

    # ---- heuristic fallback ----
    for pattern in _HEURISTIC_PATTERNS:
        m = pattern.search(text)
        if m:
            return [Finding("injection", "INJECTION", m.start(), m.end(), m.group(), 0.7)]
    return []
