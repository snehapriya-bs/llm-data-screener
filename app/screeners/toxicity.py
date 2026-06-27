"""Toxicity detection.

Primary: Detoxify (unitary/toxic-bert). Falls back to a small keyword
heuristic so the pipeline runs without the model downloaded.
"""
from __future__ import annotations

from app.models import Finding

_model = None
_FALLBACK_TERMS = {
    "idiot", "stupid", "hate", "kill", "moron", "trash", "scum",
}


def _get_model():
    global _model
    if _model is not None:
        return _model
    try:
        from detoxify import Detoxify
        _model = Detoxify("original")
    except Exception:
        _model = False
    return _model


def screen(text: str, threshold: float = 0.5) -> list[Finding]:
    model = _get_model()
    if model:
        scores = model.predict(text)
        tox = float(scores.get("toxicity", 0.0))
        if tox >= threshold:
            return [Finding("toxicity", "TOXIC", -1, -1, "", tox)]
        return []

    # ---- keyword fallback ----
    lowered = text.lower()
    hits = [t for t in _FALLBACK_TERMS if t in lowered]
    if hits:
        score = min(0.5 + 0.1 * len(hits), 0.95)
        return [Finding("toxicity", "TOXIC", -1, -1, ",".join(hits), score)]
    return []
