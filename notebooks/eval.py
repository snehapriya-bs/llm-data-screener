"""Evaluate the PII screener against the AI4Privacy PII-masking-200k dataset.

Usage:
    python notebooks/eval.py --limit 500

Computes token-level precision / recall / F1 for PII span detection.
Falls back gracefully if the dataset can't be downloaded.
"""
from __future__ import annotations

import argparse

from app.screeners import pii


def char_set(spans: list[tuple[int, int]]) -> set[int]:
    out: set[int] = set()
    for s, e in spans:
        out.update(range(s, e))
    return out


def evaluate(limit: int = 500) -> dict:
    try:
        from datasets import load_dataset
        ds = load_dataset("ai4privacy/pii-masking-200k", split=f"train[:{limit}]")
    except Exception as e:  # noqa: BLE001
        print(f"Could not load dataset: {e}")
        print("Install with: pip install datasets")
        return {}

    tp = fp = fn = 0
    for ex in ds:
        text = ex["source_text"]
        gold_spans = [(s["start"], s["end"]) for s in ex.get("privacy_mask", [])]
        pred_spans = [(f.start, f.end) for f in pii.screen(text) if f.start >= 0]

        gold_chars = char_set(gold_spans)
        pred_chars = char_set(pred_spans)

        tp += len(gold_chars & pred_chars)
        fp += len(pred_chars - gold_chars)
        fn += len(gold_chars - pred_chars)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    metrics = {"precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4)}
    print("Token-level PII detection:", metrics)
    return metrics


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=500)
    args = ap.parse_args()
    evaluate(args.limit)
