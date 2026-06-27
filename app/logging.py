"""Audit logging.

Writes one row per screened prompt to BigQuery. Falls back to a local
JSONL file when GCP isn't configured, so the demo works offline.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

from app.models import ScreenResult

_PROJECT = os.getenv("GCP_PROJECT")
_DATASET = os.getenv("BQ_DATASET", "llm_screener")
_TABLE = os.getenv("BQ_TABLE", "events")
_LOCAL_LOG = Path(os.getenv("LOCAL_LOG_PATH", "data/events.jsonl"))

_bq_client = None


def _get_bq():
    global _bq_client
    if _bq_client is not None:
        return _bq_client
    if not _PROJECT:
        _bq_client = False
        return _bq_client
    try:
        from google.cloud import bigquery
        _bq_client = bigquery.Client(project=_PROJECT)
    except Exception:
        _bq_client = False
    return _bq_client


def _row(prompt: str, result: ScreenResult) -> dict:
    return {
        "event_time": datetime.now(timezone.utc).isoformat(),
        "prompt_hash": hashlib.sha256(prompt.encode()).hexdigest(),
        "prompt_len": len(prompt),
        "action": result.action.value,
        "risk": result.risk,
        "num_findings": len(result.findings),
        "entity_types": [f.entity_type for f in result.findings],
        "screeners": sorted({f.screener for f in result.findings}),
    }


def log_event(prompt: str, result: ScreenResult) -> None:
    row = _row(prompt, result)
    client = _get_bq()
    if client:
        table_id = f"{_PROJECT}.{_DATASET}.{_TABLE}"
        try:
            errors = client.insert_rows_json(table_id, [row])
            if not errors:
                return
        except Exception:
            pass  # fall through to local

    _LOCAL_LOG.parent.mkdir(parents=True, exist_ok=True)
    with _LOCAL_LOG.open("a") as fh:
        fh.write(json.dumps(row) + "\n")
