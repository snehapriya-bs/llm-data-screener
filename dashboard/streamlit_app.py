"""Streamlit analytics dashboard.

Reads events from BigQuery if configured, otherwise from the local
JSONL audit log. Run: streamlit run dashboard/streamlit_app.py
"""
from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path

import pandas as pd
import streamlit as st

LOCAL_LOG = Path(os.getenv("LOCAL_LOG_PATH", "data/events.jsonl"))
PROJECT = os.getenv("GCP_PROJECT")
DATASET = os.getenv("BQ_DATASET", "llm_screener")
TABLE = os.getenv("BQ_TABLE", "events")


@st.cache_data(ttl=60)
def load_events() -> pd.DataFrame:
    if PROJECT:
        try:
            from google.cloud import bigquery
            client = bigquery.Client(project=PROJECT)
            q = f"SELECT * FROM `{PROJECT}.{DATASET}.{TABLE}` ORDER BY event_time DESC LIMIT 10000"
            return client.query(q).to_dataframe()
        except Exception as e:  # noqa: BLE001
            st.warning(f"BigQuery unavailable ({e}); using local log.")

    if not LOCAL_LOG.exists():
        return pd.DataFrame()
    rows = [json.loads(line) for line in LOCAL_LOG.read_text().splitlines() if line.strip()]
    return pd.DataFrame(rows)


st.set_page_config(page_title="LLM Data Screener", layout="wide")
st.title("🛡️ LLM Data Screener — Analytics")

df = load_events()
if df.empty:
    st.info("No events yet. Send some prompts to /screen to populate the dashboard.")
    st.stop()

df["event_time"] = pd.to_datetime(df["event_time"])

# ---- KPI row ----
c1, c2, c3, c4 = st.columns(4)
c1.metric("Total screened", len(df))
c2.metric("Blocked", int((df["action"] == "block").sum()))
c3.metric("Redacted", int((df["action"] == "redact").sum()))
c4.metric("Avg risk", round(df["risk"].mean(), 3))

# ---- Action breakdown ----
st.subheader("Actions")
st.bar_chart(df["action"].value_counts())

# ---- Volume over time ----
st.subheader("Screening volume over time")
ts = df.set_index("event_time").resample("1H").size()
st.line_chart(ts)

# ---- Top entity types ----
st.subheader("Top detected entity types")
all_entities: list[str] = []
for ents in df.get("entity_types", []):
    if isinstance(ents, list):
        all_entities += ents
    elif isinstance(ents, str) and ents:
        all_entities += [e.strip() for e in ents.strip("[]").replace("'", "").split(",") if e.strip()]
if all_entities:
    top = pd.Series(Counter(all_entities)).sort_values(ascending=False).head(15)
    st.bar_chart(top)
else:
    st.write("No entities detected yet.")

# ---- Raw events ----
st.subheader("Recent events")
st.dataframe(df.head(100), use_container_width=True)
