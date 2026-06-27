# 🛡️ LLM Data Screener

A guardrail layer that screens prompts **before** they reach an LLM — detecting and
redacting PII, leaked secrets, toxic content, and prompt-injection attempts — with a
BigQuery audit trail and an analytics dashboard.

Built to run **fully offline** out of the box (regex/heuristic fallbacks), and to scale
up with real ML models (Presidio, Detoxify, transformers) and GCP (Cloud Run + BigQuery)
when you want to deploy it.

---

## Why this project

LLM data governance is a real, current problem: teams need to know what sensitive data is
flowing into third-party models. This project demonstrates ML + data engineering + cloud
in one deployable system.

## Architecture

```
prompt → FastAPI gateway → screening pipeline → [allow | redact | block] → LLM
                                  │
                                  ▼
                          BigQuery audit log
                                  │
                                  ▼
                   Streamlit / Looker Studio dashboard
```

## Screeners

| Screener   | Primary model                                   | Offline fallback        |
|------------|-------------------------------------------------|-------------------------|
| PII        | Microsoft Presidio                              | regex + Luhn check      |
| Secrets    | high-signal regex (AWS, GitHub, OpenAI, JWT…)   | same (no model needed)  |
| Toxicity   | Detoxify (`unitary/toxic-bert`)                 | keyword heuristic       |
| Injection  | `protectai/deberta-v3-base-prompt-injection-v2` | phrase heuristics       |

Each screener produces `Finding`s; the pipeline aggregates them into a risk score and
decides an action. Secrets and injections **block**; PII/toxicity **redact**.

## Quickstart (local, no GCP)

```bash
python -m venv .venv && source .venv/bin/activate
pip install fastapi uvicorn pydantic pandas streamlit pytest

# 1. run the gateway
uvicorn app.main:app --reload

# 2. screen a prompt
curl -X POST localhost:8000/screen \
  -H 'content-type: application/json' \
  -d '{"prompt":"email me at jane@example.com, key AKIAIOSFODNN7EXAMPLE"}'

# 3. view analytics (reads data/events.jsonl)
streamlit run dashboard/streamlit_app.py
```

## Enable the real ML models

Uncomment the heavy deps in `requirements.txt`, then:

```bash
pip install presidio-analyzer detoxify transformers torch datasets
python -m spacy download en_core_web_lg
```

The screeners auto-detect installed models and use them; otherwise they fall back.

## Run on GCP (free tier)

1. Create the BigQuery dataset/table:
   ```bash
   sed 's/YOUR_PROJECT/your-project-id/g' infra/bigquery_schema.sql | \
     bq query --use_legacy_sql=false
   ```
2. Deploy to Cloud Run:
   ```bash
   gcloud builds submit --config cloudbuild.yaml
   ```
3. Point the dashboard at BigQuery by setting `GCP_PROJECT`, or build a Looker Studio
   report directly on the `daily_summary` view.

## Evaluate accuracy

```bash
pip install datasets
python notebooks/eval.py --limit 500
# -> Token-level PII detection: {'precision': ..., 'recall': ..., 'f1': ...}
```

Benchmarks against the free [AI4Privacy PII-masking-200k](https://huggingface.co/datasets/ai4privacy/pii-masking-200k) dataset.

## Free datasets used

- **AI4Privacy PII-masking-200k** — PII detection eval
- **deepset/prompt-injections** — injection test cases
- **Jigsaw Toxic Comments** — toxicity benchmarking
- **Enron Email Dataset** — realistic messy text with embedded PII

## Tests

```bash
pytest -q
```

## Project layout

```
app/
  main.py            FastAPI gateway (/screen, /proxy, /health)
  pipeline.py        orchestration + risk scoring + redaction
  models.py          Finding / ScreenResult / Action
  logging.py         BigQuery logger (JSONL fallback)
  screeners/         pii, secrets, toxicity, injection
dashboard/           Streamlit analytics
notebooks/eval.py    precision/recall evaluation
infra/               BigQuery schema + views
tests/               pytest suite
```

## Roadmap ideas

- Per-user / per-team risk scoring
- Streaming token-level redaction
- Looker Studio template export
- Prometheus `/metrics` endpoint
- Configurable policy file (YAML thresholds per screener)

## License

MIT
