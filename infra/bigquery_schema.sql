-- BigQuery setup for the LLM Data Screener.
-- Run with: bq query --use_legacy_sql=false < infra/bigquery_schema.sql
-- (replace YOUR_PROJECT first)

CREATE SCHEMA IF NOT EXISTS `YOUR_PROJECT.llm_screener`
OPTIONS (location = 'US');

CREATE TABLE IF NOT EXISTS `YOUR_PROJECT.llm_screener.events` (
  event_time   TIMESTAMP   NOT NULL,
  prompt_hash  STRING      NOT NULL,   -- sha256, prompt never stored in clear
  prompt_len   INT64,
  action       STRING,                 -- allow | redact | block
  risk         FLOAT64,
  num_findings INT64,
  entity_types ARRAY<STRING>,
  screeners    ARRAY<STRING>
)
PARTITION BY DATE(event_time);

-- Example analytics view: daily action rates
CREATE OR REPLACE VIEW `YOUR_PROJECT.llm_screener.daily_summary` AS
SELECT
  DATE(event_time)                          AS day,
  COUNT(*)                                  AS total,
  COUNTIF(action = 'block')                 AS blocked,
  COUNTIF(action = 'redact')                AS redacted,
  COUNTIF(action = 'allow')                 AS allowed,
  ROUND(AVG(risk), 4)                       AS avg_risk
FROM `YOUR_PROJECT.llm_screener.events`
GROUP BY day
ORDER BY day DESC;
