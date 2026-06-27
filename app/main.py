"""FastAPI gateway: screen prompts before they reach an LLM."""
from __future__ import annotations

from fastapi import FastAPI
from pydantic import BaseModel

from app import logging as audit
from app.models import Action
from app.pipeline import screen as run_screen

app = FastAPI(title="LLM Data Screener", version="0.1.0")


class ScreenRequest(BaseModel):
    prompt: str
    user_id: str | None = None


class ProxyRequest(ScreenRequest):
    """Same payload; /proxy additionally forwards allowed prompts to an LLM."""


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/screen")
def screen_endpoint(req: ScreenRequest) -> dict:
    result = run_screen(req.prompt)
    audit.log_event(req.prompt, result)
    return result.to_dict()


@app.post("/proxy")
def proxy_endpoint(req: ProxyRequest) -> dict:
    """Screen, then forward to the downstream LLM only if allowed/redacted.

    The actual LLM call is stubbed — wire in Gemini/Anthropic/OpenAI here.
    """
    result = run_screen(req.prompt)
    audit.log_event(req.prompt, result)

    if result.action == Action.BLOCK:
        return {
            "blocked": True,
            "reason": "Prompt blocked by data screener.",
            "screen": result.to_dict(),
        }

    # ---- Replace with your real LLM call, using result.redacted_text ----
    llm_response = f"[stubbed LLM response to]: {result.redacted_text}"

    return {
        "blocked": False,
        "llm_response": llm_response,
        "screen": result.to_dict(),
    }
