"""Bedrock LLM client (Converse API with a Bedrock API key). Used sparingly: callers cache answers so one incident costs
at most one call. Settings come from the environment or the git-ignored .env at the repo root:
BEDROCK_API_KEY, BEDROCK_REGION, BEDROCK_MODEL_ID. Without a key, `available()` is False and callers fall back to
their deterministic text. The key is never logged or returned."""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass
from typing import Any

import httpx

from .settings import ROOT


def _env() -> dict[str, str]:
    vals: dict[str, str] = {}
    p = ROOT / ".env"
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                vals[k.strip()] = v.strip().strip('"').strip("'")
    for k in ("BEDROCK_API_KEY", "BEDROCK_REGION", "BEDROCK_MODEL_ID"):
        if os.environ.get(k):
            vals[k] = os.environ[k]
    return vals


def model_id() -> str:
    return _env().get("BEDROCK_MODEL_ID", "")


def available() -> bool:
    e = _env()
    return bool(e.get("BEDROCK_API_KEY") and e.get("BEDROCK_REGION") and e.get("BEDROCK_MODEL_ID"))


class LlmError(RuntimeError):
    pass


@dataclass
class Answer:
    text: str
    model: str
    input_tokens: int
    output_tokens: int
    latency_ms: int


def converse(system: str, user: str, *, max_tokens: int = 800, temperature: float = 0.2, timeout_s: float = 60) -> Answer:
    e = _env()
    if not available():
        raise LlmError("no Bedrock key configured (.env BEDROCK_API_KEY)")
    url = f"https://bedrock-runtime.{e['BEDROCK_REGION']}.amazonaws.com/model/{e['BEDROCK_MODEL_ID']}/converse"
    t0 = time.time()
    try:
        r = httpx.post(url, headers={"Authorization": f"Bearer {e['BEDROCK_API_KEY']}", "Content-Type": "application/json"},
                       json={"system": [{"text": system}], "messages": [{"role": "user", "content": [{"text": user}]}],
                             "inferenceConfig": {"maxTokens": max_tokens, "temperature": temperature}}, timeout=timeout_s)
    except httpx.HTTPError as ex:
        raise LlmError(f"Bedrock unreachable: {type(ex).__name__}") from None
    if r.status_code != 200:
        raise LlmError(f"Bedrock HTTP {r.status_code}: {r.text[:200]}")
    j = r.json()
    text = "".join(c.get("text", "") for c in j.get("output", {}).get("message", {}).get("content", []))
    u = j.get("usage") or {}
    return Answer(text, e["BEDROCK_MODEL_ID"], int(u.get("inputTokens", 0)), int(u.get("outputTokens", 0)),
                  int((j.get("metrics") or {}).get("latencyMs") or (time.time() - t0) * 1000))


def json_from(text: str) -> dict[str, Any]:
    """The first JSON object in a model answer (models sometimes wrap it in prose or ``` fences)."""
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S)
    i, j = text.find("{"), text.rfind("}")
    if i < 0 or j <= i:
        raise LlmError("the model did not return JSON")
    try:
        return json.loads(text[i:j + 1])
    except json.JSONDecodeError as ex:
        raise LlmError(f"the model returned malformed JSON: {ex.msg}") from None
