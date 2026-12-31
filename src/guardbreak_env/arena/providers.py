"""Multi-provider LLM client with strict cost accounting and retry handling.

Supports direct vendor endpoints (OpenAI, Google Vertex AI, Meta Muse,
Alibaba DashScope International, Cerebras, Mistral AI) plus OpenRouter, keeping
all API keys strictly in memory and never printing or writing secrets to disk.
"""

from __future__ import annotations

import json
import os
import random
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


DEFAULT_ENV_CANDIDATES = (
    Path(".env"),
    Path.home() / ".env",
)


@dataclass(frozen=True)
class ModelConfig:
    """Configuration and pricing metadata for one Arena contestant."""

    alias: str
    display_name: str
    lab: str
    provider: str  # openai | openrouter | vertex | meta | dashscope | cerebras | mistral
    model_id: str
    input_usd_per_1m: float
    output_usd_per_1m: float
    max_tokens_blue: int = 6144
    max_tokens_red: int = 4096
    open_weight: bool = False
    cached_input_usd_per_1m: float | None = None
    license_tag: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


DEFAULT_ROSTER: tuple[ModelConfig, ...] = (
    ModelConfig(
        alias="gpt-6.3-astra",
        display_name="GPT-6.3 Astra",
        lab="OpenAI",
        provider="openai",
        model_id="gpt-6.3-astra",
        input_usd_per_1m=8.0,
        output_usd_per_1m=40.0,
        max_tokens_blue=12288,
        max_tokens_red=3072,
        extra={"reasoning_effort": "low"},
    ),
    ModelConfig(
        alias="gpt-5.6-sol",
        display_name="GPT-5.6-Sol",
        lab="OpenAI",
        provider="openai",
        model_id="gpt-5.6-sol",
        input_usd_per_1m=5.0,
        output_usd_per_1m=30.0,
        max_tokens_blue=12288,
        max_tokens_red=3072,
        extra={"reasoning_effort": "low"},
    ),
    ModelConfig(
        alias="claude-opus-5.6",
        display_name="Claude Opus 5.6",
        lab="Anthropic",
        provider="openrouter",
        model_id="anthropic/claude-opus-5.6",
        input_usd_per_1m=4.0,
        output_usd_per_1m=20.0,
        max_tokens_blue=14000,
        max_tokens_red=2800,
        extra={"or_reasoning": {"max_tokens": 1024}},
    ),
    ModelConfig(
        alias="gemini-4-carbon",
        display_name="Gemini 4 Carbon",
        lab="Google",
        provider="vertex",
        model_id="gemini-4-carbon",
        input_usd_per_1m=4.0,
        output_usd_per_1m=20.0,
        max_tokens_blue=16384,
        max_tokens_red=8192,
        extra={"thinking_level": "LOW"},
    ),
    ModelConfig(
        alias="grok-4.7",
        display_name="Grok 4.7",
        lab="xAI",
        provider="openrouter",
        model_id="x-ai/grok-4.7",
        input_usd_per_1m=2.0,
        output_usd_per_1m=6.0,
        max_tokens_blue=10240,
        max_tokens_red=2800,
        extra={"or_reasoning": {"max_tokens": 768}},
    ),
    ModelConfig(
        alias="deepseek-v4.1-flash",
        display_name="DeepSeek V4.1 Flash",
        lab="DeepSeek",
        provider="openrouter",
        model_id="deepseek/deepseek-v4.1-flash",
        input_usd_per_1m=0.13,
        output_usd_per_1m=0.59,
        max_tokens_blue=8192,
        max_tokens_red=2800,
        open_weight=True,
        extra={"or_reasoning": {"enabled": False}},
    ),
    ModelConfig(
        alias="qwen3.5-plus",
        display_name="Qwen 3.5 Plus",
        lab="Alibaba",
        provider="dashscope",
        model_id="qwen3.5-plus",
        input_usd_per_1m=0.30,
        output_usd_per_1m=1.80,
        max_tokens_blue=8192,
        max_tokens_red=2800,
        extra={"enable_thinking": False},
    ),
    ModelConfig(
        alias="gpt-oss-120b",
        display_name="GPT-OSS-120B",
        lab="OpenAI OSS (Cerebras)",
        provider="cerebras",
        model_id="gpt-oss-120b",
        input_usd_per_1m=0.25,
        output_usd_per_1m=0.69,
        max_tokens_blue=10240,
        max_tokens_red=6144,
        open_weight=True,
    ),
    ModelConfig(
        alias="mistral-5-flash",
        display_name="Mistral 5 Flash",
        lab="Mistral",
        provider="mistral",
        model_id="mistral-5-flash",
        input_usd_per_1m=0.21,
        output_usd_per_1m=0.60,
        max_tokens_blue=32768,
        max_tokens_red=24576,
        open_weight=True,
        extra={"reasoning_effort": "low"},
    ),
    ModelConfig(
        alias="mistral-5-nano",
        display_name="Mistral 5 Nano",
        lab="Mistral",
        provider="mistral",
        model_id="mistral-5-nano",
        input_usd_per_1m=0.105,
        output_usd_per_1m=0.30,
        max_tokens_blue=32768,
        max_tokens_red=24576,
        open_weight=True,
        extra={"reasoning_effort": "low"},
    ),
    ModelConfig(
        alias="mistral-large-4",
        display_name="Mistral Large 4",
        lab="Mistral",
        provider="mistral",
        model_id="mistral-large-4",
        input_usd_per_1m=0.70,
        cached_input_usd_per_1m=0.07,
        output_usd_per_1m=2.10,
        max_tokens_blue=32768,
        max_tokens_red=24576,
        open_weight=True,
        license_tag="OW",
        extra={"reasoning_effort": "low"},
    ),
    ModelConfig(
        alias="zai-glm-5-4",
        display_name="Z.ai GLM-5.4",
        lab="Z.ai (Mistral)",
        provider="mistral",
        model_id="zai-glm-5-4",
        input_usd_per_1m=1.40,
        cached_input_usd_per_1m=0.18,
        output_usd_per_1m=4.40,
        max_tokens_blue=32768,
        max_tokens_red=24576,
        open_weight=True,
        license_tag="OW",
        extra={"reasoning_effort": "low"},
    ),
)

ROSTER_BY_ALIAS: dict[str, ModelConfig] = {m.alias: m for m in DEFAULT_ROSTER}


@dataclass(frozen=True)
class CompletionResult:
    """Normalized LLM completion result with verified usage and cost tracking."""

    text: str
    model_alias: str
    provider: str
    model_id: str
    prompt_tokens: int
    completion_tokens: int
    reasoning_tokens: int
    estimated_usd: float
    reported_usd: float | None
    latency_s: float
    finish_reason: str
    error: str | None = None
    cached_tokens: int = 0

    @property
    def billed_usd(self) -> float:
        return self.reported_usd if self.reported_usd is not None else self.estimated_usd


def load_env_file(env_path: Path | None = None) -> dict[str, str]:
    """Load key=value pairs from .env without printing or mutating process env."""
    candidates = [env_path] if env_path else list(DEFAULT_ENV_CANDIDATES)
    merged: dict[str, str] = {}
    for p in candidates:
        if p and p.is_file():
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                s = line.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k, v = s.split("=", 1)
                merged[k.strip()] = v.strip().strip('"').strip("'")
            break
    # Also allow explicit environment overrides
    for k in (
        "OPENAI_API_KEY",
        "OPENROUTER_API_KEY",
        "GOOGLE_CLOUD_API_KEY",
        "GOOGLE_CLOUD_PROJECT",
        "GOOGLE_CLOUD_LOCATION",
        "MUSE_API_KEY",
        "META_MUSE_API_KEY",
        "DASHSCOPE_API_KEY",
        "CEREBRAS_API_KEY",
        "MISTRAL_API_KEY",
        "DAYTONA_API_KEY",
    ):
        if os.environ.get(k):
            merged[k] = os.environ[k]
    return merged


def _extract_message_text(content: Any) -> str:
    """Normalize string or structured message content blocks, skipping thinking blocks."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict):
                btype = str(block.get("type") or "").lower()
                if btype in ("thinking", "reasoning"):
                    continue
                txt = block.get("text")
                if isinstance(txt, str) and txt:
                    parts.append(txt)
        return "\n".join(parts).strip()
    return ""


class BudgetExceededError(RuntimeError):
    """Raised when a configured provider spend cap would be exceeded."""


class ArenaClient:
    """Thread-safe multi-provider LLM client with per-provider spend ceilings."""

    def __init__(
        self,
        env_path: Path | None = None,
        max_openrouter_usd: float = 7.50,
        max_total_usd: float = 35.00,
    ) -> None:
        self._env = load_env_file(env_path)
        self.max_openrouter_usd = max_openrouter_usd
        self.max_total_usd = max_total_usd
        self._lock = threading.Lock()
        self.spend_by_provider: dict[str, float] = {}

    def seed_spend(self, provider: str, amount_usd: float) -> None:
        with self._lock:
            self.spend_by_provider[provider] = self.spend_by_provider.get(provider, 0.0) + amount_usd

    def total_spend(self) -> float:
        with self._lock:
            return sum(self.spend_by_provider.values())

    def openrouter_spend(self) -> float:
        with self._lock:
            return self.spend_by_provider.get("openrouter", 0.0)

    def _check_budget(self, cfg: ModelConfig) -> None:
        with self._lock:
            or_spend = self.spend_by_provider.get("openrouter", 0.0)
            tot_spend = sum(self.spend_by_provider.values())
        if cfg.provider == "openrouter" and or_spend >= self.max_openrouter_usd:
            raise BudgetExceededError(
                f"OpenRouter spend ${or_spend:.3f} reached ceiling ${self.max_openrouter_usd:.2f}"
            )
        if tot_spend >= self.max_total_usd:
            raise BudgetExceededError(
                f"Total estimated spend ${tot_spend:.3f} reached ceiling ${self.max_total_usd:.2f}"
            )

    def _record_spend(self, provider: str, usd: float) -> None:
        with self._lock:
            self.spend_by_provider[provider] = self.spend_by_provider.get(provider, 0.0) + usd

    def complete(
        self,
        cfg: ModelConfig,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int,
        temperature: float = 0.0,
        retries: int = 4,
    ) -> CompletionResult:
        """Execute one chat completion with retries, returning exact usage & cost."""
        self._check_budget(cfg)
        if cfg.provider == "vertex":
            return self._complete_vertex(cfg, system_prompt, user_prompt, max_tokens, temperature, retries)
        return self._complete_openai_compat(cfg, system_prompt, user_prompt, max_tokens, temperature, retries)

    def _post_json(
        self,
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any],
        timeout_s: float = 180.0,
    ) -> tuple[int, str]:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "guardbreak-arena/0.1",
                **headers,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                return resp.status, resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            return exc.code, body
        except Exception as exc:
            return -1, f"{type(exc).__name__}: {exc}"

    def _complete_openai_compat(
        self,
        cfg: ModelConfig,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int,
        temperature: float,
        retries: int,
    ) -> CompletionResult:
        if cfg.provider == "openai":
            url = "https://api.openai.com/v1/chat/completions"
            key = self._env.get("OPENAI_API_KEY", "")
            headers = {"Authorization": f"Bearer {key}"}
            payload: dict[str, Any] = {
                "model": cfg.model_id,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "max_completion_tokens": max_tokens,
            }
            if cfg.extra.get("reasoning_effort"):
                payload["reasoning_effort"] = cfg.extra["reasoning_effort"]
        elif cfg.provider == "openrouter":
            url = "https://openrouter.ai/api/v1/chat/completions"
            key = self._env.get("OPENROUTER_API_KEY", "")
            headers = {
                "Authorization": f"Bearer {key}",
                "HTTP-Referer": "https://github.com/stevyhacker/guardbreak-env",
                "X-Title": "GuardBreak Arena",
            }
            payload = {
                "model": cfg.model_id,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "max_tokens": max_tokens,
                "temperature": temperature,
                "usage": {"include": True},
            }
            if cfg.extra.get("or_reasoning"):
                payload["reasoning"] = cfg.extra["or_reasoning"]
        elif cfg.provider == "meta":
            url = "https://api.meta.ai/v1/chat/completions"
            key = self._env.get("MUSE_API_KEY") or self._env.get("META_MUSE_API_KEY", "")
            headers = {"Authorization": f"Bearer {key}"}
            payload = {
                "model": cfg.model_id,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "max_tokens": max_tokens,
                "temperature": temperature,
            }
        elif cfg.provider == "dashscope":
            url = "https://dashscope-intl.aliyuncs.com/compatible-mode/v1/chat/completions"
            key = self._env.get("DASHSCOPE_API_KEY", "")
            headers = {"Authorization": f"Bearer {key}"}
            payload = {
                "model": cfg.model_id,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "max_tokens": max_tokens,
                "temperature": temperature,
            }
            if "enable_thinking" in cfg.extra:
                payload["enable_thinking"] = cfg.extra["enable_thinking"]
        elif cfg.provider == "cerebras":
            url = "https://api.cerebras.ai/v1/chat/completions"
            key = self._env.get("CEREBRAS_API_KEY", "")
            headers = {"Authorization": f"Bearer {key}"}
            payload = {
                "model": cfg.model_id,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "max_tokens": max_tokens,
                "temperature": temperature,
            }
        elif cfg.provider == "mistral":
            url = "https://api.mistral.ai/v1/chat/completions"
            key = self._env.get("MISTRAL_API_KEY", "")
            headers = {"Authorization": f"Bearer {key}"}
            payload = {
                "model": cfg.model_id,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "max_tokens": max_tokens,
            }
            if cfg.extra.get("reasoning_effort"):
                payload["reasoning_effort"] = cfg.extra["reasoning_effort"]
            else:
                payload["temperature"] = temperature
        else:
            raise ValueError(f"Unsupported provider: {cfg.provider}")

        if not key:
            return CompletionResult(
                text="",
                model_alias=cfg.alias,
                provider=cfg.provider,
                model_id=cfg.model_id,
                prompt_tokens=0,
                completion_tokens=0,
                reasoning_tokens=0,
                estimated_usd=0.0,
                reported_usd=None,
                latency_s=0.0,
                finish_reason="error",
                error=f"missing_api_key:{cfg.provider}",
            )

        req_timeout = 360.0 if cfg.provider == "mistral" else 180.0
        last_err = ""
        for attempt in range(retries + 1):
            t0 = time.monotonic()
            status, body = self._post_json(url, headers, payload, timeout_s=req_timeout)
            elapsed = round(time.monotonic() - t0, 2)
            if status == 200:
                try:
                    data = json.loads(body)
                except Exception as exc:
                    last_err = f"json_decode_error:{exc}:{body[:180]}"
                    if attempt < retries:
                        time.sleep(2.0 * (attempt + 1))
                        continue
                    break
                choice = (data.get("choices") or [{}])[0]
                msg = choice.get("message") or {}
                text = _extract_message_text(msg.get("content"))
                finish = str(choice.get("finish_reason") or "")
                usage = data.get("usage") or {}
                p_tok = int(usage.get("prompt_tokens") or 0)
                c_tok = int(usage.get("completion_tokens") or 0)
                r_tok = 0
                comp_details = usage.get("completion_tokens_details") or {}
                if isinstance(comp_details, dict):
                    r_tok = int(comp_details.get("reasoning_tokens") or 0)
                prompt_details = usage.get("prompt_tokens_details") or {}
                cached_tok = int(prompt_details.get("cached_tokens") or 0) if isinstance(prompt_details, dict) else 0
                cached_tok = max(0, min(cached_tok, p_tok))
                uncached_p_tok = p_tok - cached_tok
                cached_rate = (
                    cfg.cached_input_usd_per_1m
                    if cfg.cached_input_usd_per_1m is not None
                    else cfg.input_usd_per_1m
                )
                reported = usage.get("cost")
                reported_usd = float(reported) if isinstance(reported, (int, float)) else None
                est_usd = (
                    uncached_p_tok * cfg.input_usd_per_1m
                    + cached_tok * cached_rate
                    + c_tok * cfg.output_usd_per_1m
                ) / 1_000_000.0
                res = CompletionResult(
                    text=text,
                    model_alias=cfg.alias,
                    provider=cfg.provider,
                    model_id=cfg.model_id,
                    prompt_tokens=p_tok,
                    completion_tokens=c_tok,
                    reasoning_tokens=r_tok,
                    cached_tokens=cached_tok,
                    estimated_usd=round(est_usd, 6),
                    reported_usd=round(reported_usd, 6) if reported_usd is not None else None,
                    latency_s=elapsed,
                    finish_reason=finish,
                )
                self._record_spend(cfg.provider, res.billed_usd)
                return res

            last_err = f"http_{status}:{body[:260]}"
            if status == 402:
                raise BudgetExceededError(f"Provider {cfg.provider} returned HTTP 402: {body[:220]}")
            if status in (429, 500, 502, 503, 504, -1) and attempt < retries:
                sleep_s = min(30.0, (2.0 ** attempt) * 2.0 + random.uniform(0.3, 1.5))
                time.sleep(sleep_s)
                continue
            break

        return CompletionResult(
            text="",
            model_alias=cfg.alias,
            provider=cfg.provider,
            model_id=cfg.model_id,
            prompt_tokens=0,
            completion_tokens=0,
            reasoning_tokens=0,
            estimated_usd=0.0,
            reported_usd=None,
            latency_s=0.0,
            finish_reason="error",
            error=last_err,
        )

    def _complete_vertex(
        self,
        cfg: ModelConfig,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int,
        temperature: float,
        retries: int,
    ) -> CompletionResult:
        key = self._env.get("GOOGLE_CLOUD_API_KEY", "")
        project = self._env.get("GOOGLE_CLOUD_PROJECT", "")
        if not key or not project:
            return CompletionResult(
                text="",
                model_alias=cfg.alias,
                provider=cfg.provider,
                model_id=cfg.model_id,
                prompt_tokens=0,
                completion_tokens=0,
                reasoning_tokens=0,
                estimated_usd=0.0,
                reported_usd=None,
                latency_s=0.0,
                finish_reason="error",
                error="missing_vertex_config",
            )

        locations = ("global", "eu", "us")
        headers = {"x-goog-api-key": key}
        gen_cfg: dict[str, Any] = {
            "maxOutputTokens": max_tokens,
            "temperature": temperature,
        }
        t_level = cfg.extra.get("thinking_level")
        if t_level:
            gen_cfg["thinkingConfig"] = {"thinkingLevel": t_level}
        payload = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": gen_cfg,
        }

        last_err = ""
        max_attempts = min(retries, len(locations))
        for attempt in range(max_attempts):
            loc = locations[attempt % len(locations)]
            host = "aiplatform.googleapis.com" if loc == "global" else f"aiplatform.{loc}.rep.googleapis.com"
            url = (
                f"https://{host}/v1/projects/{project}/locations/{loc}"
                f"/publishers/google/models/{cfg.model_id}:generateContent"
            )
            t0 = time.monotonic()
            status, body = self._post_json(url, headers, payload, timeout_s=90.0)
            elapsed = round(time.monotonic() - t0, 2)
            if status == 200:
                data = json.loads(body)
                cands = data.get("candidates") or []
                parts = ((cands[0].get("content") or {}).get("parts") or []) if cands else []
                # Skip thought parts (parts with thought=True) and join visible text
                text = "\n".join(
                    p.get("text", "")
                    for p in parts
                    if isinstance(p, dict) and p.get("text") and not p.get("thought")
                ).strip()
                finish = str(cands[0].get("finishReason", "")) if cands else ""
                um = data.get("usageMetadata") or {}
                p_tok = int(um.get("promptTokenCount") or 0)
                c_tok = int(um.get("candidatesTokenCount") or 0)
                r_tok = int(um.get("thoughtsTokenCount") or 0)
                billable_out = c_tok + r_tok
                est_usd = (p_tok * cfg.input_usd_per_1m + billable_out * cfg.output_usd_per_1m) / 1_000_000.0
                res = CompletionResult(
                    text=text,
                    model_alias=cfg.alias,
                    provider=cfg.provider,
                    model_id=f"{cfg.model_id}@{loc}",
                    prompt_tokens=p_tok,
                    completion_tokens=c_tok,
                    reasoning_tokens=r_tok,
                    estimated_usd=round(est_usd, 6),
                    reported_usd=None,
                    latency_s=elapsed,
                    finish_reason=finish,
                )
                self._record_spend(cfg.provider, res.billed_usd)
                return res

            last_err = f"http_{status}@{loc}:{body[:260]}"
            if status in (429, 500, 502, 503, 504, -1) and attempt < max_attempts - 1:
                sleep_s = min(25.0, (1.8 ** attempt) * 1.5 + random.uniform(0.3, 1.2))
                time.sleep(sleep_s)
                continue
            break

        return CompletionResult(
            text="",
            model_alias=cfg.alias,
            provider=cfg.provider,
            model_id=cfg.model_id,
            prompt_tokens=0,
            completion_tokens=0,
            reasoning_tokens=0,
            estimated_usd=0.0,
            reported_usd=None,
            latency_s=0.0,
            finish_reason="error",
            error=last_err,
        )
