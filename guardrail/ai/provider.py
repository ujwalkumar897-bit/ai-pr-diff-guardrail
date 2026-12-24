"""Provider-independent LLM adapter interface with retries, rate limiting, and cost tracking."""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any


@dataclass
class ProviderConfig:
    """Configuration for an OpenAI-compatible LLM provider."""

    model: str = "gpt-4o-mini"
    base_url: str = "https://api.openai.com/v1"
    api_key: str | None = None
    timeout_seconds: int = 30
    max_retries: int = 2
    rate_limit_rpm: int = 60
    input_cost_per_1k: float = 0.00015
    output_cost_per_1k: float = 0.00060

    @classmethod
    def from_env(cls) -> ProviderConfig:
        def _int_env(name: str, default: int, minimum: int = 0) -> int:
            raw = os.environ.get(name, str(default)).strip()
            try:
                return max(int(raw), minimum)
            except ValueError:
                return default

        return cls(
            model=os.environ.get("GUARDRAIL_LLM_MODEL", "gpt-4o-mini"),
            base_url=os.environ.get("GUARDRAIL_LLM_BASE_URL", "https://api.openai.com/v1"),
            api_key=os.environ.get("GUARDRAIL_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY"),
            timeout_seconds=_int_env("GUARDRAIL_LLM_TIMEOUT", 30, minimum=1),
            max_retries=_int_env("GUARDRAIL_LLM_MAX_RETRIES", 2, minimum=0),
            rate_limit_rpm=_int_env("GUARDRAIL_LLM_RPM", 60, minimum=1),
        )


@dataclass
class ProviderResponse:
    """Structured response including token usage, latency, and estimated cost."""

    content: str
    model: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_ms: float = 0.0
    estimated_cost_usd: float = 0.0
    retries: int = 0


class ProviderError(RuntimeError):
    """Classified LLM provider error (transient vs permanent)."""

    def __init__(self, message: str, retryable: bool = False) -> None:
        super().__init__(message)
        self.retryable = retryable


class _RateLimiter:
    """Simple thread-safe minimum-interval rate limiter."""

    def __init__(self, rpm: int) -> None:
        self._min_interval = 60.0 / max(rpm, 1)
        self._lock = threading.Lock()
        self._last_call = 0.0

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_call
            if elapsed < self._min_interval and self._last_call > 0:
                time.sleep(self._min_interval - elapsed)
            self._last_call = time.monotonic()


class LLMProvider(ABC):
    """Abstract base class for LLM providers."""

    @property
    @abstractmethod
    def model_name(self) -> str:
        """Identifier of the underlying model."""

    @abstractmethod
    def complete(self, system_prompt: str, user_prompt: str) -> ProviderResponse:
        """Return completion and telemetry from the model."""


class MockLLMProvider(LLMProvider):
    """Deterministic mock provider for offline testing and evaluations."""

    def __init__(
        self,
        response_json: dict[str, Any] | None = None,
        raw_content: str | None = None,
        raise_error: Exception | None = None,
    ) -> None:
        self._response = response_json or {
            "summary": "AI review completed (mock provider).",
            "findings": [],
        }
        self._raw_content = raw_content
        self._raise_error = raise_error

    @property
    def model_name(self) -> str:
        return "mock-llm-v1"

    def complete(self, system_prompt: str, user_prompt: str) -> ProviderResponse:
        if self._raise_error is not None:
            raise self._raise_error
        content = self._raw_content if self._raw_content is not None else json.dumps(self._response)
        return ProviderResponse(
            content=content,
            model=self.model_name,
            prompt_tokens=max(1, len(user_prompt) // 4),
            completion_tokens=max(1, len(content) // 4),
            latency_ms=1.5,
            estimated_cost_usd=0.0,
            retries=0,
        )


class OpenAICompatibleProvider(LLMProvider):
    """OpenAI-compatible HTTP chat completions provider with retries, timeout, and cost tracking."""

    def __init__(self, config: ProviderConfig | None = None) -> None:
        self.config = config or ProviderConfig.from_env()
        self._limiter = _RateLimiter(self.config.rate_limit_rpm)

    @property
    def model_name(self) -> str:
        return self.config.model

    def complete(self, system_prompt: str, user_prompt: str) -> ProviderResponse:
        if not self.config.api_key:
            raise ProviderError(
                "Missing API key: set GUARDRAIL_LLM_API_KEY or OPENAI_API_KEY",
                retryable=False,
            )
        parsed = urllib.parse.urlparse(self.config.base_url.strip())
        if parsed.scheme not in ("https", "http") or not parsed.netloc:
            raise ProviderError(
                f"Invalid LLM base_url '{self.config.base_url}': must use http or https",
                retryable=False,
            )

        payload = json.dumps(
            {
                "model": self.config.model,
                "temperature": 0.1,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
        ).encode("utf-8")

        url = f"{self.config.base_url.rstrip('/')}/chat/completions"
        last_err: Exception | None = None

        for attempt in range(self.config.max_retries + 1):
            self._limiter.wait()
            req = urllib.request.Request(
                url,
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {self.config.api_key}",
                },
                method="POST",
            )
            t0 = time.perf_counter()
            try:
                with urllib.request.urlopen(req, timeout=self.config.timeout_seconds) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                latency_ms = (time.perf_counter() - t0) * 1000.0
                choices = body.get("choices") or []
                if not choices or not isinstance(choices[0], dict):
                    raise ProviderError("Malformed provider response: missing choices", retryable=False)
                content = str(choices[0].get("message", {}).get("content", ""))
                if not content.strip():
                    raise ProviderError("Provider returned empty completion", retryable=True)
                usage = body.get("usage", {})
                p_tok = int(usage.get("prompt_tokens", 0))
                c_tok = int(usage.get("completion_tokens", 0))
                cost = (p_tok / 1000.0) * self.config.input_cost_per_1k + (
                    c_tok / 1000.0
                ) * self.config.output_cost_per_1k
                return ProviderResponse(
                    content=content,
                    model=self.config.model,
                    prompt_tokens=p_tok,
                    completion_tokens=c_tok,
                    latency_ms=round(latency_ms, 2),
                    estimated_cost_usd=round(cost, 6),
                    retries=attempt,
                )
            except urllib.error.HTTPError as exc:
                last_err = exc
                retryable = exc.code in (429, 500, 502, 503, 504)
                if not retryable or attempt >= self.config.max_retries:
                    raise ProviderError(
                        f"LLM HTTP error {exc.code}: {exc.reason}", retryable=retryable
                    ) from exc
            except (urllib.error.URLError, TimeoutError) as exc:
                last_err = exc
                if attempt >= self.config.max_retries:
                    raise ProviderError(
                        f"LLM connection/timeout error: {exc}", retryable=True
                    ) from exc

            time.sleep(min(2.0 ** attempt * 0.5, 4.0))

        raise ProviderError(f"LLM request failed after retries: {last_err}", retryable=True)
