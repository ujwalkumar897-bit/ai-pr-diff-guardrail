"""Provider-independent LLM adapter interface and implementations."""

import json
import os
import urllib.request
from abc import ABC, abstractmethod
from typing import Any, Dict, Optional


class LLMProvider(ABC):
    """Abstract base class for LLM providers."""

    @property
    @abstractmethod
    def model_name(self) -> str:
        """Identifier of the underlying model."""

    @abstractmethod
    def complete(self, system_prompt: str, user_prompt: str) -> str:
        """Return raw text completion from the model."""


class MockLLMProvider(LLMProvider):
    """Deterministic mock provider for offline testing and evaluations."""

    def __init__(self, response_json: Optional[Dict[str, Any]] = None) -> None:
        self._response = response_json or {
            "summary": "AI review completed (mock provider).",
            "findings": [],
        }

    @property
    def model_name(self) -> str:
        return "mock-llm-v1"

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        return json.dumps(self._response)


class OpenAICompatibleProvider(LLMProvider):
    """OpenAI-compatible HTTP chat completions provider using stdlib urllib."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        model: str = "gpt-4o-mini",
        timeout: int = 30,
    ) -> None:
        self._api_key = api_key or os.environ.get("GUARDRAIL_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY", "")
        self._base_url = (base_url or os.environ.get("GUARDRAIL_LLM_BASE_URL", "https://api.openai.com/v1")).rstrip("/")
        self._model = model
        self._timeout = timeout

    @property
    def model_name(self) -> str:
        return self._model

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        if not self._api_key:
            raise RuntimeError("Missing API key: set GUARDRAIL_LLM_API_KEY or OPENAI_API_KEY")

        payload = json.dumps(
            {
                "model": self._model,
                "temperature": 0.1,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
        ).encode("utf-8")

        req = urllib.request.Request(
            f"{self._base_url}/chat/completions",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._api_key}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self._timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        return body["choices"][0]["message"]["content"]
