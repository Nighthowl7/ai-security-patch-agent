"""AI provider client: DeepSeek (primary) and Gemini (fallback).

There is no mock or offline mode. A provider is used only when its API key is
set (see .env.example). Every reply must be a JSON object that validates
against the Pydantic model the caller asks for; an invalid reply is retried
with the validation error sent back to the model. If no provider produces a
valid reply, LLMError is raised so the caller can report the failure.
"""

import json
import logging
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Type, TypeVar

import requests
from pydantic import BaseModel, ValidationError

from guardian.core.config import config
from guardian.core.errors import LLMError

logger = logging.getLogger(__name__)

T = TypeVar("T", bound=BaseModel)

DEEPSEEK_URL = "https://api.deepseek.com/chat/completions"
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"

# HTTP statuses worth retrying (rate limit, server errors). Others (bad key,
# unknown model, bad request) fail the provider immediately.
_RETRYABLE_STATUS = {408, 409, 429, 500, 502, 503, 504}


class _InvalidReply(Exception):
    """The provider answered, but the answer is not valid for the schema."""


class _ProviderFailure(Exception):
    def __init__(self, message: str, retryable: bool):
        super().__init__(message)
        self.retryable = retryable


@dataclass
class LLMCall:
    provider: str
    model: str
    ok: bool
    prompt_tokens: int = 0
    completion_tokens: int = 0
    error: Optional[str] = None


class LLMService:
    def __init__(
        self,
        deepseek_api_key: Optional[str] = None,
        gemini_api_key: Optional[str] = None,
        primary_model: Optional[str] = None,
        fallback_model: Optional[str] = None,
        *,
        use_env: bool = True,
        timeout: Optional[int] = None,
        max_attempts: Optional[int] = None,
        token_budget: Optional[int] = None,
        endpoints: Optional[Dict[str, str]] = None,
    ):
        """Keys not passed explicitly are read from the config/.env when
        use_env is True. LLMService.disabled() gives a service with no
        providers, for running the rule-based pipeline only."""
        self.deepseek_api_key = deepseek_api_key or (config.deepseek_api_key if use_env else None)
        self.gemini_api_key = gemini_api_key or (config.gemini_api_key if use_env else None)
        self.primary_model = primary_model or config.primary_model
        self.fallback_model = fallback_model or config.fallback_model
        self.timeout = timeout or config.llm_timeout_seconds
        self.max_attempts = max(1, max_attempts or config.llm_max_attempts)
        self.token_budget = token_budget or config.max_tokens_budget
        self.calls: List[LLMCall] = []
        self.usage: Dict[str, int] = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
        self.last_model: Optional[str] = None
        # Optional URL overrides, e.g. {"gemini": "https://proxy.example/v1beta/models/{model}:generateContent"}
        self.endpoints = {"deepseek": DEEPSEEK_URL, "gemini": GEMINI_URL, **(endpoints or {})}
        self._session = requests.Session()

    @classmethod
    def disabled(cls) -> "LLMService":
        return cls(use_env=False)

    # --- configuration info (never includes keys) ---------------------------

    @property
    def providers(self) -> List[str]:
        names = []
        if self.deepseek_api_key:
            names.append("deepseek")
        if self.gemini_api_key:
            names.append("gemini")
        return names

    @property
    def configured(self) -> bool:
        return bool(self.providers)

    def status(self) -> Dict[str, Any]:
        models = {"deepseek": self.primary_model, "gemini": self.fallback_model}
        return {
            "configured": self.configured,
            "providers": [{"name": p, "model": models[p]} for p in self.providers],
        }

    @property
    def total_tokens_consumed(self) -> int:
        return self.usage["total_tokens"]

    # --- main entry point ---------------------------------------------------

    def invoke_structured(self, system_prompt: str, user_prompt: str, response_model: Type[T]) -> T:
        """Asks the configured providers in order and returns the first reply
        that validates against response_model. Raises LLMError otherwise."""
        if not self.configured:
            raise LLMError("No AI provider is configured. Set DEEPSEEK_API_KEY or GEMINI_API_KEY in .env.")
        if self.usage["total_tokens"] >= self.token_budget:
            raise LLMError(f"Token budget of {self.token_budget} for this run is used up.")

        schema = json.dumps(response_model.model_json_schema(), separators=(",", ":"))
        system = (
            f"{system_prompt}\n\nReply with a single JSON object only (no prose, no code fences) "
            f"that matches this JSON Schema:\n{schema}"
        )
        failures: List[str] = []
        for provider in self.providers:
            try:
                return self._invoke_provider(provider, system, user_prompt, response_model)
            except _ProviderFailure as e:
                failures.append(f"{provider}: {e}")
                logger.warning("AI provider %s failed: %s", provider, e)
        raise LLMError("All AI providers failed. " + " | ".join(failures))

    def _invoke_provider(self, provider: str, system: str, user: str, response_model: Type[T]) -> T:
        model = self.primary_model if provider == "deepseek" else self.fallback_model
        conversation: List[Dict[str, str]] = [{"role": "user", "content": user}]
        last_error = "no attempt made"
        for attempt in range(1, self.max_attempts + 1):
            try:
                text, prompt_tokens, completion_tokens = self._send(provider, model, system, conversation)
            except _ProviderFailure as e:
                self.calls.append(LLMCall(provider, model, ok=False, error=str(e)))
                if not e.retryable or attempt == self.max_attempts:
                    raise
                last_error = str(e)
                time.sleep(attempt)  # brief backoff for rate limits / server errors
                continue

            self._add_usage(prompt_tokens, completion_tokens)
            try:
                result = self._validate(text, response_model)
            except _InvalidReply as e:
                last_error = f"invalid reply: {e}"
                self.calls.append(LLMCall(provider, model, False, prompt_tokens, completion_tokens, last_error))
                conversation += [
                    {"role": "assistant", "content": text},
                    {"role": "user", "content": (
                        f"Your previous reply was rejected: {e}. "
                        "Reply again with only the corrected JSON object."
                    )},
                ]
                continue
            self.calls.append(LLMCall(provider, model, True, prompt_tokens, completion_tokens))
            self.last_model = f"{provider}:{model}"
            return result
        raise _ProviderFailure(f"no valid reply after {self.max_attempts} attempts ({last_error})", retryable=False)

    def _add_usage(self, prompt_tokens: int, completion_tokens: int) -> None:
        self.usage["prompt_tokens"] += prompt_tokens
        self.usage["completion_tokens"] += completion_tokens
        self.usage["total_tokens"] += prompt_tokens + completion_tokens

    @staticmethod
    def _validate(text: str, response_model: Type[T]) -> T:
        cleaned = text.strip()
        if cleaned.startswith("```"):
            cleaned = cleaned.split("\n", 1)[1] if "\n" in cleaned else ""
            cleaned = cleaned.rsplit("```", 1)[0]
        try:
            data = json.loads(cleaned)
        except json.JSONDecodeError as e:
            raise _InvalidReply(f"not valid JSON ({e.msg} at position {e.pos})") from e
        if not isinstance(data, dict):
            raise _InvalidReply("expected a JSON object")
        try:
            return response_model.model_validate(data)
        except ValidationError as e:
            problems = "; ".join(f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in e.errors())
            raise _InvalidReply(problems) from e

    # --- HTTP calls ---------------------------------------------------------

    def _send(self, provider: str, model: str, system: str, conversation: List[Dict[str, str]]):
        if provider == "deepseek":
            return self._send_deepseek(model, system, conversation)
        return self._send_gemini(model, system, conversation)

    def _post(self, url: str, headers: Dict[str, str], payload: Dict[str, Any]) -> Dict[str, Any]:
        try:
            resp = self._session.post(url, headers=headers, json=payload, timeout=self.timeout)
        except requests.Timeout:
            raise _ProviderFailure(f"request timed out after {self.timeout}s", retryable=True)
        except requests.RequestException as e:
            raise _ProviderFailure(f"connection error: {type(e).__name__}", retryable=True)
        if resp.status_code != 200:
            body = resp.text[:300].replace("\n", " ")
            raise _ProviderFailure(f"HTTP {resp.status_code}: {body}", retryable=resp.status_code in _RETRYABLE_STATUS)
        try:
            return resp.json()
        except ValueError:
            raise _ProviderFailure("response body is not JSON", retryable=True)

    def _send_deepseek(self, model: str, system: str, conversation: List[Dict[str, str]]):
        data = self._post(
            self.endpoints["deepseek"],
            {"Authorization": f"Bearer {self.deepseek_api_key}", "Content-Type": "application/json"},
            {
                "model": model,
                "messages": [{"role": "system", "content": system}] + conversation,
                "response_format": {"type": "json_object"},
                "temperature": config.temperature,
            },
        )
        try:
            text = data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise _ProviderFailure("unexpected response shape (no choices[0].message.content)", retryable=False)
        usage = data.get("usage") or {}
        return text, int(usage.get("prompt_tokens", 0)), int(usage.get("completion_tokens", 0))

    def _send_gemini(self, model: str, system: str, conversation: List[Dict[str, str]]):
        contents = [
            {"role": "model" if m["role"] == "assistant" else "user", "parts": [{"text": m["content"]}]}
            for m in conversation
        ]
        generation: Dict[str, Any] = {"temperature": config.temperature, "responseMimeType": "application/json"}
        if config.gemini_thinking_level:
            generation["thinkingConfig"] = {"thinkingLevel": config.gemini_thinking_level}
        payload = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": contents,
            "generationConfig": generation,
        }
        # Key in a header, not the URL, so it never appears in logs or errors.
        headers = {"x-goog-api-key": self.gemini_api_key, "Content-Type": "application/json"}
        url = self.endpoints["gemini"].format(model=model)
        try:
            data = self._post(url, headers, payload)
        except _ProviderFailure as e:
            # Thinking-level support differs per model; retry once with the model's default.
            if "thinking" not in str(e).lower() or "thinkingConfig" not in generation:
                raise
            logger.info("Gemini model %s rejected thinkingLevel=%s; retrying without it", model, config.gemini_thinking_level)
            generation.pop("thinkingConfig")
            data = self._post(url, headers, payload)
        block = (data.get("promptFeedback") or {}).get("blockReason")
        if block:
            raise _ProviderFailure(f"prompt blocked by provider ({block})", retryable=False)
        try:
            candidate = data["candidates"][0]
            text = "".join(part.get("text", "") for part in candidate["content"]["parts"])
        except (KeyError, IndexError, TypeError):
            reason = (data.get("candidates") or [{}])[0].get("finishReason", "unknown")
            raise _ProviderFailure(f"no text in response (finishReason={reason})", retryable=False)
        usage = data.get("usageMetadata") or {}
        prompt = int(usage.get("promptTokenCount", 0))
        # totalTokenCount includes "thinking" tokens, which are billed as output.
        total = int(usage.get("totalTokenCount", prompt + int(usage.get("candidatesTokenCount", 0))))
        return text, prompt, max(0, total - prompt)
