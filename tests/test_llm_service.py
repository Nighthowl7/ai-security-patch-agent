"""Tests for the AI provider client. No test here contacts a real provider."""

import pytest
from pydantic import BaseModel, Field

from guardian.agents.llm_service import LLMService, _InvalidReply
from guardian.core.errors import LLMError


class Reply(BaseModel):
    answer: int
    confidence: float = Field(ge=0, le=1)


def test_disabled_service_has_no_providers_and_refuses_calls():
    llm = LLMService.disabled()
    assert llm.configured is False and llm.providers == []
    assert llm.status() == {"configured": False, "providers": []}
    with pytest.raises(LLMError, match="No AI provider is configured"):
        llm.invoke_structured("system", "user", Reply)


def test_status_never_contains_keys():
    llm = LLMService(gemini_api_key="secret-value-123", use_env=False)
    assert "secret-value-123" not in str(llm.status())
    assert llm.status()["providers"] == [{"name": "gemini", "model": llm.fallback_model}]


def test_validate_accepts_plain_and_fenced_json():
    assert LLMService._validate('{"answer": 5, "confidence": 0.9}', Reply).answer == 5
    assert LLMService._validate('```json\n{"answer": 7, "confidence": 1}\n```', Reply).answer == 7


@pytest.mark.parametrize("text, message", [
    ("not json at all", "not valid JSON"),
    ("[1, 2]", "expected a JSON object"),
    ('{"answer": "five", "confidence": 0.5}', "answer"),
    ('{"answer": 5, "confidence": 3}', "confidence"),
    ('{"confidence": 0.5}', "answer"),
])
def test_validate_rejects_invalid_replies_with_reason(text, message):
    with pytest.raises(_InvalidReply, match=message):
        LLMService._validate(text, Reply)


def test_unreachable_provider_raises_llm_error_with_details():
    # Port 9 on localhost refuses connections: a real network failure, no internet needed.
    llm = LLMService(
        gemini_api_key="unused", use_env=False, max_attempts=1,
        endpoints={"gemini": "http://127.0.0.1:9/{model}"},
    )
    with pytest.raises(LLMError, match="gemini: connection error"):
        llm.invoke_structured("system", "user", Reply)
    assert len(llm.calls) == 1 and llm.calls[0].ok is False
    assert llm.usage["total_tokens"] == 0


def test_token_budget_is_enforced():
    llm = LLMService(gemini_api_key="unused", use_env=False, token_budget=100)
    llm.usage["total_tokens"] = 100
    with pytest.raises(LLMError, match="Token budget"):
        llm.invoke_structured("system", "user", Reply)
