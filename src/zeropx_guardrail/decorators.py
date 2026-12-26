from __future__ import annotations

import functools
import inspect
from typing import Any, Callable, Dict, Optional

from .client import GuardrailClient


class BudgetExceededError(RuntimeError):
    """Raised when an out-of-model ZeroPx session budget circuit breaker trips."""

    def __init__(self, result: Dict[str, Any]) -> None:
        self.result = result
        super().__init__(
            f"ZeroPx Budget Breaker {result.get('breaker_state')}: {result.get('decision')} "
            f"(session={result.get('session_id')})"
        )


def guardrail_budget(
    *,
    client: Optional[GuardrailClient] = None,
    session_id: str = "default-session",
    max_usd: float = 1.0,
    cost_per_call_usd: float = 0.01,
    tokens_per_call: int = 1000,
    max_tokens: int = 500_000,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator enforcing deterministic out-of-model budget caps before sync or async function execution."""
    holder: Dict[str, Optional[GuardrailClient]] = {"client": client}

    def _get_client() -> GuardrailClient:
        if holder["client"] is None:
            holder["client"] = GuardrailClient()
        return holder["client"]

    def _check_budget() -> None:
        verdict = _get_client().budget_breaker(
            session_id=session_id,
            cost_usd=cost_per_call_usd,
            max_usd=max_usd,
            tokens=tokens_per_call,
            max_tokens=max_tokens,
        )
        if not verdict.get("allowed", False):
            raise BudgetExceededError(verdict)

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                _check_budget()
                return await fn(*args, **kwargs)

            return async_wrapper

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            _check_budget()
            return fn(*args, **kwargs)

        return wrapper

    return decorator


class NoiseGateMiddleware:
    """Drop-in prompt preprocessor pruning duplicated tool/log lines before LLM calls."""

    def __init__(self, client: Optional[GuardrailClient] = None, prune_duplicates: bool = True) -> None:
        self._client = client
        self.prune_duplicates = prune_duplicates
        self.total_chars_saved = 0

    @property
    def client(self) -> GuardrailClient:
        if self._client is None:
            self._client = GuardrailClient()
        return self._client

    def clean_prompt(self, raw_text: str) -> str:
        if not isinstance(raw_text, str):
            raise ValueError("raw_text must be a string")
        if not raw_text:
            return ""
        res = self.client.noise_gate(raw_text, prune_duplicates=self.prune_duplicates)
        cleaned = res.get("cleaned_text", res.get("filtered_text", raw_text))
        self.total_chars_saved += max(0, len(raw_text) - len(cleaned))
        return cleaned
