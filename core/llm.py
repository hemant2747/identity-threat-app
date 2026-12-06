"""Chat-model factory: switch the LLM with LLM_PROVIDER / LLM_MODEL / LLM_API_KEY in .env.

    fake               deterministic offline model (no download, no key) - used by tests and CI
    ollama             local model through Ollama (OLLAMA_BASE_URL, LLM_MODEL=qwen3:8b, llama3.1:8b, ...)
    openai             OpenAI API (LLM_API_KEY, LLM_MODEL=gpt-4.1-mini, ...)
    azure_openai       Azure OpenAI (AZURE_OPENAI_ENDPOINT, AZURE_OPENAI_DEPLOYMENT, key or Entra ID)
    anthropic          Anthropic API (LLM_API_KEY, LLM_MODEL=claude-...)
    openai_compatible  any OpenAI-style server: vLLM, LM Studio, llama.cpp server (LLM_BASE_URL)

Every caller gets a LangChain ``BaseChatModel``, so prompts, LCEL chains and
``with_structured_output`` work the same for every provider.

Every prompt starts with a header line ``## task: <name>``. Real models treat it
as context; the offline ``HeuristicChatModel`` dispatches on it, which is what
lets the whole system run with no model at all.
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any, Callable, Iterable

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from .config import get_settings

log = logging.getLogger(__name__)
TASK_RE = re.compile(r"^##\s*task:\s*([\w\-\.]+)", re.M)

# --------------------------------------------------------------------------- #
# Offline model                                                                #
# --------------------------------------------------------------------------- #
Heuristic = Callable[[list[BaseMessage]], Any]
HEURISTICS: dict[str, Heuristic] = {}


def heuristic(task: str) -> Callable[[Heuristic], Heuristic]:
    """Register the offline behaviour for a prompt task, next to the prompt it imitates."""

    def deco(fn: Heuristic) -> Heuristic:
        HEURISTICS[task] = fn
        return fn

    return deco


def task_of(messages: Iterable[BaseMessage]) -> str:
    for m in messages:
        found = TASK_RE.search(str(m.content))
        if found:
            return found.group(1)
    return "default"


class HeuristicChatModel(BaseChatModel):
    """Deterministic stand-in for an LLM: not smart, predictable.

    It lets you test orchestration (graphs, gates, audit, retrieval) separately
    from model quality, in CI and on a plane.
    """

    @property
    def _llm_type(self) -> str:
        return "heuristic-offline"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs) -> ChatResult:
        fn = HEURISTICS.get(task_of(messages))
        if fn is None:
            last = str(messages[-1].content) if messages else ""
            out: Any = f"[offline model] {last[:200]}"
        else:
            out = fn(messages)
        text = out if isinstance(out, str) else json.dumps(out)
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=text))])


# --------------------------------------------------------------------------- #
# Factory                                                                      #
# --------------------------------------------------------------------------- #
_MODELS: dict[tuple, BaseChatModel] = {}


def reset_models() -> None:
    _MODELS.clear()


def get_chat_model(**overrides: Any) -> BaseChatModel:
    s = get_settings()
    key = (s.llm_provider, s.llm_model, s.llm_base_url, s.ollama_base_url, tuple(sorted(overrides.items())))
    if key in _MODELS:
        return _MODELS[key]
    temperature = overrides.pop("temperature", s.llm_temperature)
    p = s.llm_provider

    if p == "fake":
        llm: BaseChatModel = HeuristicChatModel()
    elif p == "ollama":
        from langchain_ollama import ChatOllama  # pip install -e ".[ollama]"

        llm = ChatOllama(model=s.llm_model, base_url=s.ollama_base_url, temperature=temperature,
                         num_predict=s.llm_max_tokens, num_ctx=overrides.pop("num_ctx", 8192),  # Ollama's default window is small
                         keep_alive="30m", **overrides)
    elif p in ("openai", "openai_compatible"):
        from langchain_openai import ChatOpenAI  # pip install -e ".[openai]"

        llm = ChatOpenAI(model=s.llm_model, api_key=s.llm_api_key or "not-needed", base_url=s.llm_base_url or None,
                         temperature=temperature, max_tokens=s.llm_max_tokens, timeout=s.llm_timeout_s,
                         max_retries=2, **overrides)
    elif p == "azure_openai":
        from langchain_openai import AzureChatOpenAI

        kwargs: dict[str, Any] = dict(azure_endpoint=s.azure_openai_endpoint,
                                      azure_deployment=s.azure_openai_deployment or s.llm_model,
                                      api_version=s.azure_openai_api_version, temperature=temperature,
                                      max_tokens=s.llm_max_tokens, timeout=s.llm_timeout_s, max_retries=2)
        if s.azure_use_entra_auth:  # managed identity / az login: no key anywhere
            from azure.identity import DefaultAzureCredential, get_bearer_token_provider

            kwargs["azure_ad_token_provider"] = get_bearer_token_provider(
                DefaultAzureCredential(), "https://cognitiveservices.azure.com/.default")
        else:
            kwargs["api_key"] = s.llm_api_key
        llm = AzureChatOpenAI(**kwargs, **overrides)
    elif p == "anthropic":
        from langchain_anthropic import ChatAnthropic  # pip install -e ".[anthropic]"

        llm = ChatAnthropic(model=s.llm_model, api_key=s.llm_api_key, temperature=temperature,
                            max_tokens=s.llm_max_tokens, timeout=s.llm_timeout_s, max_retries=2, **overrides)
    else:  # pragma: no cover - the Literal type already rejects unknown values
        raise ValueError(f"unknown LLM_PROVIDER={p}")
    _MODELS[key] = llm
    return llm


def task_system(task: str, system: str) -> SystemMessage:
    return SystemMessage(f"## task: {task}\n{system.strip()}")


def ask(task: str, system: str, user: str) -> str:
    """Single-shot completion returning text."""
    msg = get_chat_model().invoke([task_system(task, system), HumanMessage(user)])
    return strip_thinking(str(msg.content))


_THINK = re.compile(r"<think>.*?</think>", re.S)


def strip_thinking(text: str) -> str:
    """Reasoning models served locally (qwen3, deepseek-r1) may emit <think> blocks; drop them."""
    return _THINK.sub("", text).strip()


def last_user_text(messages: list[BaseMessage]) -> str:
    for m in reversed(messages):
        if isinstance(m, HumanMessage):
            return str(m.content)
    return ""
