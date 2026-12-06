"""core/llm.py - chat-model factory: switch the LLM with LLM_PROVIDER / LLM_MODEL / LLM_API_KEY in .env.

Purpose
    Give every caller a LangChain BaseChatModel, whichever provider is configured:

        fake               deterministic offline model (no download, no key) - used by tests and CI
        ollama             local model through Ollama (OLLAMA_BASE_URL, LLM_MODEL=qwen3:8b, llama3.1:8b, ...)
        openai             OpenAI API (LLM_API_KEY, LLM_MODEL=gpt-4.1-mini, ...)
        azure_openai       Azure OpenAI (AZURE_OPENAI_ENDPOINT, AZURE_OPENAI_DEPLOYMENT, key or Entra ID)
        anthropic          Anthropic API (LLM_API_KEY, LLM_MODEL=claude-...)
        openai_compatible  any OpenAI-style server: vLLM, LM Studio, llama.cpp server (LLM_BASE_URL)

    Because every provider returns the same LangChain interface, prompts, LCEL chains
    (prompt | model | parser) and .invoke() work unchanged for all of them.

Outcome
    get_chat_model() -> a ready chat model (cached per configuration)
    ask(task, system, user) -> the model's text answer, with <think> blocks removed
    @heuristic("task") registers the offline behaviour for one prompt

How the offline model works
    Every prompt starts with a header line "## task: <name>". Real models read it as harmless context;
    HeuristicChatModel looks up the function registered for <name> and returns its output. That is what
    lets the whole system - graphs, approvals, audit, retrieval - run and be tested with no model at all.

Used by
    itdr/correlation.py (narrative chain + @heuristic("itdr_narrative")), scripts/doctor.py,
    core/__init__.py (reset_models), tests/test_platform.py (factory tests).

Uses
    core/config.py; langchain-core; optional provider packages: langchain-ollama, langchain-openai,
    langchain-anthropic, azure-identity (installed with pip install -e ".[all]").
"""
from __future__ import annotations  # postponed annotations

import json  # serialise non-string heuristic outputs (dicts) into the model's text answer
import logging  # module logger
import re  # regexes for the task header and <think> blocks
from typing import Any, Callable, Iterable  # type hints

from langchain_core.language_models.chat_models import BaseChatModel  # the common interface of all chat models
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage  # chat message types
from langchain_core.outputs import ChatGeneration, ChatResult  # what a custom chat model must return

from .config import get_settings  # provider, model, keys, URLs

log = logging.getLogger(__name__)  # logger named "core.llm"
TASK_RE = re.compile(r"^##\s*task:\s*([\w\-\.]+)", re.M)  # finds "## task: itdr_narrative" at the start of a line

# --------------------------------------------------------------------------- #
# Offline model                                                                #
# --------------------------------------------------------------------------- #
Heuristic = Callable[[list[BaseMessage]], Any]  # an offline behaviour: messages in, text (or dict) out
HEURISTICS: dict[str, Heuristic] = {}  # registry: task name -> offline behaviour


def heuristic(task: str) -> Callable[[Heuristic], Heuristic]:
    """Decorator: register the offline behaviour for a prompt task, next to the prompt it imitates.

    Example (itdr/correlation.py):  @heuristic("itdr_narrative")  def _narr_offline(messages): ...
    """

    def deco(fn: Heuristic) -> Heuristic:  # the actual decorator receives the function
        HEURISTICS[task] = fn  # store it under the task name
        return fn  # return the function unchanged so it can still be called directly

    return deco  # hand the decorator back to the "@heuristic(...)" syntax


def task_of(messages: Iterable[BaseMessage]) -> str:
    """Return the task name from the first message containing a '## task:' header, or 'default'."""
    for m in messages:  # system message usually comes first
        found = TASK_RE.search(str(m.content))  # look for the header anywhere in the message
        if found:  # header found
            return found.group(1)  # the captured task name
    return "default"  # no header: unknown task


class HeuristicChatModel(BaseChatModel):
    """Deterministic stand-in for an LLM: not smart, predictable.

    It lets you test orchestration (graphs, gates, audit, retrieval) separately from model quality,
    in CI and on a plane. Model quality is measured with a real model (LLM_PROVIDER=ollama/openai/...).
    """

    @property
    def _llm_type(self) -> str:  # required by LangChain: a name for logging and tracing
        return "heuristic-offline"  # shown in traces

    def _generate(self, messages, stop=None, run_manager=None, **kwargs) -> ChatResult:
        """LangChain calls this for .invoke(); we dispatch on the task header."""
        fn = HEURISTICS.get(task_of(messages))  # find the registered offline behaviour
        if fn is None:  # nothing registered for this task
            last = str(messages[-1].content) if messages else ""  # echo part of the last message
            out: Any = f"[offline model] {last[:200]}"  # echo part of the input
        else:
            out = fn(messages)  # run the offline behaviour
        text = out if isinstance(out, str) else json.dumps(out)  # chat models answer with text
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=text))])  # LangChain's result shape


# --------------------------------------------------------------------------- #
# Factory                                                                      #
# --------------------------------------------------------------------------- #
_MODELS: dict[tuple, BaseChatModel] = {}  # cache: one model object per configuration


def reset_models() -> None:
    """Forget cached models (called by core.reset_all() after settings change)."""
    _MODELS.clear()  # empty the cache


def get_chat_model(**overrides: Any) -> BaseChatModel:
    """Build (or reuse) the chat model selected by LLM_PROVIDER. Extra keyword args go to the provider class."""
    s = get_settings()  # current configuration
    # cache key: everything that changes which model object we would build
    key = (s.llm_provider, s.llm_model, s.llm_base_url, s.ollama_base_url, tuple(sorted(overrides.items())))
    if key in _MODELS:  # already built: reuse (keeps HTTP connection pools warm)
        return _MODELS[key]  # cached model
    temperature = overrides.pop("temperature", s.llm_temperature)  # allow a per-call temperature override
    p = s.llm_provider  # short alias

    if p == "fake":  # offline
        llm: BaseChatModel = HeuristicChatModel()  # offline deterministic model
    elif p == "ollama":  # local Ollama
        from langchain_ollama import ChatOllama  # imported lazily: only needed for this provider ([ollama] extra)

        llm = ChatOllama(model=s.llm_model, base_url=s.ollama_base_url, temperature=temperature,
                         num_predict=s.llm_max_tokens,  # max tokens to generate
                         num_ctx=overrides.pop("num_ctx", 8192),  # context window; Ollama's default is small
                         keep_alive="30m",  # keep the model loaded in memory between calls
                         **overrides)
    elif p in ("openai", "openai_compatible"):  # OpenAI or an OpenAI-style server
        from langchain_openai import ChatOpenAI  # [openai] extra

        llm = ChatOpenAI(model=s.llm_model,
                         api_key=s.llm_api_key or "not-needed",  # local servers accept any key
                         base_url=s.llm_base_url or None,  # None = api.openai.com; a URL = local server
                         temperature=temperature, max_tokens=s.llm_max_tokens, timeout=s.llm_timeout_s,
                         max_retries=2,  # retry transient errors (429, 5xx) twice
                         **overrides)
    elif p == "azure_openai":  # Azure OpenAI
        from langchain_openai import AzureChatOpenAI  # [openai] extra

        kwargs: dict[str, Any] = dict(azure_endpoint=s.azure_openai_endpoint,
                                      azure_deployment=s.azure_openai_deployment or s.llm_model,  # deployment name
                                      api_version=s.azure_openai_api_version, temperature=temperature,
                                      max_tokens=s.llm_max_tokens, timeout=s.llm_timeout_s, max_retries=2)
        if s.azure_use_entra_auth:  # managed identity / az login: no key anywhere
            from azure.identity import DefaultAzureCredential, get_bearer_token_provider  # [openai] extra includes azure-identity

            # the token provider fetches and refreshes Entra ID tokens for Azure OpenAI automatically
            kwargs["azure_ad_token_provider"] = get_bearer_token_provider(
                DefaultAzureCredential(), "https://cognitiveservices.azure.com/.default")
        else:
            kwargs["api_key"] = s.llm_api_key  # classic API key
        llm = AzureChatOpenAI(**kwargs, **overrides)  # the Azure chat model
    elif p == "anthropic":  # Anthropic
        from langchain_anthropic import ChatAnthropic  # [anthropic] extra

        llm = ChatAnthropic(model=s.llm_model, api_key=s.llm_api_key, temperature=temperature,  # the Anthropic chat model
                            max_tokens=s.llm_max_tokens, timeout=s.llm_timeout_s, max_retries=2, **overrides)
    else:  # pragma: no cover - the Literal type in config.py already rejects unknown values
        raise ValueError(f"unknown LLM_PROVIDER={p}")  # unreachable
    _MODELS[key] = llm  # remember for next time
    return llm  # the configured chat model


def task_system(task: str, system: str) -> SystemMessage:
    """Build a system message that starts with the '## task: <name>' header the offline model dispatches on."""
    return SystemMessage(f"## task: {task}\n{system.strip()}")


def ask(task: str, system: str, user: str) -> str:
    """Single-shot completion returning text (used by scripts/doctor.py)."""
    msg = get_chat_model().invoke([task_system(task, system), HumanMessage(user)])  # one round trip to the model
    return strip_thinking(str(msg.content))  # plain text without reasoning blocks


_THINK = re.compile(r"<think>.*?</think>", re.S)  # a reasoning block, possibly spanning lines


def strip_thinking(text: str) -> str:
    """Reasoning models served locally (qwen3, deepseek-r1) may emit <think> blocks; drop them."""
    return _THINK.sub("", text).strip()  # remove every block and surrounding whitespace


def last_user_text(messages: list[BaseMessage]) -> str:
    """Text of the last human message (offline heuristics read their input from it)."""
    for m in reversed(messages):  # search from the end
        if isinstance(m, HumanMessage):  # a user message
            return str(m.content)  # its text
    return ""  # no human message present
