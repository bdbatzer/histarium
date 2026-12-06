"""Which provider features a model request may use: request tool types and feature headers, per provider.

The endpoint allowlist (``providers.PROVIDER_SPECS``) decides which API calls leave the control plane; this
decides what a forwarded request may ask the provider to do. A provider-run tool executes at the provider,
outside the forward proxy, so a request naming one could fetch an arbitrary URL (Anthropic's ``web_fetch``, a
URL image or document source), connect to a remote MCP server (``mcp_servers``, OpenAI's ``mcp`` tool) or run
code with network access, and so move data in and out past every egress control. The model proxy refuses a
request that uses anything not listed here, before anything goes upstream, with a ``provider_denied`` event.

Allowed: tools the harness itself executes (Anthropic tools without a ``type`` or ``custom``; OpenAI
``function``, ``custom``, their ``namespace`` groups and client-executed ``tool_search``), plus provider-run
**web search**, which the owner accepts (Anthropic ``web_search_20250305``; OpenAI ``web_search`` only with
``external_web_access`` explicitly ``false``: OpenAI's live search can open pages the model names, its
``open_page`` action, which would be a provider-run fetch of arbitrary URLs). Refused:
every other typed tool (web fetch, code execution, MCP, file search, computer use, the advisor, image
generation, ...), URL sources the provider would fetch, MCP server lists and code-execution containers.

Tools are not only declared in ``tools``: Claude Code's ``mid-conversation-tool-changes`` and ``inline-tools``
betas put them inside a system message, ``{"type": "tool_addition", "tool": {"type": "tool_definition",
"definition": <a tool>}}`` (or a ``tool_reference`` by name; ``tool_removal`` takes one away), and Codex declares
them in ``additional_tools`` and ``tool_search_output`` input items and ``namespace`` groups. So the whole payload
is walked (iteratively): every tool list and tool definition is checked, and any provider-tool-shaped object
anywhere (a versioned ``<name>_YYYYMMDD`` type, ``mcp_toolset``, ``mcp``, a ``server_url``) must be on the
allowlist. JSON Schemas are data, not features, and are not walked, but only where a schema belongs: the
``input_schema``, ``parameters`` or ``schema`` directly inside a tool (an element of a ``tools`` list, a
``tool_definition``'s ``definition``) or a format object (``format``, ``output_format``). The ``input`` of a tool
call the model made (Anthropic ``tool_use``, ``server_tool_use``, ``mcp_tool_use`` blocks; never the request
itself, whose ``input`` is the whole OpenAI conversation) is the model's data and is not walked either; OpenAI
tool-call arguments are strings. A ``type`` that is not a string is refused.

What the harnesses send (``docs/harness-notes.md``, sections 1.4 and 2.5):

- Claude Code 2.1.325 declares its tools without a ``type`` (WebFetch is one of them: it fetches client-side
  through the CONNECT proxy). Its WebSearch tool makes a separate ``/v1/messages`` request whose only tool is
  ``{"type": "web_search_20250305", "name": "web_search", "max_uses": 8}``. The ``anthropic-beta`` values it can
  send are the registry in its bundle (``ANTHROPIC_BETAS``, the feature names in comments); the ones that make the
  provider reach other systems (``mcp-servers-2025-12-04``, ``files-api-2025-04-14``, ``environments-2025-11-01``,
  ``ccr-byoc-2025-07-29``, ``tool-provenance-2026-10-26``) and the advisor tool are left out.
- Codex 0.169.0 declares ``function`` and ``custom`` tools, in ``tools`` or in ``additional_tools`` input items
  (grouped in ``namespace`` entries), ``{"type": "tool_search", "execution": "client"}`` and, for models whose
  catalog entry has web search, ``{"type": "web_search", "external_web_access": <bool>, ...}``: ``true`` whenever
  its own sandbox is off (the adapter's ``danger-full-access``), whatever ``web_search = "cached"`` says, so the
  adapter sets ``web_search = "disabled"`` and Codex declares no web search at all. It sends no ``openai-beta``
  header (WebSockets
  are off) and ``x-codex-beta-features: remote_compaction_v2``.
- Antigravity CLI 1.5.23 (Code Assist ``streamGenerateContent`` and ``generateContent``, captured against a fake
  endpoint in the VM with Google's default experiment flags) declares only ``functionDeclarations`` for its agent
  turns (``read_file``, ``run_command``, ``write_file``, ``edit_file``, ``search_web``, ``invoke_subagent``,
  ``manage_task``, ``send_message``, ``schedule``, ``ask_question``, ``generate_image``, ``define_subagent``,
  ``manage_subagents``, ``update_steps``, ``run_workflow``, ``swarm``; a subagent fewer), all executed by agy itself.
  Its ``search_web`` tool makes a separate ``generateContent`` request (``requestType`` ``web_search``) whose only
  tool is ``{"googleSearch": {"enhancedContent": {"imageSearch": {"maxResultCount": 5}}}}``: provider-run search,
  accepted like the others' web search. It sends no feature headers. A model call's envelope may hold only
  ``model``, ``project``, ``request``, ``requestId``, ``requestType`` and ``userAgent``, and its ``request`` only
  ``contents``, ``generationConfig``, ``labels``, ``sessionId``, ``systemInstruction`` and ``tools``: exactly what
  agy sends, in its camelCase spelling. Google's JSON parser also accepts the proto names (``cached_content``,
  ``system_instruction``, ...), which the recorder would not read: they are refused, never translated. Google's
  tool objects are allowlisted by key, also camelCase only: ``functionDeclarations`` and ``googleSearch``.
  Everything else is refused: ``urlContext`` (fetches
  the URLs the model names), ``codeExecution``, ``retrieval`` (external APIs and RAG stores), ``googleMaps``,
  ``enterpriseWebSearch`` and other search back ends, ``computerUse``, ``bash``, server-side ``toolSearch``, and
  parts that name a file by URI (``fileData``, which Google would fetch); inline data stays allowed. The schemas
  of function declarations, the model's ``functionCall`` arguments and the ``functionResponse`` payloads are data,
  not walked.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from multidict import CIMultiDict, CIMultiDictProxy
from shared_data.common import ModelProvider

Headers = CIMultiDict[str] | CIMultiDictProxy[str]

NAME_SHOWN_MAX = 64

ANTHROPIC_BETAS = frozenset(
    {
        "oauth-2025-04-20",  # added by the proxy itself for the Claude sign-in; also sent by Claude Code
        "token-counting-2024-11-01",  # /v1/messages/count_tokens
        "claude-code-20250219",  # claude_code
        "afk-mode-2026-01-31",  # afk_mode
        "auto-mode-classifier-2026-07-16",  # auto_mode_classifier
        "cache-diagnosis-2026-04-07",  # cache_diagnosis
        "cache-keepalive-2026-09-03",  # cache_keepalive
        "claude-code-side-query-2026-09-29",  # claude_code_side_query
        "context-hint-2026-04-09",  # context_hint
        "context-management-2025-06-27",  # context_management
        "dangerous-tool-use-2026-09-03",  # dangerous_tool_use
        "effort-2025-11-24",  # effort
        "extended-cache-ttl-2025-04-11",  # extended_cache_ttl
        "fallback-credit-2026-06-01",  # fallback_credit
        "inline-tools-2026-09-15",  # inline_tools (tool types are still checked)
        "interleaved-thinking-2025-05-14",  # interleaved_thinking
        "context-1m-2025-08-07",  # long_context
        "message-threads-2026-08-12",  # message_threads
        "mid-conversation-tool-changes-2026-07-01",  # mid_conv_tool_change
        "mid-conversation-system-2026-04-07",  # mid_conversation_system
        "mid-conversation-system-clear-at-2026-08-21",  # mid_conversation_system_clear_at
        "per-turn-control-2026-07-01",  # per_message_effort
        "timing-2026-09-09",  # per_turn_timing
        "program-use-case-ids-2026-09-17",  # program_use_case_ids
        "prompt-caching-evict-2026-05-12",  # prompt_caching_evict
        "prompt-caching-scope-2026-01-05",  # prompt_caching_scope
        "redact-thinking-2026-02-12",  # redact_thinking
        "server-side-fallback-2026-06-01",  # server_side_fallback
        "server-side-fallback-2026-07-01",  # server_side_fallback_category
        "fast-mode-2026-02-01",  # speed
        "structured-outputs-2025-12-15",  # structured_outputs
        "task-budgets-2026-03-13",  # task_budgets
        "thinking-binding-controls-2026-08-01",  # thinking_binding_controls
        "thinking-display-updates-2026-08-18",  # thinking_display_updates
        "thinking-resumption-2026-07-17",  # thinking_resumption
        "thinking-token-count-2026-05-13",  # thinking_token_count
        "advanced-tool-use-2025-11-20",  # tool_search (client-side ToolSearch, deferred loading)
        "tool-search-tool-2025-10-19",  # tool_search
        "web-search-2025-03-05",  # web_search
    }
)
ANTHROPIC_TOOL_TYPES = frozenset({"custom", "web_search_20250305"})  # and no "type" at all (a client tool)
ANTHROPIC_VERSIONED_TYPES = ANTHROPIC_TOOL_TYPES | {
    "clear_thinking_20251015",  # a context_management edit Claude Code sends (not a tool)
}  # every other versioned type, anywhere in the request, is refused as a provider tool
ANTHROPIC_FORBIDDEN_FIELDS = ("mcp_servers", "container")

OPENAI_TOOL_TYPES = frozenset({"function", "custom", "web_search"})  # plus namespace and client tool_search
CODEX_BETA_FEATURES = frozenset({"remote_compaction_v2"})

GOOGLE_TOOL_KEYS = frozenset({"functionDeclarations", "googleSearch"})
GOOGLE_GENERATE_PATHS = frozenset({"/v1internal:streamGenerateContent", "/v1internal:generateContent"})
GOOGLE_ENVELOPE_KEYS = frozenset({"model", "project", "request", "requestId", "requestType", "userAgent"})
GOOGLE_REQUEST_KEYS = frozenset({"contents", "generationConfig", "labels", "sessionId", "systemInstruction", "tools"})
GOOGLE_FILE_KEYS = frozenset({"fileData", "file_data", "fileUri", "file_uri"})
GOOGLE_DATA_KEYS = frozenset({  # JSON Schemas, model arguments and tool results: data, never walked
    "parameters", "parametersJsonSchema", "parameters_json_schema", "response", "responseJsonSchema",
    "response_json_schema", "responseSchema", "response_schema", "args",
})  # fmt: skip
GOOGLE_DATA_HOLDERS = frozenset({"functionDeclarations", "function_declarations", "functionCall", "function_call",
                                 "functionResponse", "function_response", "generationConfig", "generation_config"})


def _shown(value: object) -> str:
    text = value if isinstance(value, str) else type(value).__name__
    return repr(text[:NAME_SHOWN_MAX] + ("..." if len(text) > NAME_SHOWN_MAX else ""))


def _header_values(headers: Headers, name: str) -> list[str]:
    return [part.strip() for value in headers.getall(name, []) for part in value.split(",") if part.strip()]


VERSIONED_TOOL = re.compile(r"^[a-z][a-z0-9_]*_[0-9]{8}$")
SCHEMA_KEYS = frozenset({"input_schema", "parameters", "schema"})  # JSON Schema in a tool or format: data
SCHEMA_HOLDERS = frozenset({"tools", "definition", "format", "output_format"})  # keys whose objects hold one
ANTHROPIC_MODEL_CALLS = frozenset({"tool_use", "server_tool_use", "mcp_tool_use"})  # their "input": model data


def _objects(payload: dict[str, Any], *, anthropic: bool) -> Iterator[dict[str, Any]]:
    """Every JSON object in *payload* except inside the JSON Schemas of tools and formats and, for Anthropic, the
    inputs of the model's tool calls (iterative: no recursion limit on hostile nesting)."""
    stack: list[tuple[Any, bool]] = [(payload, False)]  # (value, a tool or format object, or a list of them)
    while stack:
        item, holder = stack.pop()
        if isinstance(item, dict):
            yield item
            model_call = anthropic and item is not payload and item.get("type") in ANTHROPIC_MODEL_CALLS
            for key, value in item.items():
                if (holder and key in SCHEMA_KEYS) or (model_call and key == "input"):
                    continue
                stack.append((value, key in SCHEMA_HOLDERS))
        elif isinstance(item, list):
            stack.extend((value, holder) for value in item)


def refusal(provider: ModelProvider, path: str, headers: Headers, payload: Any) -> str | None:
    """Why the request uses a provider feature Histarium does not allow; None if it may be forwarded."""
    if payload is not None and not isinstance(payload, dict):
        return "the request body must be a JSON object"
    if provider is ModelProvider.ANTHROPIC:
        return _anthropic(headers, payload or {})
    if provider is ModelProvider.OPENAI:
        return _openai(headers, payload or {})
    if provider is ModelProvider.GOOGLE:
        return _google(path, payload or {})
    return f"no provider features are allowed for {provider.value}"


def _anthropic_tool(tool: Any, where: str) -> str | None:
    if not isinstance(tool, dict):
        return f"every tool in {where} must be an object"
    kind = tool.get("type")
    if kind is not None and not isinstance(kind, str):
        return f"a tool type in {where} is not a string"
    if kind is not None and kind not in ANTHROPIC_TOOL_TYPES:
        return f"tool type {_shown(kind)} is not allowed (provider-run)"
    return None


def _anthropic(headers: Headers, payload: dict[str, Any]) -> str | None:
    for beta in _header_values(headers, "anthropic-beta"):
        if beta not in ANTHROPIC_BETAS:
            return f"anthropic-beta {_shown(beta)} is not allowed"
    for name in ANTHROPIC_FORBIDDEN_FIELDS:
        if name in payload:
            return f"{name} is not allowed (provider-run)"
    tools = payload.get("tools", [])
    if not isinstance(tools, list):
        return "tools must be a list"
    for tool in tools:
        if (problem := _anthropic_tool(tool, "tools")) is not None:
            return problem
    for obj in _objects(payload, anthropic=True):
        kind = obj.get("type")
        if "type" in obj and not isinstance(kind, str):
            return "a type that is not a string is not allowed"
        if kind == "tool_definition" and (problem := _anthropic_tool(obj.get("definition"), "a tool_definition")):
            return problem
        if kind == "mcp_toolset" or (isinstance(kind, str) and VERSIONED_TOOL.match(kind)):
            if kind not in ANTHROPIC_VERSIONED_TYPES:
                return f"tool type {_shown(kind)} is not allowed (provider-run)"
        source = obj.get("source")
        if isinstance(source, dict) and source.get("type") == "url":
            return "a content block with a URL source is not allowed (the provider would fetch it)"
    return None


def _openai_tools(tools: Any, where: str) -> str | None:
    if not isinstance(tools, list):
        return f"{where} must be a list"
    for tool in tools:
        if not isinstance(tool, dict):
            return f"every tool in {where} must be an object"
        kind = tool.get("type")
        if not isinstance(kind, str):
            return f"a tool type in {where} is not a string"
        if kind == "tool_search":
            if tool.get("execution") != "client":
                return "tool_search is allowed only with execution \"client\""
        elif kind == "web_search":
            if tool.get("external_web_access") is not False:  # live search can open pages the model names
                return "web_search is allowed only with external_web_access false (cached results only)"
        elif kind != "namespace" and kind not in OPENAI_TOOL_TYPES:  # a namespace's own tools are checked too
            return f"tool type {_shown(kind)} is not allowed (provider-run)"
    return None


def _openai(headers: Headers, payload: dict[str, Any]) -> str | None:
    for beta in _header_values(headers, "openai-beta"):
        return f"openai-beta {_shown(beta)} is not allowed"
    for feature in _header_values(headers, "x-codex-beta-features"):
        if feature not in CODEX_BETA_FEATURES:
            return f"x-codex-beta-features {_shown(feature)} is not allowed"
    for obj in _objects(payload, anthropic=False):
        kind = obj.get("type")
        if "type" in obj and not isinstance(kind, str):
            return "a type that is not a string is not allowed"
        if "tools" in obj and (problem := _openai_tools(obj["tools"], f"{kind or 'the request'}'s tools")):
            return problem
        if kind == "mcp" or "server_url" in obj:
            return "a remote MCP server is not allowed (provider-run)"
        if "file_url" in obj:
            return "a file by URL is not allowed (the provider would fetch it)"
        image = obj.get("image_url")
        url = image.get("url") if isinstance(image, dict) else image
        if "image_url" in obj and not (isinstance(url, str) and url.startswith("data:")):
            return "an image by URL is not allowed (the provider would fetch it); only data: URLs"
    return None


def _google_objects(payload: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Every JSON object in a Code Assist request except inside function-declaration schemas, the model's call
    arguments, tool results and the generation config's response schema (iterative)."""
    stack: list[tuple[Any, bool]] = [(payload, False)]  # (value, inside an object whose data keys are not walked)
    while stack:
        item, holder = stack.pop()
        if isinstance(item, dict):
            yield item
            for key, value in item.items():
                if holder and key in GOOGLE_DATA_KEYS:
                    continue
                stack.append((value, key in GOOGLE_DATA_HOLDERS))
        elif isinstance(item, list):
            stack.extend((value, holder) for value in item)


def _google_fields(path: str, payload: dict[str, Any]) -> str | None:
    """A model call's envelope and ``request`` may hold only the fields agy 1.5.23 sends, spelled as it does."""
    if path not in GOOGLE_GENERATE_PATHS:
        return None
    for key in sorted(payload.keys() - GOOGLE_ENVELOPE_KEYS):
        return f"field {_shown(key)} is not allowed (only the fields Antigravity CLI sends)"
    request = payload.get("request")
    if not isinstance(request, dict):
        return "request must be an object"
    for key in sorted(request.keys() - GOOGLE_REQUEST_KEYS):
        return f"request field {_shown(key)} is not allowed (only the fields Antigravity CLI sends)"
    return None


def _google(path: str, payload: dict[str, Any]) -> str | None:
    """Antigravity's Code Assist requests: the fields agy sends, client-run function declarations and Google Search
    only."""
    if problem := _google_fields(path, payload):
        return problem
    for obj in _google_objects(payload):
        for key in GOOGLE_FILE_KEYS & obj.keys():
            return f"a part with {key} is not allowed (the provider would fetch the file)"
        tools = obj.get("tools")
        if "tools" not in obj:
            continue
        if not isinstance(tools, list):
            return "tools must be a list"
        for tool in tools:
            if not isinstance(tool, dict):
                return "every tool must be an object"
            for key in sorted(tool.keys() - GOOGLE_TOOL_KEYS):
                return f"tool {_shown(key)} is not allowed (provider-run)"
            search = tool.get("googleSearch")
            if search is not None and not isinstance(search, dict):
                return "googleSearch must be an object"
    return None
