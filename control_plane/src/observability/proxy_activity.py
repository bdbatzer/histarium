"""Pure parsing of proxied model traffic into conversation items, for the activity log and the run recorder.

Three wire formats, the only ones the model proxy forwards for inference (``providers.PROVIDER_SPECS``):

- **Anthropic Messages** (``POST /v1/messages``, Claude Code): the request's
  ``messages`` (``user``/``assistant`` turns of ``text``, ``tool_use`` and
  ``tool_result`` blocks; ``thinking`` and images are skipped), the response as
  JSON or as SSE (``content_block_start`` / ``content_block_delta``).
- **OpenAI Responses** (``POST /v1/responses``, Codex): the request's ``input``
  items (``message`` with ``input_text``/``output_text`` parts, ``function_call``,
  ``custom_tool_call`` such as ``apply_patch`` or code mode's ``exec``,
  ``local_shell_call`` and their ``*_output`` items; ``reasoning``, ``developer``
  and ``system`` messages are skipped), the response as JSON (``output``) or SSE
  (``response.output_item.done``, else the ``response.completed`` output). The
  offered tools are the request's ``tools`` plus those of its ``additional_tools``
  input items (Codex 0.169's "Responses lite" sends them only there, with no
  ``tools`` field); a namespace counts as the tools in it. Codex 0.169's
  ``agent_message`` items (messages between a thread and the threads it spawned)
  become ``AGENT_MESSAGE`` items: author, recipient, message type and the
  plaintext payload; an encrypted payload (``encrypted_content``) is left out,
  never decrypted. The request's ``client_metadata`` names the Codex thread
  (``CodexThread``).

- **Code Assist** (``POST /v1internal:streamGenerateContent`` and ``:generateContent``, Antigravity CLI): an
  envelope (``model``, ``requestType``) around a Vertex ``GenerateContentRequest``: ``contents`` of ``user`` and
  ``model`` turns whose parts are ``text`` (a ``thought`` part, the model's reasoning, is kept as an opaque item),
  ``functionCall`` and ``functionResponse`` (agy sends its function responses in ``model`` turns; they are tool
  results whoever sent them), ``systemInstruction`` (one ``system`` item per part), ``tools`` (the function
  declarations' names, and the type of any other tool such as ``googleSearch``) and ``labels`` naming the agent's
  conversation (``GoogleCascade``: ``cascade_id``, ``root_cascade_id``, and for a subagent ``parent_cascade_id``
  and ``subagent_type``). The response is SSE (each event a ``{"response": {"candidates": [...]}}`` chunk; text
  parts are joined as they stream) or one JSON object. A call without an ``id`` gets ``<name>#<n>``, its
  occurrence among the conversation's calls of that name, and its result the same, so they pair up without one.

An SSE body is framed as the spec says (an event is its ``data:`` lines joined
by newlines, ended by a blank line; only CR, LF and CRLF end a line) and is
recognized by its content as well as by a ``text/event-stream`` content type.

Nothing is truncated here (the activity log cuts previews itself), nothing
touches the filesystem, and malformed input yields fewer items, never an
exception. Everything returned is sandbox-steered, untrusted data.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

TEXT = "text"
TOOL_CALL = "tool_call"
TOOL_RESULT = "tool_result"
AGENT_MESSAGE = "agent_message"  # Codex: a message between threads (a spawned thread's task or final answer)
OPAQUE = "opaque"  # an item the recorder has no shape for, kept as its type and JSON (never a prompt)
SYSTEM = "system"  # the role of a request's instructions (system prompt)
_AGENT_MESSAGE_HEAD = re.compile(r"\AMessage Type: (\w+)\nTask name: [^\n]*\nSender: [^\n]*\nPayload:\n?")


@dataclass(frozen=True)
class Item:
    """One thing in a conversation: a text output, a tool call, or a tool result."""

    kind: str  # TEXT, TOOL_CALL, TOOL_RESULT or AGENT_MESSAGE
    role: str = ""  # TEXT: "user" or "assistant"
    text: str = ""  # AGENT_MESSAGE: the plaintext payload ("" when it is encrypted)
    tool_use_id: str = ""
    name: str = ""  # TOOL_CALL: the tool; AGENT_MESSAGE: the message type (NEW_TASK, MESSAGE, FINAL_ANSWER)
    input: Any = None  # TOOL_CALL: the parsed JSON input, or the raw string when it is not JSON
    content: Any = None  # TOOL_RESULT: a string, or the provider's list of content parts
    is_error: bool = False
    author: str = ""  # AGENT_MESSAGE: the sending thread's agent path (``/root/python_summary``)
    recipient: str = ""  # AGENT_MESSAGE: the receiving thread's agent path


@dataclass(frozen=True)
class CodexThread:
    """The Codex thread a request comes from, from its ``client_metadata`` (Codex 0.169).

    Every thread of one Codex session sends the session's id as ``prompt_cache_key`` (a spawned thread too), so
    only ``thread_id`` tells the threads apart. A spawned thread also sends ``x-codex-parent-thread-id`` and, in the
    JSON of ``x-codex-turn-metadata``, its ``agent_name``: its agent path, ``/root/<task_name>``.
    """

    thread_id: str
    parent_thread_id: str | None
    agent_path: str | None


@dataclass(frozen=True)
class GoogleCascade:
    """The Antigravity conversation a request comes from, from its ``request.labels`` (agy 1.5.23): its own
    ``cascade_id`` and ``root_cascade_id``; a subagent also names its ``parent_cascade_id`` and ``subagent_type``."""

    cascade_id: str
    root_cascade_id: str | None
    parent_cascade_id: str | None
    subagent_type: str | None


@dataclass(frozen=True)
class ParsedRequest:
    model: str
    items: tuple[Item, ...]
    tool_names: tuple[str, ...]
    stream_hint: str | None  # an explicit conversation key the client sent (Codex: its thread id, else
    #                          ``prompt_cache_key``; Antigravity: its cascade id)
    first_text: str  # the text of the first conversation item: the stream's identity when there is no hint
    last_items: int = 0  # how many of ``items`` came from the final message (a side request records only those)
    thread: CodexThread | None = None
    cascade: GoogleCascade | None = None
    request_type: str | None = None  # Code Assist's requestType (agent, checkpoint, agent_monitoring, web_search)
    call_counts: tuple[tuple[str, int], ...] = ()  # Code Assist: calls per name in the request (ids for new ones)


@dataclass(frozen=True)
class Usage:
    """A reply's token usage as its provider reported it (``shared_data.control_plane_rpc.TokenUsage``)."""

    input_tokens: int  # all input, prompt-cache reads included
    cached_input_tokens: int
    output_tokens: int  # reasoning included


@dataclass(frozen=True)
class ParsedResponse:
    model: str
    items: tuple[Item, ...]
    usage: Usage | None = None


def _count(value: Any) -> int:
    """A token count from a provider's JSON: a non-negative int (bool is not one), else 0."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _usage(input_tokens: int, cached: int, output_tokens: int) -> Usage:
    return Usage(input_tokens, min(cached, input_tokens), output_tokens)


def anthropic_usage(usage: Any) -> Usage | None:
    """Messages API ``usage``: ``input_tokens`` excludes the cache, which ``cache_creation_input_tokens`` (written)
    and ``cache_read_input_tokens`` (read) add to."""
    if not isinstance(usage, dict):
        return None
    read = _count(usage.get("cache_read_input_tokens"))
    total = _count(usage.get("input_tokens")) + _count(usage.get("cache_creation_input_tokens")) + read
    return _usage(total, read, _count(usage.get("output_tokens")))


def openai_usage(usage: Any) -> Usage | None:
    """Responses API ``usage``: ``input_tokens`` includes ``input_tokens_details.cached_tokens``; ``output_tokens``
    includes reasoning."""
    if not isinstance(usage, dict):
        return None
    details = usage.get("input_tokens_details")
    cached = _count(details.get("cached_tokens")) if isinstance(details, dict) else 0
    return _usage(_count(usage.get("input_tokens")), cached, _count(usage.get("output_tokens")))


def google_usage(metadata: Any) -> Usage | None:
    """Code Assist ``usageMetadata``: ``promptTokenCount`` includes ``cachedContentTokenCount``; output is
    ``candidatesTokenCount`` plus ``thoughtsTokenCount``."""
    if not isinstance(metadata, dict):
        return None
    return _usage(_count(metadata.get("promptTokenCount")), _count(metadata.get("cachedContentTokenCount")),
                  _count(metadata.get("candidatesTokenCount")) + _count(metadata.get("thoughtsTokenCount")))


def _loads(raw: str | bytes) -> Any:
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
        return None


def _json_or_text(value: Any) -> Any:
    if isinstance(value, str):
        parsed = _loads(value)
        return parsed if isinstance(parsed, (dict, list)) else value
    return value


def _opaque(kind: Any, value: Any, role: str) -> Item:
    """Something the recorder has no shape for (an image, a thinking block, an MCP call, an item reference ...):
    kept as an opaque item of its role, ``[type]`` and its JSON (keys sorted, so the copy a later request replays
    is the same text as the response's and is recorded once), so nothing a request carried is left out."""
    if isinstance(value, dict):
        value = {k: v for k, v in value.items() if k != "_json"}
    return Item(OPAQUE, role=role, text=f"[{kind}] " + json.dumps(value, ensure_ascii=False, default=str,
                                                                    sort_keys=True))


def _instructions(value: Any) -> list[Item]:
    """A request's system prompt (Anthropic ``system``, OpenAI ``instructions``): one ``system`` item per block, so
    a block that changes from request to request (Claude Code's first one) is recorded again alone, never the
    whole prompt. Every block is kept: each is sent to the model as part of its prompt."""
    if isinstance(value, str):
        return [Item(TEXT, role=SYSTEM, text=value)] if value else []
    if isinstance(value, list):
        items: list[Item] = []
        for block in value:
            if isinstance(block, dict) and block.get("type") == "text":
                if block.get("text"):
                    items.append(Item(TEXT, role=SYSTEM, text=str(block["text"])))
            else:
                items.append(_opaque(block.get("type", "system") if isinstance(block, dict) else "system", block,
                                     SYSTEM))  # fmt: skip
        return items
    return [_opaque("system", value, SYSTEM)] if value is not None else []


def _request_side_role(kind: Any) -> str:
    """Who produced a replayed Responses item: the user side for user input and tool output, else the model, so a
    replayed item of the model's (reasoning, web search, compaction) is the same as when its response recorded it."""
    name = str(kind)
    if name.endswith("_output") or name.startswith("input_") or name == "item_reference":
        return "user"
    return "assistant"


# -- requests ---------------------------------------------------------------------------


def _tool_names(tools: Any) -> list[str]:
    """The names of the offered tools; a namespace (Codex: ``functions``, ``collaboration``) counts as its tools."""
    names: list[str] = []
    for tool in tools if isinstance(tools, list) else ():
        if not isinstance(tool, dict):
            continue
        if tool.get("type") == "namespace" and isinstance(tool.get("tools"), list):
            names.extend(_tool_names(tool["tools"]))
        else:
            names.append(str(tool.get("name") or tool.get("type") or ""))
    return names


def parse_request(provider: str, body: bytes) -> ParsedRequest | None:
    parsed = _loads(body)
    if not isinstance(parsed, dict):
        return None
    names = _tool_names(parsed.get("tools"))
    model = str(parsed.get("model", "unknown"))
    if provider == "anthropic":
        messages = parsed.get("messages")
        if not isinstance(messages, list):
            return None
        items = _instructions(parsed.get("system"))
        items += [item for message in messages for item in _anthropic_message(message)]
        first = _anthropic_message_text(messages[0]) if messages else ""
        last = len(_anthropic_message(messages[-1])) if messages else 0
        return ParsedRequest(model, tuple(items), tuple(sorted(names)), None, first, last)
    if provider == "openai":
        raw_input = parsed.get("input")
        if isinstance(raw_input, str):
            raw_input = [{"type": "message", "role": "user", "content": raw_input}]
        if not isinstance(raw_input, list):
            return None
        for entry in raw_input:
            if isinstance(entry, dict) and entry.get("type") == "additional_tools":
                names.extend(_tool_names(entry.get("tools")))
        items = _instructions(parsed.get("instructions"))
        items += [item for entry in raw_input for item in _openai_item(entry, from_request=True)]
        thread = _codex_thread(parsed.get("client_metadata"))
        hint = thread.thread_id if thread is not None else parsed.get("prompt_cache_key")
        first = next((text for entry in raw_input if (text := _openai_item_text(entry))), "")
        last = len(_openai_item(raw_input[-1], from_request=True)) if raw_input else 0
        return ParsedRequest(model, tuple(items), tuple(sorted(names)), str(hint) if hint else None, first, last,
                             thread)  # fmt: skip
    if provider == "google":
        return _google_request(parsed, model)
    return None


# -- Code Assist (Antigravity CLI) ----------------------------------------------------------


def _label(labels: dict[str, Any], key: str) -> str | None:
    value = labels.get(key)
    return value if isinstance(value, str) and value else None


def _google_request(parsed: dict[str, Any], model: str) -> ParsedRequest | None:
    request = parsed.get("request")
    contents = request.get("contents") if isinstance(request, dict) else None
    if not isinstance(request, dict) or not isinstance(contents, list):
        return None
    names = _google_tool_names(request.get("tools"))
    calls: dict[str, int] = {}
    items = _google_instructions(request.get("systemInstruction"))
    per_content = [_google_content(content, calls) for content in contents]
    items += [item for content in per_content for item in content]
    raw_labels = request.get("labels")
    labels = raw_labels if isinstance(raw_labels, dict) else {}
    cascade_id = _label(labels, "cascade_id")
    cascade = GoogleCascade(cascade_id, _label(labels, "root_cascade_id"), _label(labels, "parent_cascade_id"),
                            _label(labels, "subagent_type")) if cascade_id else None  # fmt: skip
    first = next((i.text for content in per_content for i in content if i.kind == TEXT), "")
    request_type = parsed.get("requestType")
    return ParsedRequest(model, tuple(items), tuple(sorted(names)), cascade_id, first,
                         len(per_content[-1]) if per_content else 0, None, cascade,
                         request_type if isinstance(request_type, str) else None, tuple(sorted(calls.items())))


def _google_tool_names(tools: Any) -> list[str]:
    """The function declarations' names, and the kind of any other tool (``googleSearch``)."""
    names: list[str] = []
    for tool in tools if isinstance(tools, list) else ():
        if not isinstance(tool, dict):
            continue
        for key, value in tool.items():
            if key == "functionDeclarations" and isinstance(value, list):
                names.extend(str(d.get("name", "")) for d in value if isinstance(d, dict))
            else:
                names.append(str(key))
    return names


def _google_instructions(value: Any) -> list[Item]:
    parts = value.get("parts") if isinstance(value, dict) else None
    if not isinstance(parts, list):
        return [_opaque("systemInstruction", value, SYSTEM)] if value is not None else []
    return [Item(TEXT, role=SYSTEM, text=str(part["text"])) if isinstance(part, dict) and isinstance(
        part.get("text"), str) else _opaque("part", part, SYSTEM) for part in parts if part]  # fmt: skip


def _google_content(content: Any, calls: dict[str, int]) -> list[Item]:
    if not isinstance(content, dict):
        return [_opaque("content", content, "user")]
    role = "assistant" if content.get("role") == "model" else "user"
    parts = content.get("parts")
    if not isinstance(parts, list):
        return [_opaque("content", content, role)]
    return [item for part in parts if (item := _google_part(part, role, calls)) is not None]


def _google_part(part: Any, role: str, calls: dict[str, int]) -> Item | None:
    if not isinstance(part, dict):
        return _opaque("part", part, role)
    if isinstance(part.get("text"), str) and not part.get("thought"):
        return Item(TEXT, role=role, text=part["text"]) if part["text"] else None
    call = part.get("functionCall")
    if isinstance(call, dict):
        name = str(call.get("name", "unknown"))
        index = calls.get(name, 0)
        calls[name] = index + 1
        given = call.get("id")
        call_id = given if isinstance(given, str) and given else f"{name}#{index}"
        return Item(TOOL_CALL, tool_use_id=str(call_id), name=name, input=call.get("args", {}))
    response = part.get("functionResponse")
    if isinstance(response, dict):
        name = str(response.get("name", "unknown"))
        key = f"result:{name}"
        index = calls.get(key, 0)
        calls[key] = index + 1
        given = response.get("id")
        call_id = given if isinstance(given, str) and given else f"{name}#{index}"
        payload = response.get("response")
        is_error = isinstance(payload, dict) and "error" in payload and "output" not in payload
        if isinstance(payload, dict) and len(payload) == 1 and isinstance(next(iter(payload.values())), str):
            payload = next(iter(payload.values()))  # agy's {"output": text} or {"error": text}
        return Item(TOOL_RESULT, tool_use_id=str(call_id), content=payload, is_error=is_error)
    kind = "thought" if part.get("thought") else next((k for k in part if k != "thoughtSignature"), "part")
    return _opaque(kind, {k: v for k, v in part.items() if k != "thoughtSignature"}, role)


def _google_response(events: list[dict[str, Any]], calls: dict[str, int]) -> ParsedResponse:
    """Code Assist chunks (``{"response": {...}}``): the candidates' parts in order, adjacent text joined."""
    model = "unknown"
    usage: Usage | None = None
    parts: list[dict[str, Any]] = []
    for event in events:
        response = event.get("response") if isinstance(event.get("response"), dict) else None
        if response is None:
            continue
        if isinstance(response.get("modelVersion"), str):
            model = response["modelVersion"]
        if isinstance(response.get("usageMetadata"), dict):  # each chunk's is cumulative: the last one counts
            usage = google_usage(response["usageMetadata"])
        candidates = response.get("candidates")
        first = candidates[0] if isinstance(candidates, list) and candidates else None
        content = first.get("content") if isinstance(first, dict) else None
        for part in content.get("parts", []) if isinstance(content, dict) else ():
            if not isinstance(part, dict):
                continue
            last = parts[-1] if parts else None
            if (last is not None and isinstance(part.get("text"), str) and isinstance(last.get("text"), str)
                    and bool(part.get("thought")) == bool(last.get("thought")) and "functionCall" not in last):
                last["text"] += part["text"]  # a streamed text part continues the previous one
            else:
                parts.append(dict(part))
    counts = dict(calls)
    items = tuple(i for p in parts if (i := _google_part(p, "assistant", counts)) is not None)
    return ParsedResponse(model, items, usage)


def _codex_thread(metadata: Any) -> CodexThread | None:
    if not isinstance(metadata, dict) or not isinstance(thread_id := metadata.get("thread_id"), str) or not thread_id:
        return None
    parent = metadata.get("x-codex-parent-thread-id")
    turn = _loads(metadata["x-codex-turn-metadata"]) if isinstance(metadata.get("x-codex-turn-metadata"), str) else None
    path = turn.get("agent_name") if isinstance(turn, dict) else None
    return CodexThread(thread_id, parent if isinstance(parent, str) and parent else None,
                       path if isinstance(path, str) and path else None)  # fmt: skip


def _anthropic_message_text(message: Any) -> str:
    if not isinstance(message, dict):
        return ""
    content = message.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(str(b.get("text", "")) for b in content if isinstance(b, dict) and b.get("type") == "text")
    return ""


def _anthropic_message(message: Any) -> list[Item]:
    if not isinstance(message, dict):
        return [_opaque("message", message, "user")]
    role = message.get("role")
    if role not in ("user", "assistant"):
        return [_opaque("message", message, SYSTEM)]
    content = message.get("content")
    if isinstance(content, str):
        return [Item(TEXT, role=role, text=content)]
    if not isinstance(content, list):
        return [_opaque("content", content, role)]
    return [item for block in content if (item := _anthropic_block(block, role)) is not None]


def _anthropic_block(block: Any, role: str) -> Item | None:
    if not isinstance(block, dict):
        return _opaque("block", block, role)
    kind = block.get("type")
    if kind == "text":
        return Item(TEXT, role=role, text=str(block.get("text", "")))
    if kind in ("tool_use", "server_tool_use"):
        return Item(TOOL_CALL, tool_use_id=str(block.get("id", "")), name=str(block.get("name", "unknown")),
                    input=block.get("input", {}))  # fmt: skip
    if kind == "tool_result":
        return Item(TOOL_RESULT, tool_use_id=str(block.get("tool_use_id", "")), content=block.get("content", ""),
                    is_error=bool(block.get("is_error", False)))  # fmt: skip
    return _opaque(kind, block, role)  # images, documents, thinking, MCP and server tool results, ...


def _openai_parts_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(
            str(part.get("text", "")) for part in content
            if isinstance(part, dict) and part.get("type") in ("input_text", "output_text", "text")
        )  # fmt: skip
    return ""


def _openai_item_text(entry: Any) -> str:
    if isinstance(entry, dict) and entry.get("type", "message") == "message":
        return _openai_parts_text(entry.get("content"))
    return ""


def _openai_item(entry: Any, *, from_request: bool) -> list[Item]:
    if not isinstance(entry, dict):
        return [_opaque("item", entry, "user" if from_request else "assistant")]
    kind = entry.get("type", "message")
    call_id = str(entry.get("call_id") or entry.get("id") or "")
    if kind == "message":
        said = entry.get("role")
        text = _openai_parts_text(entry.get("content"))
        if said not in ("user", "assistant"):  # developer and system messages: the instructions
            return [Item(TEXT, role=SYSTEM, text=text)] if text else [_opaque("message", entry, SYSTEM)]
        if text:
            return [Item(TEXT, role=str(said), text=text)]
        return [_opaque("message", entry, str(said))] if entry.get("content") else []
    if kind == "function_call":
        return [Item(TOOL_CALL, tool_use_id=call_id, name=str(entry.get("name", "unknown")),
                     input=_json_or_text(entry.get("arguments", "")))]  # fmt: skip
    if kind == "custom_tool_call":
        return [Item(TOOL_CALL, tool_use_id=call_id, name=str(entry.get("name", "unknown")),
                     input=entry.get("input", ""))]  # fmt: skip
    if kind == "local_shell_call":
        return [Item(TOOL_CALL, tool_use_id=call_id, name="local_shell", input=entry.get("action", {}))]
    if from_request and kind in ("function_call_output", "custom_tool_call_output", "local_shell_call_output"):
        output = entry.get("output", "")
        return [Item(TOOL_RESULT, tool_use_id=call_id, content=output)]
    if from_request and kind == "agent_message":
        text = _openai_parts_text(entry.get("content"))  # encrypted_content parts are not text: left out
        head = _AGENT_MESSAGE_HEAD.match(text)
        return [Item(AGENT_MESSAGE, text=text[head.end():] if head else text, name=head.group(1) if head else "",
                     author=str(entry.get("author", "")), recipient=str(entry.get("recipient", "")))]  # fmt: skip
    if from_request and kind == "additional_tools":
        return []  # tool declarations (Codex 0.169), counted with the request's tools, not conversation
    role = _request_side_role(kind) if from_request else "assistant"
    return [_opaque(kind, entry, role)]  # shell_call, apply_patch_call, mcp_call, item_reference, reasoning, ...


# -- responses ---------------------------------------------------------------------------


def unparsed_response(body: bytes) -> Item:
    """A successful reply whose body yields nothing the parser knows (not the stream it expects, or a shape it does not
    read): recorded as an error entry with the whole body, never as an empty reply."""
    return Item(OPAQUE, role="assistant", is_error=True,
                text="[unparsed response] " + body.decode("utf-8", errors="replace"))  # fmt: skip


def parse_response(provider: str, content_type: str | None, body: bytes, *,
                   call_counts: tuple[tuple[str, int], ...] = ()) -> ParsedResponse:  # fmt: skip
    """``call_counts`` (Code Assist): the request's calls per name, so a new call without an id gets the next one."""
    if not body:
        return ParsedResponse("unknown", ())
    if (content_type and "text/event-stream" in content_type) or body.lstrip().startswith((b"event:", b"data:", b":")):
        events = _sse_events(body)
        if provider == "anthropic":
            return _anthropic_sse(events)
        if provider == "openai":
            return _openai_sse(events)
        if provider == "google":
            return _google_response(events, dict(call_counts))
        return ParsedResponse("unknown", ())
    parsed = _loads(body)
    if not isinstance(parsed, dict):
        return ParsedResponse("unknown", ())
    if provider == "google":
        return _google_response([parsed], dict(call_counts))
    model = str(parsed.get("model", "unknown"))
    if provider == "anthropic":
        content = parsed.get("content")
        blocks = content if isinstance(content, list) else []
        items = tuple(i for b in blocks if (i := _anthropic_block(b, "assistant")) is not None)
        return ParsedResponse(model, items, anthropic_usage(parsed.get("usage")))
    if provider == "openai":
        output = parsed.get("output")
        entries = output if isinstance(output, list) else []
        items = tuple(i for e in entries for i in _openai_item(e, from_request=False))
        return ParsedResponse(model, items, openai_usage(parsed.get("usage")))
    return ParsedResponse(model, ())


_SSE_LINE_END = re.compile(r"\r\n|\r|\n")


def _sse_events(body: bytes) -> list[dict[str, Any]]:
    """The JSON object of each SSE event: its ``data:`` lines joined by newlines, up to a blank line."""
    events: list[dict[str, Any]] = []
    data: list[str] = []
    for line in [*_SSE_LINE_END.split(body.decode("utf-8", errors="replace")), ""]:
        if line.startswith("data:"):
            data.append(line[6:] if line.startswith("data: ") else line[5:])
        elif not line and data:
            payload = "\n".join(data).strip()
            data.clear()
            event = _loads(payload) if payload != "[DONE]" else None
            if isinstance(event, dict):
                events.append(event)
    return events


def _anthropic_sse(events: list[dict[str, Any]]) -> ParsedResponse:
    model = "unknown"
    blocks: dict[int, dict[str, Any]] = {}
    usage: dict[str, Any] | None = None  # message_start's, updated by each message_delta (cumulative counts)
    for event in events:
        kind = event.get("type")
        if kind == "message_start" and isinstance(event.get("message"), dict):
            model = str(event["message"].get("model", model))
            if isinstance(event["message"].get("usage"), dict):
                usage = dict(event["message"]["usage"])
        elif kind == "message_delta" and isinstance(event.get("usage"), dict):
            usage = {**(usage or {}), **{k: v for k, v in event["usage"].items() if v is not None}}
        elif kind == "content_block_start" and isinstance(event.get("content_block"), dict):
            index = event.get("index")
            block = dict(event["content_block"])
            block["_json"] = ""
            blocks[int(index) if isinstance(index, int) else len(blocks)] = block
        elif kind == "content_block_delta" and isinstance(event.get("delta"), dict):
            index = event.get("index")
            current = blocks.get(int(index)) if isinstance(index, int) else None
            if current is None:
                continue
            delta = event["delta"]
            if delta.get("type") == "text_delta":
                current["text"] = str(current.get("text", "")) + str(delta.get("text", ""))
            elif delta.get("type") == "thinking_delta":
                current["thinking"] = str(current.get("thinking", "")) + str(delta.get("thinking", ""))
            elif delta.get("type") == "signature_delta":
                current["signature"] = str(current.get("signature", "")) + str(delta.get("signature", ""))
            elif delta.get("type") == "input_json_delta":
                current["_json"] += str(delta.get("partial_json", ""))
    items: list[Item] = []
    for _index, block in sorted(blocks.items()):
        if block.get("type") in ("tool_use", "server_tool_use") and block["_json"]:
            parsed = _loads(block["_json"])
            block["input"] = parsed if parsed is not None else block["_json"]
        item = _anthropic_block(block, "assistant")
        if item is not None:
            items.append(item)
    return ParsedResponse(model, tuple(items), anthropic_usage(usage))


def _openai_sse(events: list[dict[str, Any]]) -> ParsedResponse:
    model = "unknown"
    done: list[Any] = []
    completed: list[Any] | None = None
    usage: Usage | None = None
    for event in events:
        response = event.get("response")
        if isinstance(response, dict) and response.get("model"):
            model = str(response["model"])
        if isinstance(response, dict) and isinstance(response.get("usage"), dict):
            usage = openai_usage(response["usage"])
        kind = event.get("type")
        if kind == "response.output_item.done" and isinstance(event.get("item"), dict):
            done.append(event["item"])
        elif kind in ("response.completed", "response.incomplete") and isinstance(response, dict) \
                and isinstance(response.get("output"), list):  # fmt: skip
            completed = response["output"]
    entries = done if done else (completed or [])
    return ParsedResponse(model, tuple(i for e in entries for i in _openai_item(e, from_request=False)), usage)


def tool_result_text(content: Any) -> str:
    """A tool result's content as text: a string as is, text parts joined, anything else as JSON."""
    if isinstance(content, str):
        return content
    if isinstance(content, list) and all(isinstance(p, dict) and "text" in p for p in content):
        return "\n".join(str(p.get("text", "")) for p in content)
    return json.dumps(content, ensure_ascii=False, default=str)
