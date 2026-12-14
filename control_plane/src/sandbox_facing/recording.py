"""Parsing and redacting a forwarded model exchange for the run recorder, in the proxy (roadmap step 4c).

Raw model traffic is untrusted sandbox input, and parsing it is the proxy's job: ``encode_exchange`` parses the
request and the response (``observability.proxy_activity``), redacts every string in them with the sandbox's
policy (its secret rules, the credential tripwire and token shapes: ``SecretPolicy.redactor``), derives what the
recorder needs from tool calls (``runs/tools.py``) and encodes a ``RecordExchange`` envelope plus its blobs: every
text longer than ``INLINE_MAX`` travels as raw bytes, never as JSON (``shared_data/control_plane_rpc.py``). The
operator only validates that strict, typed message and applies the
recorder's bookkeeping to it (``runs/traffic.py``), so a parser compromise is a compromise of the proxy, which
the design already assumes, and the operator never sees an unredacted byte of model traffic.
"""

from __future__ import annotations

import hashlib
import json
import logging
import secrets
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from shared_data.common import Harness
from shared_data.control_plane_rpc import (
    BLOB_MAX_BYTES,
    ENVELOPE_MAX_BYTES,
    EXCHANGE_BLOB_BYTES_MAX,
    INLINE_MAX,
    ITEMS_MAX,
    NAME_MAX,
    BlobRef,
    Content,
    ParsedCascade,
    ParsedItem,
    ParsedRequest,
    ParsedResponse,
    ParsedThread,
    RecordExchange,
    SequenceTotals,
    TokenUsage,
    encode_envelope,
)

from ..observability import proxy_activity
from ..observability.proxy_activity import (
    TOOL_CALL,
    TOOL_RESULT,
    Item,
    parse_request,
    parse_response,
    tool_result_text,
    unparsed_response,
)
from ..runs.tools import HANDBACK_TOOL, SPAWN_TOOLS, edit_paths, handback_text, shell_command, spawn_label, spawn_prompt

logger = logging.getLogger(__name__)

Redact = Callable[[str], str]
RECORDED_PATHS = frozenset({"/v1/messages", "/v1/responses",  # inference only (not count_tokens)
                            "/v1internal:streamGenerateContent", "/v1internal:generateContent"})  # Code Assist
SERVER_SIDE_STATE = ("previous_response_id", "conversation", "prompt", "background")
"""Responses API fields that make the upstream supply or keep conversation the proxy never sees (stored
responses, conversations, prompt templates, background runs). Codex 0.169 sends none of them: refused, so every
forwarded request carries the conversation the recorder records (review 2)."""


def unrecordable(provider: str, path: str, payload: Any) -> str | None:
    """Why a model request may not be forwarded because the recorder could not see what it does; None if it may."""
    if path not in RECORDED_PATHS:
        return None
    if not isinstance(payload, dict):
        return "the request body must be a JSON object"
    if provider == "anthropic" and not isinstance(payload.get("messages"), list):
        return "messages must be a list"
    if provider == "google":
        request = payload.get("request")
        if not isinstance(request, dict) or not isinstance(request.get("contents"), list):
            return "request.contents must be a list"  # its other fields are agy's only (provider_features)
    if provider == "openai":
        if not isinstance(payload.get("input"), (list, str)):
            return "input must be a list or a string"
        used = [name for name in SERVER_SIDE_STATE if payload.get(name) not in (None, False, "", {}, [])]
        if used:
            return f"{', '.join(used)} is not allowed: the conversation must be in the request"
    return None


@dataclass(frozen=True)
class Exchange:
    sandbox: str
    session_id: str
    harness: Harness
    provider: str
    request_body: bytes
    request_at: datetime
    response_type: str | None = None
    response_body: bytes | None = None  # None: no response (refused upstream, or the stream was cut)
    response_status: int | None = None  # the upstream's status, with the body
    response_at: datetime | None = None
    held: Literal["delivered", "discarded"] | None = None  # the reply was held during a freeze, then ...


def redact_json(value: Any, redact: Redact) -> Any:
    """Redact every string in a JSON value (keys included); the structure stays valid JSON."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [redact_json(v, redact) for v in value]
    if isinstance(value, dict):
        return {redact(str(k)): redact_json(v, redact) for k, v in value.items()}
    return value


def clean(text: str) -> str:
    """*text* with lone surrogates (which JSON allows and UTF-8 cannot carry) replaced by U+FFFD (review M1)."""
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return text.encode("utf-16", errors="surrogatepass").decode("utf-16", errors="replace")


_TRUNCATED = "\n[recording: the text went on for {size} bytes in all; only its start is kept]"


class _Blobs:
    """One part's blobs: every text longer than ``INLINE_MAX`` once (by content), in the order they are sent."""

    def __init__(self) -> None:
        self.data: list[bytes] = []
        self.refs: list[BlobRef] = []
        self._index: dict[str, int] = {}
        self.total = 0

    def undo(self, count: int, total: int) -> None:
        """Forget the blobs added after there were *count* (an item moved to the next part)."""
        for ref in self.refs[count:]:
            del self._index[ref.sha256]
        del self.data[count:]
        del self.refs[count:]
        self.total = total

    def content(self, text: str) -> Content:
        text = clean(text)
        if len(text) <= INLINE_MAX:
            return text
        raw = text.encode("utf-8")
        if len(raw) > BLOB_MAX_BYTES:  # never reached by an 8 MiB request; kept, marked, rather than left out
            marker = _TRUNCATED.format(size=len(raw)).encode()
            raw = raw[: BLOB_MAX_BYTES - len(marker)].decode("utf-8", errors="ignore").encode() + marker
        digest = hashlib.sha256(raw).hexdigest()
        index = self._index.get(digest)
        if index is None:
            index = self._index[digest] = len(self.data)
            self.data.append(raw)
            self.refs.append(BlobRef(sha256=digest, size=len(raw)))
            self.total += len(raw)
        return index

    def optional(self, text: str | None) -> Content | None:
        return self.content(text) if text is not None else None


def _key(text: str) -> str:
    """An identifier (a tool-use id, a thread id, a stream key) cut to ``NAME_MAX`` characters with a hash of the
    whole, so two long identifiers never become one (review 8)."""
    text = clean(text)
    if len(text) <= NAME_MAX:
        return text
    return text[: NAME_MAX - 65] + "~" + hashlib.sha256(text.encode()).hexdigest()


def _short(text: str) -> str:
    """A name cut to ``NAME_MAX`` characters, marked when it was longer (review M1)."""
    text = clean(text)
    return text if len(text) <= NAME_MAX else text[: NAME_MAX - 1] + "\u2026"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="surrogateescape")).hexdigest()


def _lines(values: Iterable[str]) -> str:
    """Names or paths one per line (a line break inside one would split it: replaced by a space)."""
    return "\n".join(clean(v).replace("\n", " ").replace("\r", " ") for v in values)


def _item(item: Item, redact: Redact, blobs: _Blobs) -> ParsedItem:
    common: dict[str, Any] = {
        "kind": item.kind, "role": item.role[:32], "text": blobs.content(redact(item.text)),
        "tool_use_id": _key(redact(item.tool_use_id)), "name": _short(redact(item.name)),
        "is_error": item.is_error, "author": _key(redact(item.author)), "recipient": _key(redact(item.recipient)),
    }  # fmt: skip
    if item.kind == TOOL_CALL:
        tool_input = redact_json(item.input, redact)
        name = redact(item.name)
        if not common["tool_use_id"]:  # the recorder keys calls by id: derive one from the call itself
            common["tool_use_id"] = _sha(name + json.dumps(tool_input, sort_keys=True, default=str))
        fields = SPAWN_TOOLS.get(name)
        label = spawn_label(tool_input)
        task = tool_input.get("task_name") if isinstance(tool_input, dict) else None
        return ParsedItem(
            **common,
            input=blobs.content(json.dumps(tool_input, ensure_ascii=False, default=str)),
            paths=blobs.content(_lines(edit_paths(name, tool_input))),
            command=blobs.optional(shell_command(name, tool_input)),
            spawn_prompt=blobs.optional(spawn_prompt(tool_input, fields) if fields else None),
            spawn_label=_short(label) if label is not None else None,
            spawn_task=_short(task.strip()) if isinstance(task, str) and task.strip() else None,
            handback=blobs.content(handback_text(tool_input)) if name == HANDBACK_TOOL else None,
        )
    if item.kind == TOOL_RESULT:
        content = redact_json(item.content, redact)
        is_text = isinstance(content, str)
        return ParsedItem(
            **common,
            content=blobs.content(content if is_text else json.dumps(content, ensure_ascii=False, default=str)),
            content_format="text" if is_text else "json",
            result_text=blobs.content(tool_result_text(content)),
        )
    return ParsedItem(**common)


_PART_ROOM = ENVELOPE_MAX_BYTES - 16 * 1024  # what one part's items and blob references may take, with a margin
_BLOB_REF_BYTES = 100  # one blob reference in an envelope, at most


@dataclass
class _Part:
    request: list[ParsedItem]
    response: list[ParsedItem]
    blobs: _Blobs
    size: int
    tool_names: Content = ""


def _token_usage(usage: proxy_activity.Usage | None) -> TokenUsage | None:
    if usage is None:
        return None
    cap = 2**40  # control_plane_rpc.Count
    return TokenUsage(input_tokens=min(usage.input_tokens, cap),
                      cached_input_tokens=min(usage.cached_input_tokens, cap),
                      output_tokens=min(usage.output_tokens, cap))  # fmt: skip


def build_exchange(exchange: Exchange, redact: Redact) -> list[tuple[RecordExchange, list[bytes]]] | None:
    """The redacted, parsed exchange as one envelope with its blobs, or several (``part`` 0 to ``parts - 1``) when
    it is larger than one may be: none of it is left out. None when the request is not a conversation the recorder
    understands. Whatever a request holds, it fits (module docstring of ``shared_data.control_plane_rpc``)."""
    request = parse_request(exchange.provider, exchange.request_body)
    if request is None:
        return None
    response = None
    if exchange.response_body is not None:
        response = parse_response(exchange.provider, exchange.response_type, exchange.response_body,
                                  call_counts=request.call_counts)  # fmt: skip
        if exchange.response_status == 200 and exchange.response_body.strip() and not response.items:
            response = proxy_activity.ParsedResponse(response.model, (unparsed_response(exchange.response_body),),
                                                     response.usage)  # fmt: skip
    thread = request.thread
    cascade = request.cascade
    tool_names = _lines(redact(n) for n in request.tool_names)
    header = ParsedRequest(
        model=_short(redact(request.model)),
        items=(),
        tool_names="",
        stream_hint=_key(redact(request.stream_hint)) if request.stream_hint is not None else None,
        first_text_sha256=_sha(clean(redact(request.first_text))),
        last_items=request.last_items,
        thread=ParsedThread(
            thread_id=_key(redact(thread.thread_id)),
            parent_thread_id=_key(redact(thread.parent_thread_id)) if thread.parent_thread_id is not None
            else None,
            agent_path=_key(redact(thread.agent_path)) if thread.agent_path is not None else None,
        ) if thread is not None else None,
        cascade=ParsedCascade(
            cascade_id=_key(redact(cascade.cascade_id)),
            root_cascade_id=_key(redact(cascade.root_cascade_id)) if cascade.root_cascade_id is not None else None,
            parent_cascade_id=_key(redact(cascade.parent_cascade_id)) if cascade.parent_cascade_id is not None
            else None,
            subagent_type=_short(redact(cascade.subagent_type)) if cascade.subagent_type is not None else None,
        ) if cascade is not None else None,
        request_type=_short(redact(request.request_type)) if request.request_type is not None else None,
    )  # fmt: skip
    room = _PART_ROOM - len(header.model_dump_json(exclude_defaults=True)) - 2 * _BLOB_REF_BYTES - 4 * NAME_MAX

    def new_part() -> _Part:
        blobs = _Blobs()
        names = blobs.content(tool_names)  # every part carries them (inline, or its own blob)
        return _Part([], [], blobs, _BLOB_REF_BYTES if isinstance(names, int) else len(names), names)

    parts: list[_Part] = [new_part()]
    sources = [(False, i) for i in request.items] + [(True, i) for i in (response.items if response else ())]
    for from_response, raw in sources:
        part = parts[-1]
        blobs_before = (len(part.blobs.refs), part.blobs.total)
        item = _item(raw, redact, part.blobs)
        added = len(part.blobs.refs) - blobs_before[0]
        cost = len(item.model_dump_json(exclude_defaults=True)) + _BLOB_REF_BYTES * added
        full = (len(part.request) + len(part.response) >= ITEMS_MAX or part.size + cost > room
                or part.blobs.total > EXCHANGE_BLOB_BYTES_MAX)  # fmt: skip
        if full and (part.request or part.response):
            part.blobs.undo(*blobs_before)
            part = new_part()
            parts.append(part)
            item = _item(raw, redact, part.blobs)
            cost = len(item.model_dump_json(exclude_defaults=True)) + _BLOB_REF_BYTES * (len(part.blobs.refs) - 1)
        (part.response if from_response else part.request).append(item)
        part.size += cost
    exchange_id = secrets.token_hex(16)

    def envelopes(totals: SequenceTotals | None) -> list[RecordExchange]:
        built: list[RecordExchange] = []
        for n, part in enumerate(parts):
            last = n == len(parts) - 1
            has_response = response is not None and (part.response or last)
            built.append(RecordExchange(
                exchange_id=exchange_id, part=n, parts=len(parts), totals=totals,
                sandbox=exchange.sandbox, session_id=exchange.session_id, harness=exchange.harness,
                request_at=exchange.request_at, response_at=exchange.response_at if response is not None else None,
                held=exchange.held,
                request=header.model_copy(update={"items": tuple(part.request), "tool_names": part.tool_names}),
                response=ParsedResponse(model=_short(redact(response.model)), items=tuple(part.response),
                                        usage=_token_usage(response.usage) if last else None)
                if has_response and response is not None else None,
                blobs=tuple(part.blobs.refs),
            ))  # fmt: skip
        return built

    items = sum(len(p.request) + len(p.response) for p in parts)
    placeholder = SequenceTotals(items=items, envelope_bytes=0, content_bytes=0) if len(parts) > 1 else None
    built = envelopes(placeholder)
    if len(built) > 1:  # every part declares the whole sequence, so the operator can reserve it at part 0
        size = sum(len(encode_envelope(e)) for e in built) + 256 * len(built)  # the totals' own bytes
        totals = SequenceTotals(items=sum(e.item_count for e in built), envelope_bytes=size,
                                content_bytes=sum(e.content_bytes() for e in built))  # fmt: skip
        built = envelopes(totals)
    return [(envelope, part.blobs.data) for envelope, part in zip(built, parts, strict=True)]


def encode_exchange(exchange: Exchange, redact: Redact) -> tuple[str, list[tuple[bytes, list[bytes]]]] | None:
    """``build_exchange`` as its exchange id and its envelope frames with their blobs, in order; None when there is
    nothing to record."""
    built = build_exchange(exchange, redact)
    if built is None:
        return None
    return built[0][0].exchange_id, [(encode_envelope(envelope), blobs) for envelope, blobs in built]
