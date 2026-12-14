"""Sandbox-facing proxy -> operator process: the narrow RPC across the control plane's privilege split.

The control plane runs as two containers with separate uids (roadmap step 4c): the **proxy** (model proxy,
forward proxy, the secret rules and the credential tripwire; it parses untrusted sandbox traffic) and the
**operator** (supervisor, launcher socket, runner secrets, the state store, the operator API). The proxy only
*reads* what it needs to authorize a request (token checks and sandbox policy snapshots in ``access.db``,
written by the operator). Everything it needs *done* goes through this RPC, which the operator serves on a
Unix socket and which admits only the proxy's uid (``SO_PEERCRED``). Each method is something a compromised
proxy may ask for without gaining operator authority:

``emit_event``        record a security event of a kind the proxy observes (``PROXY_EVENT_KINDS`` only: never a
                      launcher observation, a cutoff, a resume), with the id and time the proxy gave it: an event
                      the operator could not take is kept on the proxy's disk and sent again later, and the
                      operator records each id once
``cut_off``           a ``stop_sandbox`` secret match, naming the matched rules: the operator suspends the
                      sandbox's access and freezes it through the launcher (a compromised proxy can only stop
                      sandboxes)
``ack_cutoff``        the proxy closed its streams and tunnels for a cutoff
``record_exchange``   one proxied model exchange, already parsed and redacted by the proxy, for the run
                      recorder; the operator never parses raw sandbox traffic
``credential_notice`` an upstream refused Histarium's credential ("sign in again"; never a security event)
``refresh_chatgpt``   ask the operator, which owns the ChatGPT login, to refresh it (the proxy reads the
                      sign-in files and cannot write them)
``refresh_google``    the same for the Google sign-in (Antigravity CLI)
``hold``              hold an outbound connection for the operator's decision; the operator decides, records,
                      and enforces single use; the call lasts until it is decided (closing it cancels)

There is no method to resume, thaw, un-suspend or start anything, and there must never be one: only the operator,
through the operator API with a passkey step-up, may resume a frozen sandbox (``docs/security-overview.md``). The
proxy's view of the access tables is a read-only snapshot, so nothing it does can lift a suspension either.

Framing (``control_plane/src/rpc/``): one request per connection, a 4-byte big-endian length then the JSON
of the request (at most ``RPC_SMALL_FRAME_BYTES``); the reply is framed the same way.

``record_exchange`` is the one bulk message, and its bulk never travels as JSON (review N1). A JSON value is a
tree, and trees cost many times their size once parsed (a 12 MiB array of empty objects, some 300 MiB, with the
parser holding the GIL; scalar floods and tiny items do the same), so no contract that carries model traffic as
JSON can be made cheap by bounding shapes one at a time. Instead the exchange is:

1. an *envelope* (``RecordExchange``, at most ``ENVELOPE_MAX_BYTES`` of JSON, at most ``ITEMS_MAX`` items): kinds,
   ids, roles, tool names, short texts inline (``INLINE_MAX`` characters), and for every longer text, tool input
   or tool result a ``Content`` reference to an entry of ``blobs`` (its SHA-256 and length). What the operator
   derives from a tool call (the files an edit names, a shell command, a spawned agent's prompt and label, a
   handback report) is computed by the proxy and sent as bounded fields: the operator never parses tool-input
   JSON from the proxy;
2. the operator's answer: ``Proceed`` when it has admitted the exchange (its rate limit, a live session, room in
   the recorder's queue charged at the exchange's real cost), else an ``RpcError``;
3. then each blob in order as a length-prefixed frame of raw bytes, which the operator hashes as it reads them
   and checks against the envelope (at most ``BLOB_MAX_BYTES`` each, ``EXCHANGE_BLOB_BYTES_MAX`` in all). They are
   never JSON-parsed: texts are decoded as UTF-8, contents go to the run's blob store;
4. the final answer (``Done`` or an ``RpcError``).

The envelope's size cap bounds what parsing it can cost whatever its shape; the parser's own recursion limit
bounds its depth.

An exchange larger than one envelope (more than ``ITEMS_MAX`` items, more than ``EXCHANGE_BLOB_BYTES_MAX`` of
blobs, or an envelope over ``ENVELOPE_MAX_BYTES``) is never cut short: runs keep everything. The proxy sends it as
a sequence of envelopes with one ``exchange_id``, ``part`` 0 to ``parts - 1``, each within the bounds above and
with its own blobs, its items in order, and the same header (sandbox, session, harness, times, model, tool names,
stream key, thread). Every part declares the whole sequence's size (``totals``), so the operator charges and
reserves all of it when part 0 arrives, or refuses it there; it keeps the parts until the last arrives and
records the exchange as one. A part out of order, of another header, or beyond the declared totals, or a
sequence left incomplete, is never recorded.

Nothing a sandbox puts in a request can make the honest proxy leave an exchange out (review M1): every text,
however long, fits as a blob (longer than ``BLOB_MAX_BYTES``: its start, marked), tool names and edited paths
travel as newline-separated text (inline or a blob), lone surrogates are replaced, names longer than ``NAME_MAX``
are cut and marked. An exchange that still cannot be recorded (the recorder's budget, the proxy's queue for that
sandbox full, a sequence the operator dropped) is reported (``record_gap``) and becomes a ``recording_gap``
security event in that sandbox's feed and run timeline, never only a log line.

Why the proxy still sends the whole conversation every time (instead of only what the recorder has not seen):
which items are new is decided by the recorder's bookkeeping in the run (occurrence counts per agent, which
stream and agent a request belongs to, side requests, Codex threads), which is the operator's state and must
stay there; the proxy cannot know it without a second channel back from the operator, and a proxy restart or a
lost answer would make it skip something the run never got. Sending everything in parts keeps the recorder the
only judge of what is new.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, StringConstraints, TypeAdapter, model_validator

from .common import (
    ContractModel,
    Harness,
    ModelProvider,
    Name,
    NonNegativeInt,
    OpaqueId,
    SessionId,
    Sha256Hex,
    Slug,
    Timestamp,
)
from .definitions import MAX_SECRET_RULES, SecretRuleAction
from .operator_api import EgressOperation, ProviderCredential, SecurityEventKind, Severity, StopReason

RPC_SMALL_FRAME_BYTES = 64 * 1024  # replies, and every request but record_exchange's envelope
ENVELOPE_MAX_BYTES = 512 * 1024
ITEMS_MAX = 2_000  # request and response items of one exchange together (a long conversation near its limit)
INLINE_MAX = 256  # characters of a text kept inline in the envelope; a longer one travels as a blob
BLOB_MAX_BYTES = 12 * 1024 * 1024
EXCHANGE_BLOB_BYTES_MAX = 24 * 1024 * 1024
BLOBS_MAX = 2 * ITEMS_MAX
PARTS_MAX = 4096  # envelopes of one exchange (2,000 items each): far beyond what a model request can hold
NAME_MAX = 256

PROXY_EVENT_KINDS = frozenset(
    {
        SecurityEventKind.SECRET_RULE_MATCH,
        SecurityEventKind.PROVIDER_DENIED,
        SecurityEventKind.EGRESS_DENIED,
        SecurityEventKind.CREDENTIAL_REJECTED,
        SecurityEventKind.HELD_REPLY_DISCARDED,
    }
)
"""The only security-event kinds the proxy may record: what it observes at its own port, and a reply it held."""

Summary = Annotated[str, StringConstraints(min_length=1, max_length=2048)]
Detail = Annotated[str, StringConstraints(min_length=1, max_length=512)]
ShortText = Annotated[str, StringConstraints(max_length=512)]


class EmitEvent(ContractModel):
    method: Literal["emit_event"] = "emit_event"
    event_id: OpaqueId  # minted by the proxy, so a resent event is recorded once
    occurred_at: Timestamp  # when the proxy saw it; the operator never takes a time later than its own clock
    sandbox: Slug
    session_id: SessionId | None = None
    kind: SecurityEventKind
    severity: Severity | None = None
    summary: Summary  # already redacted by the proxy (it holds the credential literals)
    rule_name: Name | None = None
    rule_action: SecretRuleAction | None = None

    @model_validator(mode="after")
    def _proxy_kind(self) -> EmitEvent:
        if self.kind not in PROXY_EVENT_KINDS:
            raise ValueError(f"the proxy cannot record {self.kind.value} events")
        return self


CUT_OFF_RULES_MAX = MAX_SECRET_RULES + len(ModelProvider)  # the definition's rules and the credential tripwire's


class CutOff(ContractModel):
    """A ``stop_sandbox`` match: the names of the rules that matched (the definition's, or the credential
    tripwire's ``cp-credential-<provider>``). The operator checks them against the sandbox's definition; nothing
    else from the proxy is shown as the freeze's cause."""

    method: Literal["cut_off"] = "cut_off"
    sandbox: Slug
    session_id: SessionId | None = None
    reason: Literal[StopReason.SECRET_RULE] = StopReason.SECRET_RULE
    rules: tuple[Name, ...] = Field(min_length=1, max_length=CUT_OFF_RULES_MAX)


class AckCutoff(ContractModel):
    method: Literal["ack_cutoff"] = "ack_cutoff"
    cutoff_id: Annotated[int, Field(ge=1, le=2**53 - 1)]
    streams_closed: NonNegativeInt


ShortName = Annotated[str, StringConstraints(max_length=NAME_MAX)]
Inline = Annotated[str, StringConstraints(max_length=INLINE_MAX)]
BlobIndex = Annotated[int, Field(ge=0, lt=BLOBS_MAX)]
Content = Inline | BlobIndex
"""A text kept inline (short), or the index of the blob in ``RecordExchange.blobs`` that carries it."""
Count = Annotated[int, Field(ge=0, le=2**40)]


class BlobRef(ContractModel):
    """A blob that follows the envelope as raw bytes: what it must hash to and how long it is."""

    sha256: Sha256Hex
    size: Annotated[int, Field(ge=1, le=BLOB_MAX_BYTES)]


class ParsedItem(ContractModel):
    """One conversation item the proxy parsed from a model request or response (``proxy_activity.Item``).

    ``text``: a text or agent message. A tool call: ``input`` (its JSON text, stored but never parsed by the
    operator) and what the proxy derived from it (``paths``, ``command``, ``spawn_prompt``, ``spawn_label``,
    ``spawn_task``, ``handback``). A tool result: ``content`` in ``content_format`` and ``result_text`` (its text, for the preview
    and for matching a subagent's answer).
    """

    kind: Literal["text", "tool_call", "tool_result", "agent_message", "opaque"]
    role: Annotated[str, StringConstraints(max_length=32)] = ""
    text: Content = ""
    tool_use_id: ShortName = ""
    name: ShortName = ""
    input: Content = ""
    paths: Content = ""  # the workspace files it names, one per line
    command: Content | None = None
    spawn_prompt: Content | None = None
    spawn_label: ShortName | None = None
    spawn_task: ShortName | None = None
    handback: Content | None = None
    content: Content = ""
    content_format: Literal["text", "json"] = "text"
    result_text: Content = ""
    is_error: bool = False
    author: ShortName = ""
    recipient: ShortName = ""

    def contents(self) -> tuple[Content | None, ...]:
        return (self.text, self.input, self.paths, self.command, self.spawn_prompt, self.handback, self.content,
                self.result_text)  # fmt: skip


class ParsedThread(ContractModel):
    """The Codex thread a request comes from (``proxy_activity.CodexThread``)."""

    thread_id: ShortName
    parent_thread_id: ShortName | None = None
    agent_path: ShortName | None = None


class ParsedCascade(ContractModel):
    """The Antigravity conversation a request comes from (``proxy_activity.GoogleCascade``)."""

    cascade_id: ShortName
    root_cascade_id: ShortName | None = None
    parent_cascade_id: ShortName | None = None
    subagent_type: ShortName | None = None


class ParsedRequest(ContractModel):
    model: ShortName
    items: Annotated[tuple[ParsedItem, ...], Field(max_length=ITEMS_MAX, fail_fast=True)]
    tool_names: Content  # every tool the request offers, one per line
    stream_hint: ShortName | None = None
    first_text_sha256: Sha256Hex  # the stream's identity when there is no hint (``runs/traffic.py``)
    last_items: Count = 0  # of the whole exchange's request items (not only this part's)
    thread: ParsedThread | None = None
    cascade: ParsedCascade | None = None
    request_type: ShortName | None = None  # Code Assist's requestType (``agent``, ``checkpoint``, ...)


class TokenUsage(ContractModel):
    """What the provider reported a reply used (its own count; never the sandbox's)."""

    input_tokens: Count  # all input, prompt-cache reads included
    cached_input_tokens: Count  # of those, read from the provider's prompt cache
    output_tokens: Count  # reasoning included

    @model_validator(mode="after")
    def _cached_within_input(self) -> TokenUsage:
        if self.cached_input_tokens > self.input_tokens:
            raise ValueError("cached_input_tokens exceeds input_tokens")
        return self

    @property
    def counted(self) -> int:
        """What a run budget counts (``definitions.RunBudget``): input not read from the cache, plus output."""
        return self.input_tokens - self.cached_input_tokens + self.output_tokens


class ParsedResponse(ContractModel):
    model: ShortName
    items: Annotated[tuple[ParsedItem, ...], Field(max_length=ITEMS_MAX, fail_fast=True)]
    usage: TokenUsage | None = None  # on the last part only; None when the reply reported none (a cut stream)


class SequenceTotals(ContractModel):
    """The whole exchange's size, declared by every part: what the operator reserves when part 0 arrives."""

    items: Count
    envelope_bytes: Count
    content_bytes: Count  # the size of every blob reference, counted once per reference


class RecordExchange(ContractModel):
    """A forwarded ``/v1/messages``, ``/v1/responses`` or Code Assist generate exchange, parsed and redacted (every
    string) by the proxy:
    the envelope; ``blobs`` follow it as raw frames (module docstring)."""

    method: Literal["record_exchange"] = "record_exchange"
    exchange_id: OpaqueId
    part: Annotated[int, Field(ge=0, lt=PARTS_MAX)] = 0
    parts: Annotated[int, Field(ge=1, le=PARTS_MAX)] = 1
    totals: SequenceTotals | None = None  # set exactly when parts > 1
    sandbox: Slug
    session_id: SessionId
    harness: Harness
    request_at: Timestamp
    response_at: Timestamp | None = None
    request: ParsedRequest
    response: ParsedResponse | None = None  # None: refused upstream, or the stream was cut
    held: Literal["delivered", "discarded"] | None = None  # the reply was held during a freeze, then delivered or not
    blobs: Annotated[tuple[BlobRef, ...], Field(max_length=BLOBS_MAX, fail_fast=True)] = ()

    @model_validator(mode="after")
    def _bounded(self) -> RecordExchange:
        if self.part >= self.parts:
            raise ValueError("part is not below parts")
        if (self.totals is not None) != (self.parts > 1):
            raise ValueError("totals are declared exactly when there are several parts")
        if self.totals is not None and (self.item_count == 0 or self.parts > self.totals.items):
            raise ValueError("every part of several carries an item")  # so the totals bound the parts too
        items = self.request.items + (self.response.items if self.response is not None else ())
        if len(items) > ITEMS_MAX:
            raise ValueError(f"more than {ITEMS_MAX} items in one exchange")
        if sum(b.size for b in self.blobs) > EXCHANGE_BLOB_BYTES_MAX:
            raise ValueError("the blobs are larger than one exchange may be")
        if len({b.sha256 for b in self.blobs}) != len(self.blobs):
            raise ValueError("a blob is listed twice")
        referenced: set[int] = set()
        for value in (self.request.tool_names, *(v for item in items for v in item.contents())):
            if isinstance(value, int) and not isinstance(value, bool):
                if value >= len(self.blobs):
                    raise ValueError("an item refers to a blob that is not listed")
                referenced.add(value)
        if len(referenced) != len(self.blobs):  # every blob is named, so what is held is what is charged
            raise ValueError("a blob is listed that nothing refers to")
        return self

    @property
    def item_count(self) -> int:
        return len(self.request.items) + (len(self.response.items) if self.response is not None else 0)

    def content_bytes(self) -> int:
        """The bytes its items reference: each blob's size once per reference (what decoding and writing them
        can cost, review B1). Every listed blob is referenced at least once (the validator), so this is never less
        than the blobs' own size."""
        total = 0
        for item in self.request.items + (self.response.items if self.response is not None else ()):
            for value in item.contents():
                if isinstance(value, int) and not isinstance(value, bool):
                    total += self.blobs[value].size
        tool_names = self.request.tool_names
        if isinstance(tool_names, int) and not isinstance(tool_names, bool):
            total += self.blobs[tool_names].size
        return total


class RecordGap(ContractModel):
    """An exchange the proxy could not get recorded (the recorder's budget, its own queue for that sandbox full,
    the operator unreachable for long): a ``recording_gap`` event in that sandbox's feed and run timeline; an
    open sequence of that exchange is dropped."""

    method: Literal["record_gap"] = "record_gap"
    sandbox: Slug
    session_id: SessionId | None = None
    exchange_id: OpaqueId | None = None
    request_at: Timestamp
    reason: Detail

class CredentialNotice(ContractModel):
    method: Literal["credential_notice"] = "credential_notice"
    provider: ModelProvider
    credential: ProviderCredential


class RefreshChatGpt(ContractModel):
    """``used_sha256``: the access token the proxy used (SHA-256 hex), so a token already replaced is not refreshed
    again; ``force``: the upstream refused it (else: it is about to expire)."""

    method: Literal["refresh_chatgpt"] = "refresh_chatgpt"
    used_sha256: Sha256Hex
    force: bool


class RefreshGoogle(ContractModel):
    """As ``RefreshChatGpt``, for the control plane's Google sign-in."""

    method: Literal["refresh_google"] = "refresh_google"
    used_sha256: Sha256Hex
    force: bool


class Hold(ContractModel):
    method: Literal["hold"] = "hold"
    sandbox: Slug
    session_id: SessionId
    operation: EgressOperation


RpcRequest = Annotated[
    EmitEvent | CutOff | AckCutoff | RecordExchange | RecordGap | CredentialNotice | RefreshChatGpt | RefreshGoogle
    | Hold,
    Field(discriminator="method"),
]
RPC_REQUEST: TypeAdapter[RpcRequest] = TypeAdapter(RpcRequest)


def encode_envelope(exchange: RecordExchange) -> bytes:
    """A ``record_exchange`` envelope as sent: without the fields at their defaults (most of every item), so even
    ``ITEMS_MAX`` items and their blob references stay well inside ``ENVELOPE_MAX_BYTES``."""
    body = exchange.model_dump_json(exclude_defaults=True).encode()
    return b'{"method":"record_exchange",' + body[1:]


def parse_rpc_request(raw: bytes) -> EmitEvent | CutOff | AckCutoff | RecordExchange | RecordGap | \
        CredentialNotice | RefreshChatGpt | RefreshGoogle | Hold:  # fmt: skip
    """Parse one request frame strictly. Raises ``pydantic.ValidationError``."""
    return RPC_REQUEST.validate_json(raw)


# -- replies ------------------------------------------------------------------------------------


class Done(ContractModel):
    ok: Literal[True] = True


class Proceed(ContractModel):
    """``record_exchange``: the envelope is admitted; send the blobs."""

    proceed: Literal[True] = True


class CutOffDone(ContractModel):
    ok: Literal[True] = True
    cutoff_id: Annotated[int, Field(ge=1)] | None  # None: the store could not record it (the freeze still runs)


class RefreshDone(ContractModel):
    ok: Literal[True] = True
    outcome: Literal["current", "refreshed", "refused", "unreachable", "no_login"]
    reason: ShortText | None = None


class HoldDone(ContractModel):
    ok: Literal[True] = True
    outcome: Literal["approved", "denied", "expired", "canceled", "disabled", "refused"]
    reason: ShortText | None = None  # for "refused": why the request could not be held


class RpcError(ContractModel):
    ok: Literal[False] = False
    error: Literal["invalid_request", "refused", "unavailable"]
    detail: ShortText = ""

