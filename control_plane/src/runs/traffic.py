"""Recording proxied model traffic into a run: messages, tool calls and results, agents (operator process).

``record_exchange`` runs on the operator's recorder thread (``recorder.py``) for
every forwarded ``/v1/messages`` (Claude Code), ``/v1/responses`` (Codex) or Code
Assist ``streamGenerateContent`` / ``generateContent`` (Antigravity CLI) request,
with its response when one came back. It never sees raw traffic: the
proxy parsed the exchange (``observability.proxy_activity``) and redacted every
string in it (the sandbox's secret rules, the credential tripwire and token
shapes) before sending it as a strict ``RecordExchange`` envelope plus raw blobs
over the RPC (``sandbox_facing/recording.py``). Here the blobs are decoded as
UTF-8 text (never parsed as JSON), every text is redacted again with the
sandbox's own rules (``resolve``), and this module does the bookkeeping on that
typed data. What a tool call says (edited files, shell commands, spawn prompts,
handback reports) comes from the proxy (``runs/tools.py``); a tool call's input
is stored as its JSON text (``ToolCallPayload``), never parsed here (review N1).
Fingerprints and matches below therefore work on redacted text, which is the
same text every time a request repeats it.

**Which agent a request belongs to.** A session's traffic mixes several request
streams: the main conversation, subagents and the harness's side requests.
Each request is judged on its own first:

- a **side request** goes to the session's **utility** agent: one that offers
  no tools (titles, summaries), or whose final user message is a known side
  prompt (Claude Code's away recap, Codex's title prompt:
  ``SIDE_REQUEST_PREFIXES``). Only its final message and the response are
  recorded (a recap re-sends the whole conversation). Side requests never
  claim a stream: older Codex sent its tool-less title request with the same
  ``prompt_cache_key`` as the main conversation; Codex 0.169 runs it as a
  hidden thread of its own, which may still offer tools. "Offers no tools"
  counts the tools declared anywhere in the request: Codex 0.169 declares them
  only in an ``additional_tools`` input item, never in ``tools``
  (``proxy_activity.parse_request``); taking those requests for tool-less ones
  once sent the whole Codex conversation to the utility agent, and since a
  side request keeps only its final input item, only the user's prompts and
  tool results were recorded, never the tool calls. Antigravity names its side
  requests: ``requestType`` ``checkpoint`` (the conversation's title),
  ``agent_monitoring`` and ``web_search`` (its ``search_web`` tool's own model
  call) go to the utility agent (``UTILITY_REQUEST_TYPES``).

Every other request belongs to a stream, keyed by the client's conversation key
when it sends one (Codex's thread id from ``client_metadata``, else its
``prompt_cache_key``), else by the text of the conversation's first message,
which stays the same for every turn of one conversation. A new stream is:

1. a **spawned Codex thread** (``subagent``, ``inferred``) when the request names
   a parent thread (``proxy_activity.CodexThread``): parent = the agent of the
   parent thread's stream, ``parent_tool_use_id`` = that agent's not yet linked
   ``spawn_agent`` call whose ``task_name`` is the last part of the thread's
   agent path, label = the task name (see "Codex threads" below);
2. a **subagent** (``inferred``) when one of its user messages contains the
   ``prompt`` of a spawning tool call (Claude Code ``Task``/``Agent``, Codex
   ``spawn_agent``) not yet linked: parent = the agent that made the call,
   ``parent_tool_use_id`` = that call;
3. the **session's main conversation** when the session's main stream is not
   known yet, or it offers the same tool set as the main one (a compaction
   restarts the conversation with a new first message);
4. an **unlinked subagent** of the session (``inferred``) otherwise.

**Antigravity cascades** (agy 1.5.23). Every request of an agent carries its
conversation in ``request.labels``: ``cascade_id`` is the stream key; a
subagent's request also names its ``parent_cascade_id`` and ``subagent_type``
(``self``, ``research``). A new stream naming a parent is a ``subagent``
(``inferred``) of the parent cascade's agent, linked to that agent's unlinked
``invoke_subagent`` call whose ``Prompt`` its first message carries (agy delivers
the task as a ``<SYSTEM_MESSAGE>``), else to its oldest unlinked one, labelled
with the subagent type. agy's hooks report the same subagent: ``SessionStart``
and ``Stop`` of its cascade (``subagent_started`` / ``subagent_finished``, the
cascade id as ``harness_agent_id``; ``report_cascade_agent``). Both name one agent,
whose id is derived from the session and the cascade id, so whichever is recorded
first makes it: the hook a ``reported`` subagent of the session, which the traffic
then links (parent, spawning call, label; ``inferred``); the traffic an inferred one,
which the hook only marks as reported. Only the hook's ``Stop`` ends it (observed,
not inferred); a ``SessionStart`` after it runs it again (agy revives a subagent
that is sent a new message) until the next ``Stop``.

agy delivers agent messages to an agent as a user turn holding one
``<SYSTEM_MESSAGE>`` with ``[Message] timestamp=... sender=<sender> priority=...
content=...`` (``AGY_MESSAGE``). A subagent's ``send_message`` to its parent arrives
with ``sender=<its cascade id>``; one that goes idle without sending anything is
reported by agy with ``sender=system`` and "Subagent <cascade id> has gone idle.
This was the subagent's most recent response: ..." (``AGY_SUBAGENT_IDLE``). Either
is linked (``from_agent_id``) to that subagent when it is a subagent of the
receiving agent; neither ends it. A subagent's task, from its parent, is its
prompt and is never linked. Every other ``sender=system`` message is agy's own
notice to the model (such as "[Notice] All your subagents and background tasks
have been stopped due to server restart", which it adds when a conversation
continues in a new agy process) and is recorded as a ``system`` message, never
linked and never taken for the operator's prompt.

**Codex threads** (0.169, multi-agent v2). ``spawn_agent`` (``{"task_name",
"message"}``; the message is usually encrypted) starts a thread of its own in
the same Codex process, with the same session token and the same
``prompt_cache_key`` as its parent, and by default a copy of the parent's
history (its user messages and final answers). Only ``client_metadata`` tells
the threads apart (``thread_id``, ``x-codex-parent-thread-id``, the
``agent_name`` in ``x-codex-turn-metadata``). A spawned thread's requests are
recorded from its task message on (the ``agent_message`` addressed to its agent
path): the copied history before it is the parent's, not the subagent's. The
task message is recorded as the subagent's user message only when its payload
is plaintext (code mode); an encrypted payload is never decrypted. When the
thread finishes, Codex delivers its final answer to the parent as an
``agent_message`` of type ``FINAL_ANSWER`` from the thread's agent path; the
parent's request carrying it ends the subagent (``reason`` ``final_answer``, at
the subagent's last entry, its final answer) and the payload is recorded on the
parent as a user message linked to it (``from_agent_id``). ``wait_agent``'s
result ("Wait completed.") carries nothing about which thread finished.

**How a subagent ends.** Current Claude Code runs subagents in the background:
the spawning call's result arrives at once ("started"), and the subagent ends by
calling ``SubagentHandback`` (its input is the final report; no result comes
back). That call ends the subagent (``agent_ended`` with
``handback_tool_use_id``), and the parent's later user message that delivers
the report ("Another Claude session sent a message: ...") is linked to it
(``MessagePayload.from_agent_id``) when it contains the report's text. A
foreground subagent (older Claude Code, Codex) ends when the spawning call's
result contains the subagent's last answer (``result_tool_use_id``).

**Shell calls** (Bash, shell, exec_command ...) have their command text kept
(redacted) in ``shell_calls``, so ``workspace.py`` can attribute shell edits
and commits. Codex's code mode (0.169) makes one freeform ``exec`` call whose
input is JavaScript calling the real tools as ``tools.<name>(...)``
(``tools.exec_command({cmd: "..."})``, ``tools.apply_patch(`...`)``): the call
is recorded with the script as its input, the commands of the shell tools it
calls go to ``shell_calls`` and the files its patches name to ``tool_paths``
(``nested_calls`` reads string literals and string-valued object fields; a
command it cannot read keeps the whole script).

The main agent's id is the Histarium session id; others get ids derived from the
session and the stream.

**What is new since the agent's previous request.** Each request repeats the
whole conversation; only what the agent has not been recorded seeing yet is
written. Tool calls and results are keyed by their tool-use id (each once per
agent). Text outputs are keyed by role and content: the ``seen`` table counts,
per agent and fingerprint, how many occurrences were recorded. In a request the
k-th occurrence of a text is new only if fewer than k+1 were recorded; a model
response always adds one. So history re-sent unchanged adds nothing; an edited
or new message is new content; a compaction that keeps some old messages
re-records none of them; a message repeated word for word (``continue``) is
recorded each time it is added. The limit: after a compaction drops earlier
copies, a later identical message is taken as already seen until it occurs more
often than before. The bookkeeping lives in the run's database, so it survives
a restart of the sandbox-facing process.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from shared_data.common import Harness
from shared_data.control_plane_rpc import Content, ParsedCascade, ParsedItem, ParsedThread, RecordExchange
from shared_data.operator_api import validate_workspace_path
from shared_data.runs import (
    TOOL_INPUT_PREVIEW_CHARS,
    TOOL_RESULT_PREVIEW_CHARS,
    AgentEndedPayload,
    AgentRole,
    AgentStartedPayload,
    EntryKind,
    LinkProvenance,
    MessagePayload,
    MessageRole,
    Provenance,
    ResponseHeldPayload,
    ToolCallPayload,
    ToolResultPayload,
)

from ..clock import from_text, to_text
from ..observability.proxy_activity import AGENT_MESSAGE, OPAQUE, TEXT, TOOL_CALL, TOOL_RESULT
from .rundb import RunDb
from .tools import HANDBACK_TOOL

FINAL_ANSWER = "FINAL_ANSWER"  # Codex: the agent_message type that delivers a finished thread's answer
HANDBACK_MESSAGE_PREFIX = "Another Claude session sent a message:"
SIDE_REQUEST_PREFIXES = (
    "The user stepped away and is coming back. Recap",  # Claude Code's away recap
    "Generate a concise, single-line task title",  # Codex's thread title
)
UTILITY_REQUEST_TYPES = frozenset({"checkpoint", "agent_monitoring", "web_search"})  # Antigravity's side requests
# agy 1.5.23's agent message, one per user turn ("[Message] %ssender=%s priority=%s content=%s" in its binary)
AGY_MESSAGE = re.compile(
    r"The following is a <SYSTEM_MESSAGE> not actually sent by the user\.[^\n]*\n\n<SYSTEM_MESSAGE>\n"
    r"\[Message\] (?:timestamp=\S+ )?sender=(?P<sender>\S{1,256}) priority=\S+ content=(?P<content>.*)",
    re.DOTALL,
)
AGY_SYSTEM_SENDER = "system"
AGY_SUBAGENT_IDLE = re.compile(r"Subagent (\S{1,256}) has gone idle\. This was the subagent's most recent response: ")
_OBSERVED = Provenance.OBSERVED.value
_REPORTED = Provenance.REPORTED.value


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="surrogateescape")).hexdigest()


def derived_agent_id(session_id: str, what: str) -> str:
    return _sha(f"{session_id}\0{what}")[:32]


def cascade_agent_id(session_id: str, cascade_id: str) -> str:
    """The agent of an Antigravity subagent's cascade: the id its stream (``hint:<cascade id>``) derives, so its
    traffic and its hooks name the same agent."""
    return derived_agent_id(session_id, f"hint:{cascade_id}")


def report_cascade_agent(cur: sqlite3.Cursor, *, session_id: str, cascade_id: str, started: bool,
                         at: datetime) -> None:  # fmt: skip
    """An Antigravity subagent's ``SessionStart`` or ``Stop`` hook (see "Antigravity cascades" in the module
    docstring): the agent its traffic is recorded under, made here if the traffic has not made it yet (a ``reported``
    subagent of the session), with a ``reported`` ``agent_started`` / ``agent_ended`` entry. A start keeps the earlier
    of the two start times and runs an ended agent again (agy revives a subagent that is sent a new message); a stop
    ends it."""
    agent = cascade_agent_id(session_id, cascade_id)
    stamp = to_text(at)
    payload: AgentStartedPayload | AgentEndedPayload
    if started:
        cur.execute(
            "INSERT OR IGNORE INTO agents (agent_id, session_id, role, parent_agent_id, link, harness, started_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (agent, session_id, AgentRole.SUBAGENT.value, session_id, LinkProvenance.REPORTED.value,
             Harness.ANTIGRAVITY.value, stamp),
        )  # fmt: skip
        cur.execute("UPDATE agents SET started_at = ? WHERE agent_id = ? AND started_at > ?", (stamp, agent, stamp))
        cur.execute("UPDATE agents SET ended_at = NULL WHERE agent_id = ? AND ended_at <= ?", (agent, stamp))
        row = cur.execute("SELECT parent_agent_id FROM agents WHERE agent_id = ?", (agent,)).fetchone()
        payload = AgentStartedPayload(agent_id=agent, session_id=session_id, role=AgentRole.SUBAGENT,
                                      parent_agent_id=row["parent_agent_id"], link=LinkProvenance.REPORTED,
                                      harness=Harness.ANTIGRAVITY, reported_agent_id=cascade_id)  # fmt: skip
    else:
        cur.execute("UPDATE agents SET ended_at = ? WHERE agent_id = ?", (stamp, agent))
        payload = AgentEndedPayload(agent_id=agent, session_id=session_id, link=LinkProvenance.REPORTED,
                                    reported_agent_id=cascade_id)  # fmt: skip
    RunDb.append(cur, at=stamp, agent_id=agent, provenance=_REPORTED, payload=payload)


Redact = Callable[[str], str]


@dataclass(frozen=True)
class Item:
    """A ``ParsedItem`` with its blobs decoded and every text redacted again (``resolve``)."""

    kind: str
    role: str = ""
    text: str = ""
    tool_use_id: str = ""
    name: str = ""
    input: str = ""
    paths: tuple[str, ...] = ()
    command: str | None = None
    spawn_prompt: str | None = None
    spawn_label: str | None = None
    spawn_task: str | None = None
    handback: str | None = None
    content: str = ""
    content_format: str = "text"
    result_text: str = ""
    is_error: bool = False
    author: str = ""
    recipient: str = ""


@dataclass(frozen=True)
class Request:
    items: tuple[Item, ...]
    tool_names: tuple[str, ...]
    stream_hint: str | None
    first_text_sha256: str
    last_items: int
    thread: ParsedThread | None
    cascade: ParsedCascade | None = None
    request_type: str | None = None


def _paths(paths: str) -> tuple[str, ...]:
    """The proxy's paths (one per line) that are workspace paths (checked again here)."""
    valid: list[str] = []
    for path in paths.split("\n") if paths else ():
        try:
            valid.append(validate_workspace_path(path))
        except ValueError:
            continue
    return tuple(dict.fromkeys(valid))


def resolve(exchange: RecordExchange, blobs: Sequence[bytes],
            redact: Redact) -> tuple[Request, tuple[Item, ...] | None]:  # fmt: skip
    """The exchange with its blobs decoded as UTF-8 text (never JSON-parsed) and every text redacted again.

    Each blob is decoded and redacted once, and every item that refers to it shares that one string (review B1):
    an envelope whose 2,000 items all name one blob holds one copy, not 2,000. Inline texts are shared the same way.
    """
    decoded: dict[int | str, str] = {}

    def text(value: Content | None) -> str:
        if value is None or value == "":
            return ""
        cached = decoded.get(value)
        if cached is None:
            raw = blobs[value].decode("utf-8", errors="replace") if isinstance(value, int) else value
            cached = decoded[value] = redact(raw)
        return cached

    def optional(value: Content | None) -> str | None:
        return text(value) if value is not None else None

    def item(raw: ParsedItem) -> Item:
        return Item(
            kind=raw.kind, role=raw.role, text=text(raw.text), tool_use_id=redact(raw.tool_use_id),
            name=redact(raw.name), input=text(raw.input), paths=_paths(text(raw.paths)), command=optional(raw.command),
            spawn_prompt=optional(raw.spawn_prompt), spawn_label=optional(raw.spawn_label),
            spawn_task=optional(raw.spawn_task), handback=optional(raw.handback), content=text(raw.content),
            content_format=raw.content_format, result_text=text(raw.result_text), is_error=raw.is_error,
            author=redact(raw.author), recipient=redact(raw.recipient),
        )  # fmt: skip

    request = exchange.request
    resolved = Request(
        items=tuple(item(i) for i in request.items),
        tool_names=tuple(n for n in text(request.tool_names).split("\n") if n),
        stream_hint=redact(request.stream_hint) if request.stream_hint is not None else None,
        first_text_sha256=request.first_text_sha256, last_items=request.last_items, thread=request.thread,
        cascade=request.cascade, request_type=redact(request.request_type) if request.request_type else None,
    )  # fmt: skip
    response = tuple(item(i) for i in exchange.response.items) if exchange.response is not None else None
    return resolved, response


def is_side_request(request: Request) -> bool:
    """A tool-less request, an Antigravity side request by its ``requestType``, or one whose final user message is
    a known side prompt (see the module docstring)."""
    if not request.tool_names or request.request_type in UTILITY_REQUEST_TYPES:
        return True
    tail = request.items[len(request.items) - request.last_items :]
    return any(i.kind == TEXT and i.role == "user" and i.text.strip().startswith(SIDE_REQUEST_PREFIXES) for i in tail)


def _task_name(agent_path: str | None) -> str | None:
    """The task name of a spawned thread's agent path (``/root/python_summary`` -> ``python_summary``)."""
    if not agent_path or agent_path.count("/") < 2:
        return None
    return agent_path.rsplit("/", 1)[-1] or None


def _own_items(request: Request) -> tuple[Item, ...]:
    """A spawned Codex thread's items from its task message on (the history before it is a copy of its parent's)."""
    thread = request.thread
    if thread is None or thread.parent_thread_id is None or not thread.agent_path:
        return request.items
    start = next((n for n, i in enumerate(request.items)
                  if i.kind == AGENT_MESSAGE and i.recipient == thread.agent_path), 0)  # fmt: skip
    return request.items[start:]


def record_exchange(db: RunDb, exchange: RecordExchange, blobs: Sequence[bytes], redact: Redact) -> None:
    """Record one exchange (on the recorder's thread): ``blobs`` are the raw blobs, in the envelope's order."""
    request, response = resolve(exchange, blobs, redact)
    with db.write() as cur:
        writer = _Writer(db, cur, exchange)
        if is_side_request(request):
            agent = writer.utility_agent()
            items = request.items[len(request.items) - request.last_items :]
        else:
            agent = writer.resolve_agent(request)
            items = _own_items(request)
        writer.record(agent, items, at=exchange.request_at, from_response=False)
        if response is not None:
            writer.record(agent, response, at=exchange.response_at or exchange.request_at, from_response=True)
        if exchange.held is not None:  # held during a freeze: delivered on Resume, or discarded at a shut down
            writer._append(exchange.response_at or exchange.request_at, agent,
                           ResponseHeldPayload(delivered=exchange.held == "delivered"))


class _Writer:
    def __init__(self, db: RunDb, cur: sqlite3.Cursor, exchange: RecordExchange) -> None:
        self.db = db
        self.cur = cur
        self.x = exchange
        self.session = exchange.session_id

    def _append(self, at: datetime, agent_id: str | None, payload: Any) -> None:
        RunDb.append(self.cur, at=to_text(at), agent_id=agent_id, provenance=_OBSERVED, payload=payload)

    # -- agents ------------------------------------------------------------------------------

    def _new_agent(self, agent_id: str, *, role: AgentRole, parent: str | None, tool_use_id: str | None,
                   label: str | None, signature: str | None) -> None:  # fmt: skip
        at = self.x.request_at
        self.cur.execute(
            "INSERT OR IGNORE INTO agents (agent_id, session_id, role, parent_agent_id, parent_tool_use_id, link, "
            "label, harness, started_at, signature) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (agent_id, self.session, role.value, parent, tool_use_id, LinkProvenance.INFERRED.value, label,
             self.x.harness.value, to_text(at), signature),
        )  # fmt: skip
        if self.cur.rowcount != 1:
            return
        self._append(at, agent_id, AgentStartedPayload(
            agent_id=agent_id, session_id=self.session, role=role, parent_agent_id=parent,
            parent_tool_use_id=tool_use_id, link=LinkProvenance.INFERRED, label=label, harness=self.x.harness,
        ))  # fmt: skip

    def _session_agent(self) -> sqlite3.Row:
        # The operator process writes the session's agent_started entry when it opens the session; the row may
        # not be there yet (its queue is separate), so make sure it exists.
        self.cur.execute(
            "INSERT OR IGNORE INTO agents (agent_id, session_id, role, link, harness, started_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (self.session, self.session, AgentRole.SESSION.value, LinkProvenance.OBSERVED.value,
             self.x.harness.value, to_text(self.x.request_at)),
        )  # fmt: skip
        row = self.cur.execute("SELECT * FROM agents WHERE agent_id = ?", (self.session,)).fetchone()
        assert row is not None
        return row

    def utility_agent(self) -> str:
        self._session_agent()
        agent = derived_agent_id(self.session, "utility")
        self._new_agent(agent, role=AgentRole.UTILITY, parent=self.session, tool_use_id=None, label="side requests",
                        signature=None)  # fmt: skip
        return agent

    def resolve_agent(self, request: Request) -> str:
        what = f"hint:{request.stream_hint}" if request.stream_hint else f"first:{request.first_text_sha256}"
        key = f"{self.session}\0{what}"
        row = self.cur.execute("SELECT agent_id FROM streams WHERE stream_key = ?", (key,)).fetchone()
        if row is not None:
            return str(row["agent_id"])
        agent = self._new_stream_agent(request, what)
        self.cur.execute("INSERT INTO streams (stream_key, agent_id) VALUES (?, ?)", (key, agent))
        return agent

    def _thread_agent(self, request: Request, what: str) -> str:
        """A spawned Codex thread's subagent (see "Codex threads" in the module docstring)."""
        thread = request.thread
        assert thread is not None and thread.parent_thread_id is not None
        self._session_agent()
        row = self.cur.execute("SELECT agent_id FROM streams WHERE stream_key = ?",
                               (f"{self.session}\0hint:{thread.parent_thread_id}",)).fetchone()  # fmt: skip
        parent = str(row["agent_id"]) if row is not None else self.session
        task_name = _task_name(thread.agent_path)
        spawn = self.cur.execute(
            "SELECT * FROM spawns WHERE session_id = ? AND parent_agent_id = ? AND task_name = ? "
            "AND child_agent_id IS NULL ORDER BY rowid LIMIT 1",
            (self.session, parent, task_name),
        ).fetchone()
        agent = derived_agent_id(self.session, what)
        self._new_agent(agent, role=AgentRole.SUBAGENT, parent=parent,
                        tool_use_id=spawn["tool_use_id"] if spawn is not None else None,
                        label=(spawn["label"] if spawn is not None else None) or task_name, signature=None)  # fmt: skip
        if spawn is not None:
            self.cur.execute("UPDATE spawns SET child_agent_id = ? WHERE tool_use_id = ?",
                             (agent, spawn["tool_use_id"]))  # fmt: skip
        if task_name is not None:
            self.cur.execute("INSERT OR REPLACE INTO threads (session_id, agent_path, agent_id) VALUES (?, ?, ?)",
                             (self.session, thread.agent_path, agent))  # fmt: skip
        return agent

    def _cascade_agent(self, request: Request, what: str) -> str:
        """An Antigravity subagent (see "Antigravity cascades" in the module docstring)."""
        cascade = request.cascade
        assert cascade is not None and cascade.parent_cascade_id is not None
        self._session_agent()
        row = self.cur.execute("SELECT agent_id FROM streams WHERE stream_key = ?",
                               (f"{self.session}\0hint:{cascade.parent_cascade_id}",)).fetchone()  # fmt: skip
        parent = str(row["agent_id"]) if row is not None else self.session
        spawns = self.cur.execute(
            "SELECT * FROM spawns WHERE session_id = ? AND parent_agent_id = ? AND child_agent_id IS NULL "
            "ORDER BY rowid", (self.session, parent),
        ).fetchall()
        user_texts = [i.text for i in request.items if i.kind == TEXT and i.role == "user"]
        named = [s for s in spawns if any(s["prompt"] in text for text in user_texts)]
        spawn = (named or spawns or [None])[0]
        agent = derived_agent_id(self.session, what)
        tool_use_id = spawn["tool_use_id"] if spawn is not None else None
        label = cascade.subagent_type or (spawn["label"] if spawn is not None else None)
        reported = self.cur.execute("SELECT 1 FROM agents WHERE agent_id = ? AND link = ?",
                                    (agent, LinkProvenance.REPORTED.value)).fetchone()  # fmt: skip
        if reported is None:
            self._new_agent(agent, role=AgentRole.SUBAGENT, parent=parent, tool_use_id=tool_use_id, label=label,
                            signature=None)  # fmt: skip
        else:  # its SessionStart hook made it (report_cascade_agent): link it
            self.cur.execute(
                "UPDATE agents SET parent_agent_id = ?, parent_tool_use_id = ?, link = ?, label = ? "
                "WHERE agent_id = ?", (parent, tool_use_id, LinkProvenance.INFERRED.value, label, agent),
            )  # fmt: skip
            self._append(self.x.request_at, agent, AgentStartedPayload(
                agent_id=agent, session_id=self.session, role=AgentRole.SUBAGENT, parent_agent_id=parent,
                parent_tool_use_id=tool_use_id, link=LinkProvenance.INFERRED, label=label, harness=self.x.harness,
            ))  # fmt: skip
        if spawn is not None:
            self.cur.execute("UPDATE spawns SET child_agent_id = ? WHERE tool_use_id = ?",
                             (agent, spawn["tool_use_id"]))  # fmt: skip
        return agent

    def _new_stream_agent(self, request: Request, what: str) -> str:
        if request.thread is not None and request.thread.parent_thread_id is not None:
            return self._thread_agent(request, what)
        if request.cascade is not None and request.cascade.parent_cascade_id is not None:
            return self._cascade_agent(request, what)
        main = self._session_agent()
        user_texts = [i.text for i in request.items if i.kind == TEXT and i.role == "user"]
        spawns = self.cur.execute(
            "SELECT * FROM spawns WHERE session_id = ? AND child_agent_id IS NULL ORDER BY rowid", (self.session,)
        ).fetchall()
        for spawn in spawns:
            if any(spawn["prompt"] in text for text in user_texts):
                agent = derived_agent_id(self.session, f"spawn:{spawn['tool_use_id']}")
                self._new_agent(agent, role=AgentRole.SUBAGENT, parent=spawn["parent_agent_id"],
                                tool_use_id=spawn["tool_use_id"], label=spawn["label"], signature=None)  # fmt: skip
                self.cur.execute("UPDATE spawns SET child_agent_id = ? WHERE tool_use_id = ?",
                                 (agent, spawn["tool_use_id"]))  # fmt: skip
                return agent
        signature = _sha(json.dumps(request.tool_names))
        if main["signature"] is None:
            self.cur.execute("UPDATE agents SET signature = ? WHERE agent_id = ?", (signature, self.session))
            return self.session
        if main["signature"] == signature:
            return self.session
        agent = derived_agent_id(self.session, what)
        self._new_agent(agent, role=AgentRole.SUBAGENT, parent=self.session, tool_use_id=None, label=None,
                        signature=signature)  # fmt: skip
        return agent

    # -- items ---------------------------------------------------------------------------------

    def _seen(self, agent: str, fingerprint: str) -> int:
        row = self.cur.execute(
            "SELECT count FROM seen WHERE agent_id = ? AND fingerprint = ?", (agent, fingerprint)
        ).fetchone()
        return int(row["count"]) if row is not None else 0

    def _set_seen(self, agent: str, fingerprint: str, count: int) -> None:
        self.cur.execute("INSERT OR REPLACE INTO seen (agent_id, fingerprint, count) VALUES (?, ?, ?)",
                         (agent, fingerprint, count))  # fmt: skip

    def record(self, agent: str, items: tuple[Item, ...], *, at: datetime, from_response: bool) -> None:
        occurrences: dict[str, int] = {}
        for item in items:
            if item.kind == TEXT:
                self._text(agent, item, at, from_response, occurrences)
            elif item.kind == OPAQUE:
                self._text(agent, item, at, from_response, occurrences, opaque=True)
            elif item.kind == TOOL_CALL:
                self._tool_call(agent, item, at)
            elif item.kind == TOOL_RESULT:
                self._tool_result(agent, item, at)
            elif item.kind == AGENT_MESSAGE:
                self._agent_message(agent, item, at, occurrences)

    def _agent_message(self, agent: str, item: Item, at: datetime, occurrences: dict[str, int]) -> None:
        """A Codex agent_message: a thread's task (to the subagent) or a finished thread's final answer (to its
        parent, which ends that subagent); recorded as a user message of the receiving agent when it has plaintext."""
        source = None
        if item.name == FINAL_ANSWER:
            row = self.cur.execute("SELECT agent_id FROM threads WHERE session_id = ? AND agent_path = ?",
                                   (self.session, item.author)).fetchone()  # fmt: skip
            if row is not None:
                source = str(row["agent_id"])
                last = self.cur.execute("SELECT MAX(at) AS at FROM entries WHERE agent_id = ?", (source,)).fetchone()
                self._end_agent(source, from_text(last["at"]) if last["at"] else at, reason="final_answer")
        self._text(agent, Item(kind=TEXT, role="user", text=item.text), at, False, occurrences, source=source)

    def _text(self, agent: str, item: Item, at: datetime, from_response: bool, occurrences: dict[str, int], *,
              source: str | None = None, opaque: bool = False) -> None:
        stripped = item.text.strip()
        if not stripped or item.role not in ("user", "assistant", "system"):
            return
        role = item.role
        if (not opaque and role == "user" and self.x.harness is Harness.ANTIGRAVITY
                and (message := AGY_MESSAGE.match(stripped))):  # fmt: skip
            source, role = self._agy_message(agent, message)
        fingerprint = f"{'o' if opaque else 'm'}:{role}:{_sha(stripped)}"
        seen = self._seen(agent, fingerprint)
        if from_response:
            index = seen
        else:
            index = occurrences.get(fingerprint, 0)
            occurrences[fingerprint] = index + 1
        if index < seen:
            return
        self._set_seen(agent, fingerprint, index + 1)
        text = item.text
        if source is None and not opaque and role == "user" and stripped.startswith(HANDBACK_MESSAGE_PREFIX):
            source = self._handback_source(text)
        self._append(at, agent, MessagePayload(role=MessageRole(role), text=text, from_agent_id=source,
                                               opaque=opaque))  # fmt: skip

    def _agy_message(self, agent: str, message: re.Match[str]) -> tuple[str | None, str]:
        """The subagent an agy agent message to *agent* comes from, and the role to record it with (see "Antigravity
        cascades" in the module docstring): a subagent's message or agy's report that it went idle is a user message
        from that subagent; any other message from ``system`` is agy's own notice."""
        sender = message["sender"]
        if sender != AGY_SYSTEM_SENDER:
            return self._subagent_of(agent, sender), "user"
        idle = AGY_SUBAGENT_IDLE.match(message["content"])
        if idle is None:
            return None, "system"
        return self._subagent_of(agent, idle.group(1)), "user"

    def _subagent_of(self, agent: str, cascade_id: str) -> str | None:
        """The agent of *cascade_id* when it is a subagent of *agent*."""
        child = cascade_agent_id(self.session, cascade_id)
        row = self.cur.execute("SELECT 1 FROM agents WHERE agent_id = ? AND role = ? AND parent_agent_id = ?",
                               (child, AgentRole.SUBAGENT.value, agent)).fetchone()  # fmt: skip
        return child if row is not None else None

    def _handback_source(self, text: str) -> str | None:
        """The subagent whose not yet delivered SubagentHandback report this (redacted) message carries."""
        rows = self.cur.execute(
            "SELECT tool_use_id, agent_id, text FROM handbacks WHERE session_id = ? AND linked = 0 ORDER BY rowid",
            (self.session,),
        ).fetchall()
        for row in rows:
            report = str(row["text"]).strip()
            if report and report in text:
                self.cur.execute("UPDATE handbacks SET linked = 1 WHERE tool_use_id = ?", (row["tool_use_id"],))
                return str(row["agent_id"])
        return None

    def _tool_call(self, agent: str, item: Item, at: datetime) -> None:
        tool_use_id = item.tool_use_id or _sha(item.name + item.input)  # the proxy always sends one
        fingerprint = f"tc:{tool_use_id}"
        if self._seen(agent, fingerprint):
            return
        self._set_seen(agent, fingerprint, 1)
        input_hash = input_size = None
        preview = item.input
        if len(item.input) > TOOL_INPUT_PREVIEW_CHARS:
            whole = item.input.encode("utf-8", errors="surrogateescape")
            input_hash, input_size = self.db.put_blob(whole), len(whole)
            preview = item.input[:TOOL_INPUT_PREVIEW_CHARS]
        self._append(at, agent, ToolCallPayload(tool_use_id=tool_use_id, name=item.name, input=preview,
                                                paths=item.paths, input_hash=input_hash,
                                                input_size=input_size))  # fmt: skip
        for path in item.paths:
            self.cur.execute("INSERT INTO tool_paths (path, at, agent_id, tool_use_id) VALUES (?, ?, ?, ?)",
                             (path, to_text(at), agent, tool_use_id))  # fmt: skip
        if item.command is not None:
            self.cur.execute("INSERT INTO shell_calls (at, agent_id, tool_use_id, command) VALUES (?, ?, ?, ?)",
                             (to_text(at), agent, tool_use_id, item.command))  # fmt: skip
        if item.name == HANDBACK_TOOL and item.handback is not None:
            self._handback(agent, tool_use_id, item.handback, at)
        if item.spawn_prompt:
            self.cur.execute(
                "INSERT OR IGNORE INTO spawns (tool_use_id, session_id, parent_agent_id, prompt, label, task_name) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (tool_use_id, self.session, agent, item.spawn_prompt, item.spawn_label, item.spawn_task),
            )

    def _end_agent(self, agent: str, at: datetime, *, result: str | None = None, handback: str | None = None,
                   reason: str | None = None) -> None:
        self.cur.execute(
            "UPDATE agents SET ended_at = ?, result_tool_use_id = ?, handback_tool_use_id = ? "
            "WHERE agent_id = ? AND ended_at IS NULL AND role != ?",
            (to_text(at), result, handback, agent, AgentRole.SESSION.value),
        )
        if self.cur.rowcount == 1:
            self._append(at, agent, AgentEndedPayload(agent_id=agent, session_id=self.session,
                                                      link=LinkProvenance.INFERRED, result_tool_use_id=result,
                                                      handback_tool_use_id=handback, reason=reason))  # fmt: skip

    def _handback(self, agent: str, tool_use_id: str, report: str, at: datetime) -> None:
        self.cur.execute(
            "INSERT OR IGNORE INTO handbacks (tool_use_id, session_id, agent_id, text) VALUES (?, ?, ?, ?)",
            (tool_use_id, self.session, agent, report),
        )
        self._end_agent(agent, at, handback=tool_use_id)

    def _last_answer(self, agent: str) -> str | None:
        row = self.cur.execute(
            "SELECT json_extract(payload_json, '$.text') AS text FROM entries WHERE agent_id = ? AND kind = ? "
            "AND json_extract(payload_json, '$.role') = ? ORDER BY seq DESC LIMIT 1",
            (agent, EntryKind.MESSAGE.value, MessageRole.ASSISTANT.value),
        ).fetchone()
        return str(row["text"]).strip() if row is not None and row["text"] else None

    def _tool_result(self, agent: str, item: Item, at: datetime) -> None:
        fingerprint = f"tr:{item.tool_use_id}"
        if self._seen(agent, fingerprint):
            return
        self._set_seen(agent, fingerprint, 1)
        raw = item.content.encode("utf-8", errors="surrogateescape")
        content_hash = self.db.put_blob(raw)
        full_text = item.result_text
        fmt = "json" if item.content_format == "json" else "text"
        preview = full_text[:TOOL_RESULT_PREVIEW_CHARS]
        self._append(at, agent, ToolResultPayload(tool_use_id=item.tool_use_id, is_error=item.is_error,
                                                  content_hash=content_hash, size=len(raw), format=fmt,
                                                  preview=preview))  # fmt: skip
        spawn = self.cur.execute(
            "SELECT child_agent_id FROM spawns WHERE tool_use_id = ? AND child_agent_id IS NOT NULL",
            (item.tool_use_id,),
        ).fetchone()
        if spawn is None:
            return
        # A foreground subagent's answer comes back as the spawning call's result; a background one's result is
        # only "started" (it ends with SubagentHandback), so end it only when the result carries its last answer.
        child = spawn["child_agent_id"]
        answer = self._last_answer(child)
        if answer and answer in full_text:
            self._end_agent(child, at, result=item.tool_use_id)
