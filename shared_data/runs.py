"""Runs and their recorded timelines (replay steps 1 to 3): what the operator API returns about them.

A **run** is everything from a sandbox's Start to its Shut down (an Emergency
freeze followed by Shut down ends one too). A sandbox has many runs; a run has
many sessions (harness chats) and, through them, agents. The control plane
records an append-only **timeline** per run; once the run ends it is
**sealed** (``seal_digest``, a SHA-256 chain over its entries) and read-only.

Timeline entries
    Every ``TimelineEntry`` has a sequence number (the order the control plane
    wrote it), a precise control-plane timestamp (``at``), the agent it belongs
    to (or none, for sandbox-wide entries), a ``kind`` with its own payload,
    and a ``provenance``: ``observed`` for model traffic, file versions,
    commits and Histarium's own decisions; ``reported`` for what a harness hook
    said. Links that were worked out rather than seen (a subagent's parent, the
    agent behind a file edit) carry ``LinkProvenance.INFERRED``.

    Everything here came from the sandbox's traffic, files or hooks and is
    untrusted text: render it as text, never as HTML. Secret redaction (the
    sandbox's ``secret_rules`` plus token shapes) was applied before it was
    written, so a stored tool result is what the agent saw, redacted.

State at a time (replay steps 2 and 3)
    ``RunFileList``, ``RunFileHistory``, ``RunCommitList`` and ``RunGraph``
    answer "what was the state at time t" for the player. Time is the entries' ``at``, not
    ``seq`` (the write order across the control plane's two processes is not
    the order things happened); ``seq`` only breaks ties. Each answer says when
    the next change after t happens, so a client refetches only then.

Large payloads
    Tool results and file contents are stored once per content hash
    (compressed) and only referenced from entries (``content_hash``); the UI
    fetches them with ``RunBlob``. Tool-result entries carry a short
    ``preview`` for the timeline.

Sizes
    The project's choice is no size caps on what a run records: text fields
    here are not length-bounded. Pages of entries are (``TIMELINE_PAGE_MAX``).
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Literal

from pydantic import Field, model_validator

from .common import ContractModel, Harness, NonNegativeInt, OpaqueId, SessionId, Sha256Hex, Slug, Timestamp
from .operator_api import (
    DIFF_MAX_HUNKS,
    ApprovalRequest,
    DiffHunk,
    FileChange,
    FileSize,
    SecurityEvent,
    WorkspacePath,
)
from .sessions import HookEventReport

RunId = OpaqueId
AgentId = OpaqueId
"""A top-level agent's id is its Histarium session id; subagent and utility agents get derived ids."""

TIMELINE_PAGE_MAX = 1000
TOOL_RESULT_PREVIEW_CHARS = 300
COMMIT_TEXT_PREVIEW_CHARS = 16 * 1024  # of a commit's author or message kept in its entry; the rest is a blob
TOOL_INPUT_PREVIEW_CHARS = 16 * 1024  # of a tool call's input JSON text kept in its entry; the rest is a blob


class RunStatus(StrEnum):
    LIVE = "live"
    ENDED = "ended"


class RunEndReason(StrEnum):
    SHUT_DOWN = "shut_down"
    FROZEN_THEN_SHUT_DOWN = "frozen_then_shut_down"  # frozen (Emergency freeze or a stop_sandbox rule), then Shut down
    FROZEN_THEN_TIMED_OUT = "frozen_then_timed_out"  # frozen, then shut down after its freeze timeout
    SANDBOX_GONE = "sandbox_gone"  # the control plane found the sandbox stopped or absent without a Shut down


class Provenance(StrEnum):
    OBSERVED = "observed"  # model traffic, file versions, commits, Histarium's own decisions
    REPORTED = "reported"  # harness hooks (sandbox-reported)


class LinkProvenance(StrEnum):
    OBSERVED = "observed"  # Histarium made the link itself (a session it opened)
    INFERRED = "inferred"  # worked out from the traffic or from timing
    REPORTED = "reported"  # a harness hook said so


class EntryKind(StrEnum):
    MESSAGE = "message"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    AGENT_STARTED = "agent_started"
    AGENT_ENDED = "agent_ended"
    FILE_VERSION = "file_version"
    COMMIT = "commit"
    APPROVAL = "approval"
    SECURITY_EVENT = "security_event"
    SESSION_OPENED = "session_opened"
    SESSION_CLOSED = "session_closed"
    HOOK_EVENT = "hook_event"  # every hook event a harness reported (status, prompts' arrival, subagents, ...)
    RESPONSE_HELD = "response_held"  # a model reply held during a freeze: delivered on Resume, or discarded


class AgentRole(StrEnum):
    SESSION = "session"  # the harness's main conversation in a Histarium session
    SUBAGENT = "subagent"  # a separate request stream spawned by an agent (Claude Code's Task/Agent tool)
    UTILITY = "utility"  # the harness's side requests in a session: tool-less ones (titles), away recaps


class MessageRole(StrEnum):
    USER = "user"
    ASSISTANT = "assistant"
    SYSTEM = "system"  # a request's instructions (system prompt)


# ---------------------------------------------------------------------------
# Payloads, one per entry kind
# ---------------------------------------------------------------------------


class MessagePayload(ContractModel):
    """One user or model text output, recorded once: only what is new since the agent's previous request.

    ``from_agent_id``: on a user message that delivers a subagent's report (Claude Code's "Another Claude session
    sent a message:"), the subagent whose ``SubagentHandback`` call carried that text (an ``inferred`` link).
    """

    kind: Literal[EntryKind.MESSAGE] = EntryKind.MESSAGE
    role: MessageRole
    text: str
    from_agent_id: AgentId | None = None
    opaque: bool = False  # an item without a known shape (``[type] {json}``): never a prompt


class ToolCallPayload(ContractModel):
    """A tool call the model made. ``paths``: workspace files it names (Write, Edit, apply_patch).

    ``input`` is the input's JSON *text* (the recorder never parses it, review N1), its first
    ``TOOL_INPUT_PREVIEW_CHARS`` characters when it is longer; then ``input_hash`` and ``input_size`` name the
    whole text in the run's blob store.
    """

    kind: Literal[EntryKind.TOOL_CALL] = EntryKind.TOOL_CALL
    tool_use_id: str
    name: str
    input: str
    paths: tuple[WorkspacePath, ...] = ()
    input_hash: Sha256Hex | None = None
    input_size: FileSize | None = None


class ToolResultPayload(ContractModel):
    """The full content the agent saw for a tool call, by content hash (``RunBlob``); ``format`` says how to read it."""

    kind: Literal[EntryKind.TOOL_RESULT] = EntryKind.TOOL_RESULT
    tool_use_id: str
    is_error: bool
    content_hash: Sha256Hex
    size: FileSize
    format: Literal["text", "json"]
    preview: str


class AgentStartedPayload(ContractModel):
    kind: Literal[EntryKind.AGENT_STARTED] = EntryKind.AGENT_STARTED
    agent_id: AgentId
    session_id: SessionId
    role: AgentRole
    parent_agent_id: AgentId | None = None
    parent_tool_use_id: str | None = None  # the spawning tool call, for an inferred subagent
    link: LinkProvenance
    label: str | None = None  # subagent type or description, harness name, or the hook's agent type
    harness: Harness | None = None
    reported_agent_id: str | None = None  # the harness's own id for the agent (hooks)


class AgentEndedPayload(ContractModel):
    kind: Literal[EntryKind.AGENT_ENDED] = EntryKind.AGENT_ENDED
    agent_id: AgentId
    session_id: SessionId
    link: LinkProvenance
    result_tool_use_id: str | None = None  # the spawning tool's result, when it carried the subagent's final answer
    handback_tool_use_id: str | None = None  # the subagent's own SubagentHandback call (its input is the report)
    reason: str | None = None
    reported_agent_id: str | None = None


class ResponseHeldPayload(ContractModel):
    """A model reply that was in flight when the sandbox was frozen: the proxy held it (read on, sent nothing) and,
    on Resume, ``delivered`` it whole; or the sandbox was shut down (or timed out, or cut off) and it was discarded,
    never reaching the agent. The reply's messages and calls are recorded either way, as read."""

    kind: Literal[EntryKind.RESPONSE_HELD] = EntryKind.RESPONSE_HELD
    delivered: bool


class FileVersionPayload(ContractModel):
    """A new version of one workspace file. ``content_hash`` is None for a deletion or content not stored.

    ``agent_id`` (also the entry's agent) and ``tool_use_id`` are set when the change matched, shortly before, a
    Write, Edit or apply_patch call for the path, or else a shell call (Bash, shell, exec) whose command text
    names the path (``attribution`` is then ``inferred``); otherwise unattributed.
    """

    kind: Literal[EntryKind.FILE_VERSION] = EntryKind.FILE_VERSION
    path: WorkspacePath
    change: FileChange
    size: FileSize | None
    content_hash: Sha256Hex | None
    previous_hash: Sha256Hex | None
    binary: bool
    symlink: str | None = None  # link text, for a symlink (never followed)
    agent_id: AgentId | None = None
    tool_use_id: str | None = None
    attribution: LinkProvenance | None = None

    @model_validator(mode="after")
    def _consistent(self) -> FileVersionPayload:
        if (self.agent_id is None) != (self.attribution is None):
            raise ValueError("attribution is set exactly when agent_id is")
        if self.change is FileChange.DELETED and (self.content_hash is not None or self.size is not None):
            raise ValueError("a deletion has no content or size")
        return self


class CommitPayload(ContractModel):
    """A commit Histarium saw appear (the entry's ``at``). Date, author and message are what the commit claims.

    ``author`` and ``message`` are the whole (redacted) texts, or their first ``COMMIT_TEXT_PREVIEW_CHARS``
    characters when longer; then ``author_hash``/``author_size`` or ``message_hash``/``message_size`` name the whole
    text in the run's blob store (``RunBlob``). ``agent_id`` (also the entry's agent), ``tool_use_id`` and
    ``attribution`` (``inferred``) are set when a shell call containing ``git commit`` was made shortly before.
    """

    kind: Literal[EntryKind.COMMIT] = EntryKind.COMMIT
    commit_id: Annotated[str, Field(pattern=r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")]
    claimed_at: Timestamp
    author: str
    message: str
    author_hash: Sha256Hex | None = None
    author_size: FileSize | None = None
    message_hash: Sha256Hex | None = None
    message_size: FileSize | None = None
    agent_id: AgentId | None = None
    tool_use_id: str | None = None
    attribution: LinkProvenance | None = None

    @model_validator(mode="after")
    def _consistent(self) -> CommitPayload:
        if (self.agent_id is None) != (self.attribution is None):
            raise ValueError("attribution is set exactly when agent_id is")
        if (self.author_hash is None) != (self.author_size is None):
            raise ValueError("author_size is set exactly when author_hash is")
        if (self.message_hash is None) != (self.message_size is None):
            raise ValueError("message_size is set exactly when message_hash is")
        return self


class ApprovalPayload(ContractModel):
    kind: Literal[EntryKind.APPROVAL] = EntryKind.APPROVAL
    request: ApprovalRequest


class SecurityEventPayload(ContractModel):
    kind: Literal[EntryKind.SECURITY_EVENT] = EntryKind.SECURITY_EVENT
    event: SecurityEvent


class SessionOpenedPayload(ContractModel):
    kind: Literal[EntryKind.SESSION_OPENED] = EntryKind.SESSION_OPENED
    session_id: SessionId
    harness: Harness
    resume: bool


class SessionClosedPayload(ContractModel):
    kind: Literal[EntryKind.SESSION_CLOSED] = EntryKind.SESSION_CLOSED
    session_id: SessionId
    reason: str
    exit_code: int | None = None


class HookEventPayload(ContractModel):
    """A hook event as the harness reported it (``reported``), its prompt removed and its values redacted."""

    kind: Literal[EntryKind.HOOK_EVENT] = EntryKind.HOOK_EVENT
    report: HookEventReport


EntryPayload = Annotated[
    MessagePayload
    | ToolCallPayload
    | ToolResultPayload
    | AgentStartedPayload
    | AgentEndedPayload
    | FileVersionPayload
    | CommitPayload
    | ApprovalPayload
    | SecurityEventPayload
    | SessionOpenedPayload
    | SessionClosedPayload
    | HookEventPayload
    | ResponseHeldPayload,
    Field(discriminator="kind"),
]

EntrySeq = Annotated[int, Field(ge=1, le=2**53 - 1)]


class TimelineEntry(ContractModel):
    seq: EntrySeq
    at: Timestamp
    run_id: RunId
    agent_id: AgentId | None
    kind: EntryKind
    provenance: Provenance
    payload: EntryPayload

    @model_validator(mode="after")
    def _kind_matches(self) -> TimelineEntry:
        if self.payload.kind is not self.kind:
            raise ValueError("kind must match the payload's kind")
        return self


# ---------------------------------------------------------------------------
# Views
# ---------------------------------------------------------------------------


class RunSummary(ContractModel):
    sandbox: Slug
    run_id: RunId
    status: RunStatus
    started_at: Timestamp
    ended_at: Timestamp | None
    end_reason: RunEndReason | None
    definition_sha256: Sha256Hex
    seal_digest: Sha256Hex | None  # set once the run is sealed (ended runs)
    entry_counts: dict[EntryKind, NonNegativeInt]
    agent_count: NonNegativeInt
    last_seq: NonNegativeInt = 0  # the newest entry's seq (0: none yet): where a live stream resumes

    @model_validator(mode="after")
    def _consistent(self) -> RunSummary:
        ended = self.status is RunStatus.ENDED
        if ended != (self.ended_at is not None) or ended != (self.end_reason is not None):
            raise ValueError("ended_at and end_reason are set exactly for ended runs")
        if not ended and self.seal_digest is not None:
            raise ValueError("a live run is not sealed")
        return self


class RunList(ContractModel):
    """A sandbox's runs: the live one first, then ended runs, newest first."""

    sandbox: Slug
    runs: tuple[RunSummary, ...]


class AgentView(ContractModel):
    """One agent in a run, with its parent link and how that link was established.

    A ``reported_*`` field is detail from a harness hook: Claude Code's SubagentStart/SubagentStop matched to this
    inferred subagent by agent type and time (a hook-reported subagent with no match is listed on its own with
    ``link`` ``reported``), or Antigravity CLI's subagent hooks, which name the subagent's cascade and so this very
    agent (``link`` ``reported`` until its traffic links it to its parent's call).
    """

    agent_id: AgentId
    session_id: SessionId
    role: AgentRole
    parent_agent_id: AgentId | None
    parent_tool_use_id: str | None
    link: LinkProvenance
    label: str | None
    harness: Harness | None
    started_at: Timestamp
    ended_at: Timestamp | None
    result_tool_use_id: str | None
    handback_tool_use_id: str | None = None
    reported_agent_id: str | None = None
    reported_type: str | None = None


class AgentList(ContractModel):
    run_id: RunId
    agents: tuple[AgentView, ...]


class TimelinePage(ContractModel):
    """Entries in ascending ``seq`` order. ``has_more``: more match beyond this page in the requested direction."""

    run_id: RunId
    entries: tuple[TimelineEntry, ...] = Field(max_length=TIMELINE_PAGE_MAX)
    has_more: bool

    @model_validator(mode="after")
    def _ascending(self) -> TimelinePage:
        seqs = [entry.seq for entry in self.entries]
        if seqs != sorted(set(seqs)):
            raise ValueError("entries must be in strictly ascending seq order")
        return self


class RunBlob(ContractModel):
    """Stored content by hash: ``text`` when it is UTF-8, else ``base64``."""

    content_hash: Sha256Hex
    size: FileSize
    binary: bool
    text: str | None = None
    base64: str | None = None

    @model_validator(mode="after")
    def _one_form(self) -> RunBlob:
        if self.binary == (self.text is not None) or self.binary != (self.base64 is not None):
            raise ValueError("text is set for text content, base64 for binary content")
        return self


class VersionDiff(ContractModel):
    """Unified diff between two stored versions (a missing side is an empty file). Binary content is not diffed."""

    run_id: RunId
    old_hash: Sha256Hex | None
    new_hash: Sha256Hex | None
    binary: bool
    hunks: tuple[DiffHunk, ...] = Field(max_length=DIFF_MAX_HUNKS)
    truncated: bool


class RunFile(ContractModel):
    """One file changed in the run up to the requested time, compared with the run's start.

    ``change``: ``added`` (absent at the start), ``deleted`` (absent at the time; with ``start_present`` false it
    was added and deleted again), else ``modified``. A hash is None exactly when that side is absent: every version's
    content is stored, however large. ``added`` / ``removed`` are line counts between the start and the time (None
    without a text diff: binary, or larger than the control plane diffs).
    """

    path: WorkspacePath
    change: FileChange
    start_present: bool
    start_hash: Sha256Hex | None
    present: bool
    content_hash: Sha256Hex | None
    size: FileSize | None
    binary: bool
    symlink: str | None = None
    added: NonNegativeInt | None = None
    removed: NonNegativeInt | None = None
    versions: Annotated[int, Field(ge=1)]
    last_at: Timestamp
    last_agent_id: AgentId | None


class RunFileList(ContractModel):
    """Every file changed in a run up to ``at`` (None: everything recorded so far), sorted by path.

    ``last_change_at`` / ``next_change_at``: the newest file version at or before ``at`` and the first one after it
    (None when there is none), so a player knows when this answer stops being current. Times are the entries' ``at``.
    """

    run_id: RunId
    at: Timestamp | None
    files: tuple[RunFile, ...]
    last_change_at: Timestamp | None
    next_change_at: Timestamp | None


class RunFileHistory(ContractModel):
    """One file's versions in a run up to ``at``, oldest first (``file_version`` entries), and its start state."""

    run_id: RunId
    path: WorkspacePath
    at: Timestamp | None
    start_present: bool
    start_hash: Sha256Hex | None
    versions: tuple[TimelineEntry, ...]

    @model_validator(mode="after")
    def _file_versions(self) -> RunFileHistory:
        if any(e.kind is not EntryKind.FILE_VERSION for e in self.versions):
            raise ValueError("a file history holds file_version entries only")
        return self


class RunCommitList(ContractModel):
    """The commits Histarium observed in a run up to ``at``, oldest first (``commit`` entries); ``next_at``: the
    observation time of the next one after ``at``, if any."""

    run_id: RunId
    at: Timestamp | None
    commits: tuple[TimelineEntry, ...]
    next_at: Timestamp | None

    @model_validator(mode="after")
    def _commits(self) -> RunCommitList:
        if any(e.kind is not EntryKind.COMMIT for e in self.commits):
            raise ValueError("a commit list holds commit entries only")
        return self


class GraphAgent(ContractModel):
    """One agent of the agent graph as it was at the graph's time.

    ``agent.ended_at`` is set only when the agent had ended by then (an agent alive at that time shows as alive
    even if it ended later). ``last_prompt``: its newest user message by then that is not a delivered subagent
    report. The counts are the ``file_version``, ``commit`` and ``security_event`` entries credited to it by then.
    ``last_active_at``: its newest entry by then. ``side_agent_id``: the session's utility agent (side requests,
    never a node of its own), on the session agent, once it had started.
    """

    agent: AgentView
    last_prompt: str | None
    last_active_at: Timestamp | None
    file_versions: NonNegativeInt
    commits: NonNegativeInt
    security_events: NonNegativeInt
    side_agent_id: AgentId | None = None


class RunGraph(ContractModel):
    """The agent graph at ``at`` (None: now): every session and subagent that had started by then, ended ones
    included, in start order; utility agents are not listed. ``last_change_at`` / ``next_change_at``: the newest
    entry at or before ``at`` and the first one after it (any entry can change a node), so a player refetches only
    when the time crosses one."""

    run_id: RunId
    at: Timestamp | None
    agents: tuple[GraphAgent, ...]
    last_change_at: Timestamp | None
    next_change_at: Timestamp | None


class RunDeleted(ContractModel):
    sandbox: Slug
    run_id: RunId


class LiveRunEntry(ContractModel):
    """A frame of the live-run SSE stream: one new entry (``id:`` is its seq)."""

    type: Literal["entry"]
    entry: TimelineEntry
