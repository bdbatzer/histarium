"""Control plane <-> session runner contracts: session commands, terminal stream, hook events.

The session runner lives in the sandbox and is untrusted. It starts each harness
in a PTY under the Landlock launcher and relays its terminal and its hook events.
The control plane is the client of every channel below and treats everything
the runner sends as hostile input.

Authority and provenance
    Nothing a harness or the runner reports carries authority. Hook events,
    process exits, agent ids and timestamps from the sandbox are observations
    for display. They never select credentials or policy, never prove a turn
    succeeded, and never count as a security stop (only the launcher's observed
    state does). Report models therefore have no provenance field: the
    *receiver* assigns provenance from the authenticated connection it read the
    message on (``RecordedHookEvent``). A ``source``, ``sandbox`` or
    ``received_at`` field in a report is rejected as an extra field. A report's
    ``session_id`` is accepted only if the control plane started that session
    in that same sandbox.

1. Session commands (control plane -> runner)
    One JSON object per message, at most ``RUNNER_MAX_MESSAGE_BYTES``,
    discriminated by ``type``: ``start_session``, ``interrupt``,
    ``stop_session``. The runner answers each with one ``RunnerReply``.

    ``StartSession`` carries only what the control plane must decide: the
    session id, the harness, the opaque per-session proxy token and the initial
    terminal size, plus ``SessionEnv``, a fixed allowlist of cosmetic variables,
    and ``resume``: continue the harness's most recent conversation in the
    workspace (Claude Code ``--continue``, from the sandbox's persistent harness
    state) instead of starting a new one. A fixed switch, not a command line.
    The runner derives everything else itself: HOME and TMPDIR are fresh
    per-session directories named from the session id (Claude Code needs a
    writable ``$HOME/.claude`` and puts sockets under ``$TMPDIR``), PATH and TERM
    are fixed, the proxy base URLs are fixed per harness, and the token is
    placed where the harness expects its credential. The caller cannot set
    arbitrary environment variables, a command line, a working directory or a
    filesystem grant.

    ``InterruptSession`` types the harness's own interrupt key into the PTY
    (Claude Code: Esc), as a person at the terminal would; only a harness
    without a defined key gets SIGINT to the PTY's foreground process group
    (a raw-mode TUI reads Ctrl-C as a byte, and Claude Code exits on a real
    SIGINT); ``StopSession`` ends the PTY's process group. Both are conveniences. Neither is a security
    stop: that is the control plane's credential cutoff plus a launcher
    ``freeze``/``kill`` of the whole sandbox.

    ``RunnerSessionList`` answers a list request: running sessions plus recently
    exited ones, for reconciliation after a control-plane restart. Like every
    runner report it is display data, never proof of a stop.

Transport (decided in roadmap step 3)
    The runner listens on ``0.0.0.0:7000`` inside the sandbox; only the control
    plane shares the sandbox's internal network. Every request is authenticated
    by an HMAC challenge-response over a per-start secret the launcher gives to
    both sides (``runner_auth``; the secret never crosses the network, and the
    runner can prove knowledge of it back). Endpoints: ``POST /auth/challenge``
    (unauthenticated nonce), ``POST /commands`` (one session command,
    answered by one ``RunnerReply``), ``GET /sessions`` (``RunnerSessionList``),
    WebSocket ``/sessions/{session_id}/terminal`` (section 2) and WebSocket
    ``/events`` (section 3: one ``HookEventReport`` JSON object per text frame).

2. Terminal stream (one WebSocket per session; same framing on both legs)
    Legs: runner <-> control plane (the control plane connects to the runner's
    ``/sessions/{session_id}/terminal``) and control plane <-> browser. The
    control plane relays binary frames unchanged and re-validates every text
    frame against ``TerminalControlFrame`` before forwarding it.

    - Binary frame: raw PTY bytes, no header. From the PTY side
      (runner -> control plane -> browser) it is terminal output; from the
      browser side it is keyboard input. 1 to ``TERMINAL_MAX_BINARY_FRAME_BYTES``
      bytes; larger input (a paste) is split by the sender. Output is untrusted
      bytes rendered by xterm.js; the UI disables OSC 52 and link handling.
    - Text frame: exactly one ``TerminalControlFrame`` JSON object, at most
      ``TERMINAL_MAX_TEXT_FRAME_BYTES`` bytes of UTF-8. Browser side -> PTY side:
      ``{"type": "resize", "cols": C, "rows": R}``. PTY side -> browser side:
      ``{"type": "exited", "exit_code": N | null, "signal": S | null}``, sent once
      when the harness process exits (exactly one of the two is non-null),
      followed by a normal close (1000).
    - A client that attaches receives output from the moment of attachment;
      any scrollback replay is sent as ordinary output frames first.
    - Anything else (unknown ``type``, invalid JSON, a frame over its limit,
      an empty binary frame) makes the receiver close the socket with 1008
      (policy violation) or 1009 (message too big). Nothing is skipped silently.

    Resize travels in the stream rather than as a command so that it stays
    ordered with the output it affects and the control plane stays a relay.

3. Hook status events (runner -> control plane)
    A harness hook runs a small read-only helper that tells the runner what
    happened; the runner binds the report to the session whose hook endpoint
    received it and forwards a ``HookEventReport``. ``seq`` increases by one per
    session starting at 0; the receiver drops duplicates and records gaps. On
    connect the runner first replays a bounded backlog of recent events (the
    receiver drops the duplicates); a subscriber that falls too far behind is
    closed with 1013 and reconnects.
    Harnesses without hooks produce no events, and their sessions show the
    ``unavailable`` status (see ``operator.HarnessStatus``); Histarium does not
    guess status from terminal output. The one exception is a harness's own,
    explicit status protocol on its terminal: Antigravity CLI's OSC 7501
    sequences, which the runner reads from the PTY and reports like hooks
    (waiting for permission or input, working again, an interrupted or failed
    turn). Like hooks they are sandbox-reported and display only.

    A ``prompt_submitted`` report may carry ``payload["prompt"]``: the start of
    the operator's submitted prompt (Claude Code's ``UserPromptSubmit`` field
    ``prompt``), cleaned by ``clean_display_text`` and cut to
    ``HOOK_PROMPT_MAX_CHARS`` by the runner. Like every report field it is
    untrusted, display-only text: the receiver cleans and bounds it again.
"""

from __future__ import annotations

import re
import unicodedata
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import (
    ConfigDict,
    Field,
    SecretStr,
    StringConstraints,
    TypeAdapter,
    field_serializer,
    field_validator,
    model_validator,
)

from .common import ContractModel, EventSource, Harness, NonNegativeInt, SessionId, Slug, Timestamp

RUNNER_MAX_MESSAGE_BYTES = 8 * 1024
TERMINAL_MAX_BINARY_FRAME_BYTES = 64 * 1024
TERMINAL_MAX_TEXT_FRAME_BYTES = 1024

TERMINAL_MIN_COLS, TERMINAL_MAX_COLS = 20, 1000
TERMINAL_MIN_ROWS, TERMINAL_MAX_ROWS = 5, 500

TerminalCols = Annotated[int, Field(ge=TERMINAL_MIN_COLS, le=TERMINAL_MAX_COLS)]
TerminalRows = Annotated[int, Field(ge=TERMINAL_MIN_ROWS, le=TERMINAL_MAX_ROWS)]

SESSION_TOKEN_MIN_LENGTH = 32
SESSION_TOKEN_MAX_LENGTH = 512
_SESSION_TOKEN_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.")


# ---------------------------------------------------------------------------
# 1. Session commands
# ---------------------------------------------------------------------------


class SessionEnv(ContractModel):
    """The only caller-influenced environment: cosmetic, validated values the runner maps to fixed names.

    ``lang`` -> ``LANG``; ``tz`` -> ``TZ``. Nothing else can be set.
    """

    lang: Annotated[str, StringConstraints(pattern=r"^[A-Za-z]{2,8}(?:_[A-Z]{2})?(?:\.UTF-8)?$")] | None = None
    tz: (
        Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9_+-]{0,31}(?:/[A-Za-z0-9_+-]{1,32}){0,2}$")]
        | None
    ) = None


class StartSession(ContractModel):
    """Start one harness session in a new PTY. See the module docstring for what the runner derives."""

    type: Literal["start_session"]
    session_id: SessionId
    harness: Harness
    session_token: SecretStr  # opaque; masked in repr and str(); revealed only in JSON for the wire
    cols: TerminalCols
    rows: TerminalRows
    env: SessionEnv = Field(default_factory=SessionEnv)
    resume: bool = False  # continue the most recent conversation (Claude Code: --continue)

    @field_validator("session_token")
    @classmethod
    def _token_shape(cls, value: SecretStr) -> SecretStr:
        token = value.get_secret_value()
        if not SESSION_TOKEN_MIN_LENGTH <= len(token) <= SESSION_TOKEN_MAX_LENGTH:
            raise ValueError(f"session token must be {SESSION_TOKEN_MIN_LENGTH}-{SESSION_TOKEN_MAX_LENGTH} characters")
        if not set(token) <= _SESSION_TOKEN_CHARS:
            raise ValueError("session token must use URL-safe characters only")
        return value

    @field_serializer("session_token", when_used="json")
    def _reveal_token_on_wire(self, value: SecretStr) -> str:
        return value.get_secret_value()


class InterruptSession(ContractModel):
    """Ask the harness to stop its current turn (its own interrupt key). Not a security control."""

    type: Literal["interrupt"]
    session_id: SessionId


class StopSession(ContractModel):
    """End the session's PTY process group (hang up, then kill after the runner's fixed grace period)."""

    type: Literal["stop_session"]
    session_id: SessionId


SessionCommand = Annotated[StartSession | InterruptSession | StopSession, Field(discriminator="type")]


class RunnerError(StrEnum):
    INVALID_COMMAND = "invalid_command"
    UNKNOWN_SESSION = "unknown_session"
    SESSION_EXISTS = "session_exists"
    HARNESS_UNAVAILABLE = "harness_unavailable"  # not installed in this sandbox image
    LAUNCH_FAILED = "launch_failed"  # e.g. Landlock unavailable: the runner fails closed
    ALREADY_EXITED = "already_exited"


class RunnerReply(ContractModel):
    """The runner's answer to one command (sandbox-reported).

    ``command`` and ``session_id`` are None only when the command could not be
    parsed (the runner cannot know what was meant); the error is then
    ``invalid_command``.
    """

    type: Literal["reply"]
    command: Literal["start_session", "interrupt", "stop_session"] | None
    session_id: SessionId | None
    ok: bool
    error: RunnerError | None = None

    @model_validator(mode="after")
    def _error_iff_not_ok(self) -> RunnerReply:
        if self.ok == (self.error is not None):
            raise ValueError("error must be set exactly when ok is false")
        if self.command is None and self.error is not RunnerError.INVALID_COMMAND:
            raise ValueError("command may be omitted only for invalid_command")
        if self.command is None and self.session_id is not None:
            raise ValueError("session_id requires a parsed command")
        return self


RUNNER_MAX_LISTED_SESSIONS = 64


class RunnerSessionState(StrEnum):
    RUNNING = "running"  # the harness process has been launched and has not been reaped
    EXITED = "exited"  # reaped; the session's directories have been removed


class RunnerSessionInfo(ContractModel):
    """One session as the runner sees it (sandbox-reported, for reconciliation and display only)."""

    session_id: SessionId
    harness: Harness
    state: RunnerSessionState
    started_at: Timestamp  # sandbox clock; informational
    exit_code: Annotated[int, Field(ge=0, le=255)] | None = None
    signal: Annotated[int, Field(ge=1, le=64)] | None = None

    @model_validator(mode="after")
    def _exit_status_matches_state(self) -> RunnerSessionInfo:
        if self.state is RunnerSessionState.RUNNING and (self.exit_code is not None or self.signal is not None):
            raise ValueError("a running session has no exit status")
        if self.state is RunnerSessionState.EXITED and (self.exit_code is None) == (self.signal is None):
            raise ValueError("an exited session has exactly one of exit_code and signal")
        return self


class RunnerSessionList(ContractModel):
    """The runner's answer to ``GET /sessions``: running sessions plus recently exited ones."""

    type: Literal["session_list"]
    sessions: tuple[RunnerSessionInfo, ...] = Field(default=(), max_length=RUNNER_MAX_LISTED_SESSIONS)


# ---------------------------------------------------------------------------
# 2. Terminal stream control frames
# ---------------------------------------------------------------------------


class TerminalResize(ContractModel):
    """Browser side -> PTY side: new terminal size."""

    type: Literal["resize"]
    cols: TerminalCols
    rows: TerminalRows


class TerminalExited(ContractModel):
    """PTY side -> browser side: the harness process exited (runner-observed, sandbox-reported)."""

    type: Literal["exited"]
    exit_code: Annotated[int, Field(ge=0, le=255)] | None
    signal: Annotated[int, Field(ge=1, le=64)] | None

    @model_validator(mode="after")
    def _exactly_one(self) -> TerminalExited:
        if (self.exit_code is None) == (self.signal is None):
            raise ValueError("exactly one of exit_code and signal must be set")
        return self


TerminalControlFrame = Annotated[TerminalResize | TerminalExited, Field(discriminator="type")]


# ---------------------------------------------------------------------------
# 3. Hook status events
# ---------------------------------------------------------------------------


class HookEventKind(StrEnum):
    SESSION_STARTED = "session_started"
    PROMPT_SUBMITTED = "prompt_submitted"
    WORKING = "working"  # working again after a wait, with no new prompt (Antigravity's OSC 7501 status)
    WAITING_FOR_INPUT = "waiting_for_input"
    WAITING_FOR_PERMISSION = "waiting_for_permission"
    TURN_FINISHED = "turn_finished"
    TURN_FAILED = "turn_failed"  # the turn ended with an error (Antigravity: OSC 7501 error, Stop with ERROR)
    SUBAGENT_STARTED = "subagent_started"
    SUBAGENT_FINISHED = "subagent_finished"


HOOK_PAYLOAD_MAX_ENTRIES = 16
HOOK_PAYLOAD_MAX_VALUE_LENGTH = 1024

HOOK_PROMPT_MAX_CHARS = 500
"""How much of a submitted prompt the runner forwards (``payload["prompt"]`` of ``prompt_submitted``)."""

_DISPLAY_SPACE = re.compile(r"\s+")
_ESCAPE_SEQUENCE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|.)?", re.DOTALL)
_DROPPED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


def clean_display_text(value: str, limit: int) -> str:
    """One line of display text: control, format (bidi) and separator characters removed, whitespace collapsed.

    Terminal escape sequences (CSI, OSC) are removed whole; whitespace controls
    (newline, tab) become a space, so words stay apart. The result has at most
    *limit* characters and no leading or trailing space.
    """
    spaced = _DISPLAY_SPACE.sub(" ", _ESCAPE_SEQUENCE.sub("", value))
    kept = "".join(ch for ch in spaced if unicodedata.category(ch) not in _DROPPED_CATEGORIES)
    return _DISPLAY_SPACE.sub(" ", kept).strip()[:limit].rstrip()


HookPayloadKey = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,31}$")]
HookPayloadValue = Annotated[str, StringConstraints(max_length=HOOK_PAYLOAD_MAX_VALUE_LENGTH)] | int | bool | None
HarnessAgentId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._:-]{1,128}$")]


class HookEventReport(ContractModel):
    """A harness hook event as forwarded by the runner. Observational only; see the module docstring.

    ``reported_at`` is the sandbox's clock and is informational; ordering uses
    ``seq`` and the receiver's own ``received_at``. Agent ids are scoped to the
    session, may be forged, and are displayed, never trusted.
    """

    type: Literal["hook_event"]
    session_id: SessionId
    seq: NonNegativeInt
    kind: HookEventKind
    reported_at: Timestamp
    harness_agent_id: HarnessAgentId | None = None
    parent_agent_id: HarnessAgentId | None = None
    payload: dict[HookPayloadKey, HookPayloadValue] = Field(default_factory=dict, max_length=HOOK_PAYLOAD_MAX_ENTRIES)


RunnerMessage = Annotated[RunnerReply | HookEventReport, Field(discriminator="type")]
"""Everything the runner may send on its control channel."""


class RecordedHookEvent(ContractModel):
    """A hook event as stored by the control plane, with receiver-assigned provenance.

    ``sandbox`` comes from the connection the report arrived on, ``received_at``
    from the control plane's clock, ``source`` is always ``sandbox_reported``.
    """

    sandbox: Slug
    source: Literal[EventSource.SANDBOX_REPORTED]
    received_at: Timestamp
    report: HookEventReport


def check_frame_size(data: bytes | str, *, binary: bool) -> None:
    """Raise ``ValueError`` if a terminal-stream frame violates its size limit (close with 1009)."""
    size = len(data) if isinstance(data, bytes) else len(data.encode("utf-8"))
    limit = TERMINAL_MAX_BINARY_FRAME_BYTES if binary else TERMINAL_MAX_TEXT_FRAME_BYTES
    if size == 0 or size > limit:
        raise ValueError(f"terminal frame must be 1-{limit} bytes")


# Adapters need their own config: errors raised at the union level otherwise echo the input (the token).
_ADAPTER_CONFIG = ConfigDict(hide_input_in_errors=True)
_SESSION_COMMAND_ADAPTER: TypeAdapter[StartSession | InterruptSession | StopSession] = TypeAdapter(
    SessionCommand, config=_ADAPTER_CONFIG
)
_RUNNER_MESSAGE_ADAPTER: TypeAdapter[RunnerReply | HookEventReport] = TypeAdapter(RunnerMessage, config=_ADAPTER_CONFIG)
_TERMINAL_FRAME_ADAPTER: TypeAdapter[TerminalResize | TerminalExited] = TypeAdapter(
    TerminalControlFrame, config=_ADAPTER_CONFIG
)


def parse_session_command(raw: bytes | str) -> StartSession | InterruptSession | StopSession:
    """Parse one command message (runner side). Raises ``ValueError`` if oversized or invalid."""
    _check_message_size(raw, RUNNER_MAX_MESSAGE_BYTES)
    return _SESSION_COMMAND_ADAPTER.validate_json(raw)


def parse_runner_message(raw: bytes | str) -> RunnerReply | HookEventReport:
    """Parse one runner message (control-plane side). Raises ``ValueError`` if oversized or invalid."""
    _check_message_size(raw, RUNNER_MAX_MESSAGE_BYTES)
    return _RUNNER_MESSAGE_ADAPTER.validate_json(raw)


def parse_terminal_control_frame(text: str) -> TerminalResize | TerminalExited:
    """Parse one terminal-stream text frame. Raises ``ValueError`` if oversized or invalid."""
    check_frame_size(text, binary=False)
    return _TERMINAL_FRAME_ADAPTER.validate_json(text)


def _check_message_size(raw: bytes | str, limit: int) -> None:
    size = len(raw) if isinstance(raw, bytes) else len(raw.encode("utf-8"))
    if size > limit:
        raise ValueError(f"message exceeds {limit} bytes")
