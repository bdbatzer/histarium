"""Project definition contract: the schema of ``sandbox.yaml``.

A project is a sandbox and a trust boundary. Its definition lives on the server,
outside every container, at ``/srv/histarium/sandboxes/<project>/sandbox.yaml``.
The control plane (policy enforcement, operator views) and the host sandbox
launcher (container settings) both read it; it is never mounted into a sandbox.

```yaml
name: fish-finder                 # slug; must equal the <project> directory name
workspace: fish-finder            # one folder name under the workspace root
harnesses: [claude-code]          # decides which model providers are reachable
image: histarium-sandbox-fish-finder:2026-11-13
extra_domains: [pypi.org]         # exact hostnames; trusted data sinks
secret_rules:
  - {name: prod-db-password, action: stop_sandbox, contains: "hunter2-prod"}
  - {name: aws-key, action: block, regex: "AKIA[0-9A-Z]{16}"}
  - {name: export-token, action: warn, shell_sets: GITHUB_TOKEN}
mcp_tools:
  - {kind: sandbox, name: lint, command: [/usr/local/bin/lint-mcp]}
  - {kind: trusted, name: oracle, action: oracle,
     params: {provider: openai, models: [gpt-5.5]}}
limits: {memory_mib: 8192, cpus: 4, pids: 1024}
security: {freeze_timeout_minutes: 60}  # required: a frozen sandbox not resumed by then is shut down
git_identity: {name: Fish Finder Agents, email: agents@example.com}   # optional; GIT_AUTHOR_* and
                                                                     # GIT_COMMITTER_* in every session
recording: {exclude: [data/, checkpoints/]}  # optional; workspace paths the run recorder leaves out
```

Rules enforced here, in the model rather than by convention:

- Every field is closed (``extra="forbid"``) and strictly typed; sizes are bounded.
- ``harnesses`` is non-empty and duplicate-free. The model providers the network
  allows are *derived* from it by ``allowed_providers``; there is no field for
  them, so an ``allowed_providers`` key in YAML is rejected.
- ``workspace`` is a single folder name. Absolute paths, ``..`` and separators
  are rejected lexically by ``workspace_path`` (pure); ``resolve_workspace``
  additionally rejects symlinks, escapes and missing folders on disk, and the
  loader calls it at load time (``definition_loader.py``).
- ``extra_domains`` are public DNS hostnames only (``common.normalize_hostname``),
  lowercased, matched exactly by the forward proxy (no implied subdomains).
- ``secret_rules`` use the scanner's existing matcher shape (exactly one of
  ``contains``, ``regex``, ``shell_sets``) plus a unique ``name`` and an
  ``action``. Rules that would match every request are rejected.
- ``image`` must be a local image reference; registry-qualified references are
  rejected so starting a sandbox never pulls an unreviewed image.
- ``security.freeze_timeout_minutes`` is required, with no default: how long a frozen sandbox (an Emergency
  freeze or a ``stop_sandbox`` match) waits for the operator's Resume before the control plane shuts it down.
  Only the host's definition sets it; the operator UI shows it and never changes it.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Iterable, Mapping
from enum import StrEnum
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Annotated, Literal

from pydantic import AfterValidator, Field, StringConstraints, field_validator, model_validator

from .common import ContractModel, Harness, Hostname, ModelId, ModelProvider, Name, Slug

# ---------------------------------------------------------------------------
# Harnesses -> providers (derived, never configured)
# ---------------------------------------------------------------------------

PROVIDER_BY_HARNESS: Mapping[Harness, ModelProvider] = MappingProxyType(
    {
        Harness.CLAUDE_CODE: ModelProvider.ANTHROPIC,
        Harness.CODEX: ModelProvider.OPENAI,
        Harness.ANTIGRAVITY: ModelProvider.GOOGLE,
    }
)


PROVIDER_ENDPOINTS: Mapping[ModelProvider, frozenset[tuple[str, str]]] = MappingProxyType(
    {
        # What Claude Code 2.1.325 needs for inference (docs/harness-notes.md, section 1.2).
        ModelProvider.ANTHROPIC: frozenset({("POST", "/v1/messages"), ("POST", "/v1/messages/count_tokens")}),
        # All Codex CLI 0.169.0 sends with the adapter's config (docs/harness-notes.md, section 2).
        ModelProvider.OPENAI: frozenset({("POST", "/v1/responses")}),
        # What Antigravity CLI 1.5.23 sends to Code Assist through CLOUD_CODE_URL (docs/harness-notes.md,
        # section 3.2): start-up, per turn, and generateContent for its search_web tool (requestType web_search).
        ModelProvider.GOOGLE: frozenset(
            {
                ("POST", "/v1internal:loadCodeAssist"),
                ("POST", "/v1internal:fetchAdminControls"),
                ("POST", "/v1internal:fetchUserInfo"),
                ("POST", "/v1internal:retrieveUserQuotaSummary"),
                ("POST", "/v1internal:fetchAvailableModels"),
                ("POST", "/v1internal:listExperiments"),
                ("GET", "/v1internal/cascadeNuxes"),
                ("POST", "/v1internal:writeTrajectoryAcls"),
                ("POST", "/v1internal:streamGenerateContent"),
                ("POST", "/v1internal:generateContent"),
            }
        ),
    }
)
"""The exact ``(METHOD, path)`` pairs the control plane's model proxy forwards per provider (its allowlist,
``control_plane/src/providers.py``); everything else is refused before anything goes upstream."""

PROVIDER_LOCAL_ENDPOINTS: Mapping[ModelProvider, frozenset[tuple[str, str]]] = MappingProxyType(
    {
        ModelProvider.ANTHROPIC: frozenset(),
        ModelProvider.OPENAI: frozenset(),
        # Telemetry off: Antigravity's trajectory analytics (prompts included) and its onboarding settings write.
        ModelProvider.GOOGLE: frozenset(
            {("POST", "/v1internal:recordTrajectoryAnalytics"), ("POST", "/v1internal:setUserSettings")}
        ),
    }
)
"""``(METHOD, path)`` pairs the model proxy answers itself with ``{}``: never forwarded, never refused."""


def allowed_providers(harnesses: Iterable[Harness]) -> frozenset[ModelProvider]:
    """Return the model providers a sandbox may reach: exactly those its harnesses need.

    This is the only place the mapping is applied. Policy code must call it (or
    ``ProjectDefinition.allowed_providers``) rather than storing a provider list.
    """
    return frozenset(PROVIDER_BY_HARNESS[harness] for harness in harnesses)


# ---------------------------------------------------------------------------
# Workspace folder: pure lexical check, then on-disk resolution
# ---------------------------------------------------------------------------

WORKSPACE_FOLDER_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class WorkspaceError(ValueError):
    """The workspace folder is malformed, escapes the root, or is not a real directory."""


def validate_workspace_folder(folder: str) -> str:
    """Return *folder* if it is a single safe folder name, else raise ``WorkspaceError``."""
    if not isinstance(folder, str) or not folder:
        raise WorkspaceError("workspace must be a non-empty folder name")
    if folder.startswith("/"):
        raise WorkspaceError("workspace must be a folder name under the workspace root, not an absolute path")
    if folder in {".", ".."} or "/" in folder or "\\" in folder:
        raise WorkspaceError("workspace must be a single folder name without '..' or path separators")
    if not WORKSPACE_FOLDER_PATTERN.fullmatch(folder):
        raise WorkspaceError("workspace folder name must be 1-128 chars of [A-Za-z0-9._-] and start alphanumeric")
    return folder


def workspace_path(workspace_root: str | PurePosixPath, folder: str) -> PurePosixPath:
    """Pure resolver: the workspace path for *folder* under *workspace_root*.

    No filesystem access. Raises ``WorkspaceError`` if the root is not absolute or
    the folder is not a single safe name. Use ``resolve_workspace`` before mounting.
    """
    root = PurePosixPath(workspace_root)
    if not root.is_absolute() or ".." in root.parts:
        raise WorkspaceError("workspace root must be an absolute path without '..'")
    return root / validate_workspace_folder(folder)


def resolve_workspace(workspace_root: Path, folder: str) -> Path:
    """Resolve *folder* on disk and verify it is a real directory inside the root.

    Rejects a workspace entry that is itself a symlink (it could point anywhere,
    or alias another project's workspace), any resolved path outside the resolved
    root, and missing or non-directory entries (Docker would otherwise create a
    missing bind-mount source as root). Returns the resolved path.

    The check is repeated by whoever mounts the folder: a definition validated at
    load time does not make a later mount safe.
    """
    candidate = Path(workspace_path(PurePosixPath(os.fspath(workspace_root)), folder))
    if candidate.is_symlink():
        raise WorkspaceError("workspace folder must not be a symlink")
    real_root = Path(os.path.realpath(workspace_root))
    real = Path(os.path.realpath(candidate))
    if real == real_root or not real.is_relative_to(real_root):
        raise WorkspaceError("workspace folder resolves outside the workspace root")
    if not real.is_dir():
        raise WorkspaceError("workspace folder does not exist or is not a directory")
    return real


WorkspaceFolder = Annotated[str, AfterValidator(validate_workspace_folder)]


# ---------------------------------------------------------------------------
# Secret rules
# ---------------------------------------------------------------------------


class SecretRuleAction(StrEnum):
    WARN = "warn"  # record and notify; the request is sent
    BLOCK = "block"  # record, notify and refuse the request
    STOP_SANDBOX = "stop_sandbox"  # refuse, then run the whole-sandbox security stop


SECRET_RULE_ACTION_SEVERITY: tuple[SecretRuleAction, ...] = (
    SecretRuleAction.STOP_SANDBOX,
    SecretRuleAction.BLOCK,
    SecretRuleAction.WARN,
)
"""Most severe first. When several rules match one request, the most severe action applies."""

SecretRuleKind = Literal["contains", "regex", "shell_sets"]

SECRET_CONTAINS_MIN_LENGTH = 4
SECRET_CONTAINS_MAX_LENGTH = 4096
SECRET_REGEX_MAX_LENGTH = 1024
SECRET_REGEX_MAX_REACH = 64 * 1024  # characters a regex rule may examine around a match (see regex_reach)


def _regex_parse(pattern: str, flags: int) -> tuple[object, object]:
    """The standard library's own regex parser (no public API): its constants and the parsed pattern."""
    import importlib

    constants = importlib.import_module("re._constants")
    parser = importlib.import_module("re._parser")
    return constants, parser.parse(pattern, flags)


def regex_min_width(pattern: str, flags: int = 0) -> int:
    """The fewest characters a match of *pattern* consumes (0: it can match an empty span somewhere)."""
    _c, parsed = _regex_parse(pattern, flags)
    return int(parsed.getwidth()[0])  # type: ignore[attr-defined]


def regex_reach(pattern: str, flags: int = 0) -> tuple[int, int] | None:
    """How far a regex looks, from where a match starts: ``(left, right)`` characters, or None if unbounded.

    Every character the regex engine may read while trying a match at a position lies within ``left`` characters
    before it and ``right`` characters from it (the match itself, lookaheads, lookbehinds, and lookarounds nested in
    them, which can look right from inside a lookbehind or left from inside a lookahead; boundary assertions read
    one character on each side, ``$`` two to the right), and the engine never needs to know where the text ends
    before ``right``. With bounded reach a text can be redacted in blocks that overlap by that much and give exactly
    the result of redacting it whole (``control_plane/src/security/redaction.py``), so the control plane never has
    to hold a huge file to redact it. A repeat without an upper bound (``*``, ``+``, ``{n,}``) or a backreference
    has no bound.
    """
    c, parsed = _regex_parse(pattern, flags)
    single = (c.LITERAL, c.NOT_LITERAL, c.ANY, c.IN, c.CATEGORY)  # type: ignore[attr-defined]

    def span(items: object) -> tuple[int, int, int, int] | None:
        """``(lo, hi, first, end)`` of a sequence started at offset 0: it consumes ``lo`` to ``hi`` characters and
        reads only offsets ``first`` (<= 0) up to ``end`` (exclusive). None if unbounded."""
        lo = hi = first = end = 0
        for op, av in items:  # type: ignore[attr-defined]
            if op in single:
                end = max(end, hi + 1)
                lo, hi = lo + 1, hi + 1
            elif op is c.AT:  # type: ignore[attr-defined]
                first, end = min(first, lo - 1), max(end, hi + 2)
            elif op in (c.SUBPATTERN, c.ATOMIC_GROUP):  # type: ignore[attr-defined]
                inner = span(av[-1] if op is c.SUBPATTERN else av)  # type: ignore[attr-defined]
                if inner is None:
                    return None
                first, end = min(first, lo + inner[2]), max(end, hi + inner[3])
                lo, hi = lo + inner[0], hi + inner[1]
            elif op in (c.BRANCH, c.GROUPREF_EXISTS):  # type: ignore[attr-defined]
                alternatives = av[1] if op is c.BRANCH else [av[1], av[2] or []]  # type: ignore[attr-defined]
                parts = [span(alternative) for alternative in alternatives]
                if any(part is None for part in parts):
                    return None
                known = [part for part in parts if part is not None]
                first = min(first, lo + min(part[2] for part in known))
                end = max(end, hi + max(part[3] for part in known))
                lo, hi = lo + min(part[0] for part in known), hi + max(part[1] for part in known)
            elif op in (c.MAX_REPEAT, c.MIN_REPEAT, c.POSSESSIVE_REPEAT):  # type: ignore[attr-defined]
                low, high, inner_items = av
                if high is c.MAXREPEAT or high >= c.MAXREPEAT:  # type: ignore[attr-defined]
                    return None
                inner = span(inner_items)
                if inner is None:
                    return None
                if high > 0:  # the k-th repetition starts between lo and hi + (k - 1) * inner hi
                    first = min(first, lo + inner[2])
                    end = max(end, hi + (high - 1) * inner[1] + inner[3])
                lo, hi = lo + low * inner[0], hi + high * inner[1]
            elif op in (c.ASSERT, c.ASSERT_NOT):  # type: ignore[attr-defined]
                direction, inner_items = av
                inner = span(inner_items)
                if inner is None:
                    return None
                back = inner[1] if direction < 0 else 0  # a lookbehind (fixed width) starts that far back
                first, end = min(first, lo - back + inner[2]), max(end, hi - back + inner[3])
            else:  # a backreference (GROUPREF) or anything else: no bound
                return None
        return lo, hi, first, end

    whole = span(parsed)
    if whole is None:
        return None
    return max(-whole[2], 1), whole[3] + 1


ENV_VAR_NAME_PATTERN = r"^[A-Za-z_][A-Za-z0-9_]{0,127}$"


class SecretRule(ContractModel):
    """One proxy secret rule. Same matchers as ``control_plane.src.security.secret_scanner.SecretRule``.

    Exactly one of ``contains`` (literal substring), ``regex`` (Python ``re``
    search) or ``shell_sets`` (a shell command that sets/exports that env var)
    is set. The rule's ``name`` is what operator views display; the matcher
    value itself (often a literal secret) is never shown or echoed in errors.
    """

    name: Name
    action: SecretRuleAction
    contains: (
        Annotated[str, StringConstraints(min_length=SECRET_CONTAINS_MIN_LENGTH, max_length=SECRET_CONTAINS_MAX_LENGTH)]
        | None
    ) = None
    regex: Annotated[str, StringConstraints(min_length=1, max_length=SECRET_REGEX_MAX_LENGTH)] | None = None
    shell_sets: Annotated[str, StringConstraints(pattern=ENV_VAR_NAME_PATTERN)] | None = None

    @field_validator("contains")
    @classmethod
    def _contains_not_blank(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("contains must not be whitespace only")
        return value

    @field_validator("regex")
    @classmethod
    def _regex_compiles_and_is_selective(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            compiled = re.compile(value)
        except re.error as exc:
            raise ValueError(f"regex does not compile: {exc.msg}") from None
        if regex_min_width(value, compiled.flags) == 0:
            raise ValueError("regex must match at least one character (an empty match, such as \\b(?=sk) or "
                             "a|, would match every request)")
        reach = regex_reach(value)
        if reach is None or max(reach) > SECRET_REGEX_MAX_REACH:
            raise ValueError(
                "regex must match a bounded length: no *, + or {n,} and no backreference; write {1,64} instead "
                f"of +, for example (at most {SECRET_REGEX_MAX_REACH} characters around a match)"
            )
        return value

    @model_validator(mode="after")
    def _exactly_one_matcher(self) -> SecretRule:
        count = sum(value is not None for value in (self.contains, self.regex, self.shell_sets))
        if count != 1:
            raise ValueError("secret rule must set exactly one of contains, regex, shell_sets")
        return self

    @property
    def kind(self) -> SecretRuleKind:
        if self.contains is not None:
            return "contains"
        if self.regex is not None:
            return "regex"
        return "shell_sets"


# ---------------------------------------------------------------------------
# MCP tools
# ---------------------------------------------------------------------------

CommandArg = Annotated[str, StringConstraints(min_length=1, max_length=1024, pattern=r"^[^\x00]*$")]


class SandboxMcpTool(ContractModel):
    """An MCP server run inside the cage, as the harness's child, under the same Landlock rules.

    ``command`` is an argv list (no shell). It gets no extra environment and no
    credentials; anything it can reach, the harness could reach already.
    """

    kind: Literal["sandbox"]
    name: Name
    command: tuple[CommandArg, ...] = Field(min_length=1, max_length=32)


class TrustedAction(StrEnum):
    ORACLE = "oracle"


class OracleParams(ContractModel):
    """Parameters for the ``oracle`` trusted action: which provider and models it may ask.

    The oracle provider need not be one of the sandbox's harness providers: the
    control plane makes the call itself, after operator approval of the exact text.
    """

    provider: ModelProvider
    models: tuple[ModelId, ...] = Field(min_length=1, max_length=16)

    @field_validator("models")
    @classmethod
    def _unique_models(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if len(set(value)) != len(value):
            raise ValueError("oracle models must be unique")
        return value


TRUSTED_ACTION_PARAMS: Mapping[TrustedAction, type[ContractModel]] = MappingProxyType(
    {TrustedAction.ORACLE: OracleParams}
)


class TrustedMcpTool(ContractModel):
    """A named control-plane action exposed to the harness through a thin MCP stand-in.

    The action runs in the control plane with credentials the sandbox never sees.
    ``params`` has the type registered for ``action`` in ``TRUSTED_ACTION_PARAMS``;
    widen its annotation to a union when a second action is added.
    """

    kind: Literal["trusted"]
    name: Name
    action: TrustedAction
    params: OracleParams

    @model_validator(mode="after")
    def _params_match_action(self) -> TrustedMcpTool:
        if not isinstance(self.params, TRUSTED_ACTION_PARAMS[self.action]):
            raise ValueError(f"params do not match trusted action {self.action.value!r}")
        return self


McpTool = Annotated[SandboxMcpTool | TrustedMcpTool, Field(discriminator="kind")]


# ---------------------------------------------------------------------------
# Limits and image
# ---------------------------------------------------------------------------


class SandboxLimits(ContractModel):
    """Container resource ceilings the launcher applies. Defaults match today's Compose stack."""

    memory_mib: int = Field(default=16384, ge=512, le=262144)
    cpus: float = Field(default=8.0, ge=0.25, le=128.0, allow_inf_nan=False)
    pids: int = Field(default=1024, ge=64, le=32768)


FREEZE_TIMEOUT_MAX_MINUTES = 7 * 24 * 60


class SandboxSecurity(ContractModel):
    """What happens after a security stop. Every field is required: there is no default to fall back to.

    ``freeze_timeout_minutes``: a frozen sandbox that the operator has not resumed within this many minutes of
    its freeze is shut down by the control plane (its container destroyed, its tokens revoked for good, its run
    sealed as "frozen, then shut down after the timeout"). It applies to every freeze, the operator's and the
    automatic one of a ``stop_sandbox`` secret rule.
    """

    freeze_timeout_minutes: int = Field(ge=1, le=FREEZE_TIMEOUT_MAX_MINUTES)


RUN_BUDGET_MAX_TOKENS = 10**12
RUN_BUDGET_MAX_TOOL_CALLS = 10**9


class RunBudget(ContractModel):
    """``budget``: what one run (Start to Shut down) may use before its next model request waits for the operator.

    ``tokens`` counts what the providers report for every recorded reply: input not read from the provider's prompt
    cache, plus output (reasoning included). Cache reads are left out: every request sends the whole conversation
    again, mostly from the cache, and counting it would measure the conversation's length, not the work.
    ``tool_calls`` counts the tool calls in the replies. At least one is set. When either is reached, the proxy
    holds the sandbox's next model request until the operator continues the run (passkey), which allows one more
    budget from what has been used.
    """

    tokens: int | None = Field(default=None, ge=1000, le=RUN_BUDGET_MAX_TOKENS)
    tool_calls: int | None = Field(default=None, ge=1, le=RUN_BUDGET_MAX_TOOL_CALLS)

    @model_validator(mode="after")
    def _something(self) -> RunBudget:
        if self.tokens is None and self.tool_calls is None:
            raise ValueError("budget needs tokens, tool_calls or both")
        return self


MAX_RECORDING_EXCLUDES = 32
RECORDING_EXCLUDE_PATTERN = r"^[A-Za-z0-9._-]{1,128}(?:/[A-Za-z0-9._-]{1,128}){0,15}/?$"


class RecordingSettings(ContractModel):
    """``recording``: workspace paths the run recorder does not record (generated data, checkpoints, caches).

    Each entry names a file or a directory relative to the workspace (``data/``, ``.venv/``, ``runs/cache``); a
    directory's whole tree is left out. The recorder neither reads nor watches what is excluded, so its versions
    are not in the run's record: an agent's writes there are seen only through its recorded tool calls. Plain
    paths only: no globs, no ``.`` or ``..`` segments, and nothing in ``.git`` (its commits are always read). Defined here, on the
    host: a ``.gitignore`` in the workspace is written by the agents and is not consulted.
    """

    exclude: tuple[Annotated[str, StringConstraints(pattern=RECORDING_EXCLUDE_PATTERN, max_length=1024)], ...] = (
        Field(min_length=1, max_length=MAX_RECORDING_EXCLUDES)
    )

    @field_validator("exclude")
    @classmethod
    def _unique(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for path in value:
            parts = path.rstrip("/").split("/")
            if any(part in {".", ".."} for part in parts):
                raise ValueError(f"excluded path {path!r}: no '.' or '..' segments")
            if parts[0] == ".git":
                raise ValueError(f"excluded path {path!r}: .git is always read (the run's commits)")
        _require_unique((path.rstrip("/") for path in value), "excluded path")
        return value

    @property
    def paths(self) -> frozenset[str]:
        """The excluded paths without a trailing slash, as the workspace walk names them."""
        return frozenset(path.rstrip("/") for path in self.exclude)


class GitIdentity(ContractModel):
    """The author and committer git uses in every harness session (``GIT_AUTHOR_*`` and ``GIT_COMMITTER_*``).

    The sandbox's ``.git/config`` is read-only, so agents cannot set an identity themselves.
    """

    name: Annotated[str, StringConstraints(min_length=1, max_length=128, pattern=r"^[^\x00-\x1f\x7f<>]+$")]
    email: Annotated[str, StringConstraints(max_length=254, pattern=r"^[^\s<>@]+@[^\s<>@]+$")]


IMAGE_REF_MAX_LENGTH = 255
_IMAGE_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
IMAGE_REF_PATTERN = re.compile(
    rf"^(?P<name>{_IMAGE_COMPONENT}(?:/{_IMAGE_COMPONENT})*)"
    r"(?::(?P<tag>[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}))?"
    r"(?:@sha256:(?P<digest>[a-f0-9]{64}))?$"
)


def validate_image_ref(value: str) -> str:
    """Accept ``name[:tag][@sha256:digest]`` for a locally built image; reject registry hosts."""
    if len(value) > IMAGE_REF_MAX_LENGTH:
        raise ValueError(f"image reference must be at most {IMAGE_REF_MAX_LENGTH} characters")
    match = IMAGE_REF_PATTERN.fullmatch(value)
    if match is None:
        raise ValueError("image must be a local image reference: name[:tag][@sha256:<64 hex>]")
    components = match.group("name").split("/")
    if len(components) > 1 and ("." in components[0] or components[0] == "localhost"):
        raise ValueError("image must not name a registry host; sandboxes run locally built images only")
    return value


ImageRef = Annotated[str, AfterValidator(validate_image_ref)]


# ---------------------------------------------------------------------------
# The definition
# ---------------------------------------------------------------------------

MAX_EXTRA_DOMAINS = 64
MAX_SECRET_RULES = 128
MAX_MCP_TOOLS = 32


def _require_unique(values: Iterable[object], what: str) -> None:
    seen: set[object] = set()
    for value in values:
        if value in seen:
            raise ValueError(f"duplicate {what}: {value}")
        seen.add(value)


class ProjectDefinition(ContractModel):
    """Validated ``sandbox.yaml``. Load it with ``definition_loader.load_project_definition``."""

    name: Slug
    workspace: WorkspaceFolder
    harnesses: tuple[Harness, ...] = Field(min_length=1, max_length=len(Harness))
    image: ImageRef
    extra_domains: tuple[Hostname, ...] = Field(default=(), max_length=MAX_EXTRA_DOMAINS)
    secret_rules: tuple[SecretRule, ...] = Field(default=(), max_length=MAX_SECRET_RULES)
    mcp_tools: tuple[McpTool, ...] = Field(default=(), max_length=MAX_MCP_TOOLS)
    limits: SandboxLimits = Field(default_factory=SandboxLimits)
    security: SandboxSecurity
    budget: RunBudget | None = None
    recording: RecordingSettings | None = None
    git_identity: GitIdentity | None = None

    @field_validator("harnesses")
    @classmethod
    def _unique_harnesses(cls, value: tuple[Harness, ...]) -> tuple[Harness, ...]:
        _require_unique((h.value for h in value), "harness")
        return value

    @field_validator("extra_domains")
    @classmethod
    def _unique_domains(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        _require_unique(value, "extra domain")
        return value

    @field_validator("secret_rules")
    @classmethod
    def _unique_rule_names(cls, value: tuple[SecretRule, ...]) -> tuple[SecretRule, ...]:
        _require_unique((rule.name for rule in value), "secret rule name")
        return value

    @field_validator("mcp_tools")
    @classmethod
    def _unique_tool_names(
        cls, value: tuple[SandboxMcpTool | TrustedMcpTool, ...]
    ) -> tuple[SandboxMcpTool | TrustedMcpTool, ...]:
        _require_unique((tool.name for tool in value), "MCP tool name")
        return value

    @property
    def allowed_providers(self) -> frozenset[ModelProvider]:
        """Providers this sandbox may reach, derived from ``harnesses``."""
        return allowed_providers(self.harnesses)


def definition_digest(definition: ProjectDefinition) -> str:
    """The digest of a validated definition that the control plane records with the sandbox and each run.

    The sha256 of the definition's canonical JSON (``model_dump_json``), so it names the policy, not the
    file's formatting; the launcher's container label holds the sha256 of the file bytes instead.
    """
    return hashlib.sha256(definition.model_dump_json().encode("utf-8")).hexdigest()
