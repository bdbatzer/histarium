"""Control-plane configuration: one strict TOML file shared by the operator and proxy containers.

The file is ``/etc/histarium/control-plane.toml`` unless ``HISTARIUM_CP_CONFIG``
names another. It must exist: ``[sandbox_facing] max_held_bytes_per_sandbox``
has no default. Every other key has one. Unknown keys are errors, like the
launcher's config. ``examples/control-plane.toml`` lists every key.

Paths (which container mounts which: ``control_plane/AGENTS.md``, "Containers"):

``state_dir``           operator: ``state.db`` and the master ``access.db``, ``credentials/`` (the ChatGPT login,
                        0600), ``activity/`` (security events, operator audit), ``web-push-key.pem`` (0600).
``runs_dir``            operator: recorded runs, ``<sandbox>/<run-id>/`` (``run.db``, ``blobs/``). Its own
                        filesystem (``deploy up`` checks), so recordings filling it never stop the security state.
``shared_dir``          written by the operator, read-only in the proxy (setgid ``histarium-proxy``): the access
                        snapshot ``access.db`` (``access_db``) and what the proxy injects in ``credentials/``
                        (``anthropic-oauth.json``, ``openai-chatgpt-access.json``, ``google-access.json``; 0640).
``rpc_socket``          the operator's RPC socket for the proxy (in ``shared_dir``).
``proxy_state_dir``     the proxy's own: ``activity/`` (``activity.jsonl``, ``security-audit.jsonl``) and
                        ``userinfo-ca/`` (the CA whose key never leaves the proxy, ``sandbox_facing/userinfo.py``).
``relay_socket``        the proxy's runner relay (the operator reaches each sandbox's runner through it).
``gitlog_jobs_dir``     the operator's confined ``.git`` copies, read-only in the git worker container.
``gitlog_socket``       the git worker's socket.
``definitions_root``    project definitions (``<project>/sandbox.yaml``); operator, read-only.
``workspace_root``      workspaces; operator, read-only (the definition loader checks the folder exists).
``credentials_dir``     operator-installed API keys (``anthropic.env``, ``openai.env``; Google has none: the
                        control plane's sign-in only); read-only in both, never in a sandbox.
``launcher_socket``     the host launcher's Unix socket (operator only).
``runner_secrets_dir``  per-start runner secrets written by the launcher; operator only, read-only.
``attachments_root``    ``<sandbox>/`` attachment folders (made by the launcher, group ``histarium-cp``); operator.

``[uids]`` names the host uid of each container (operator, proxy, git worker): every local socket between
them admits only the expected peer uid, and the proxy accepts only sign-in files owned by the operator's.

Sandbox-facing settings live under ``[sandbox_facing]``, the operator listener
and passkey settings under ``[operator]``, workspace-watching and diff bounds under
``[files]``, provider upstream overrides under ``[providers.<name>]``, the
ChatGPT login's upstream, sign-in and token endpoints under ``[chatgpt]``, the Claude
sign-in's OAuth endpoints under ``[anthropic_login]``, the Google sign-in's under ``[google_login]``, and Web Push
notifications (off without it) under ``[web_push]``. Unknown keys are refused. Secret rules belong in each
sandbox's ``sandbox.yaml``.
"""

from __future__ import annotations

import ipaddress
import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import MISSING, dataclass, field, fields, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any, get_type_hints
from urllib.parse import urlsplit

from shared_data.common import ModelProvider
from shared_data.control_plane_rpc import BLOB_MAX_BYTES

CONFIG_ENV = "HISTARIUM_CP_CONFIG"
DEFAULT_CONFIG_PATH = Path("/etc/histarium/control-plane.toml")

DEFAULT_UPSTREAMS: Mapping[ModelProvider, str] = MappingProxyType(
    {
        ModelProvider.ANTHROPIC: "https://api.anthropic.com",
        ModelProvider.OPENAI: "https://api.openai.com",
        ModelProvider.GOOGLE: "https://daily-cloudcode-pa.googleapis.com",  # Code Assist, agy's default host
    }
)


class ConfigError(ValueError):
    """The control-plane configuration is invalid."""


@dataclass(frozen=True)
class SandboxFacingSettings:
    """The sandbox-facing listener. Every bound here is reachable by an untrusted sandbox."""

    host: str = "0.0.0.0"
    port: int = 8080
    max_body_bytes: int = 8 * 1024 * 1024  # per model request (decompressed)
    max_concurrent_requests_per_sandbox: int = 16  # model requests in flight per sandbox (429 beyond)
    request_memory_budget_bytes: int = 512 * 1024 * 1024  # all buffered request bodies, times a parse factor
    max_connections: int = 512  # open connections on this port in total
    max_connections_per_peer: int = 128  # open connections per peer address (one sandbox)
    body_read_timeout_seconds: float = 60.0
    memory_limit_bytes: int = 1024 * 1024 * 1024  # RLIMIT_AS of this process (0: none); the operator keeps the rest
    requests_per_minute: int = 240  # per harness session, refused ones included
    connects_per_minute: int = 600  # forward-proxy CONNECTs per harness session, refused ones included
    auth_failures_per_minute: int = 60  # per peer address
    max_tunnels_per_sandbox: int = 64
    tunnel_idle_timeout_seconds: float = 300.0
    connect_timeout_seconds: float = 10.0
    request_head_timeout_seconds: float = 10.0
    upstream_read_timeout_seconds: float = 600.0
    watch_interval_seconds: float = 0.2  # how often revocations are checked for open streams and tunnels
    # Required, no default: the bytes of in-flight model replies a frozen sandbox may have held in the proxy's
    # memory (model_proxy._Relay). Beyond it the reply is closed, recorded with what was read and marked discarded.
    max_held_bytes_per_sandbox: int = field(kw_only=True)

    def __post_init__(self) -> None:
        # A recorded text is cut only beyond one blob (``BLOB_MAX_BYTES``); no request text may be that long, so a
        # request the proxy forwards is always recorded whole (review 8).
        if not 0 < self.max_body_bytes <= BLOB_MAX_BYTES:
            raise ValueError(f"sandbox_facing.max_body_bytes must be at most {BLOB_MAX_BYTES} (one recorder blob)")
        if self.max_held_bytes_per_sandbox <= 0:
            raise ValueError("sandbox_facing.max_held_bytes_per_sandbox must be positive")


@dataclass(frozen=True)
class OperatorSettings:
    """The operator listener and its passkey (WebAuthn) settings.

    ``origin`` is the exact origin the browser uses: ``http://localhost:8090`` in
    the VM (``localhost`` is a secure context, so WebAuthn and ``Secure`` cookies
    work over plain HTTP there), or ``https://<host>.<tailnet>.ts.net`` behind
    Tailscale Serve. ``rp_id`` is that origin's host (or a registrable suffix of
    it); passkeys are bound to it, so changing it means enrolling again.
    """

    host: str = "egress"  # the egress-network address, found at startup (operator_app/listener.py); or loopback
    port: int = 8090
    origin: str = "http://localhost:8090"
    rp_id: str = "localhost"
    rp_name: str = "Histarium"
    session_idle_minutes: float = 120.0
    session_absolute_hours: float = 12.0
    check_host: bool = True  # refuse requests whose Host header is not the origin's host (DNS rebinding)

    @property
    def origin_host(self) -> str:
        return urlsplit(self.origin).netloc



@dataclass(frozen=True)
class FileSettings:
    """Bounds for watching a run's workspace and for diffs of its versions (workspace content is untrusted)."""

    diff_input_max_bytes: int = 2 * 1024 * 1024
    diff_input_max_lines: int = 10_000
    git_log_timeout_seconds: float = 10.0


@dataclass(frozen=True)
class ChatGptSettings:
    """The control plane's own ChatGPT (Codex) login: where model requests and token refreshes go.

    The values are what Codex CLI 0.169.0 uses (``docs/harness-notes.md``, section 2; its
    ``codex-rs/login`` and ``backend-client`` sources): the Responses route of the ChatGPT backend, the
    issuer whose device-code endpoints ``codex login --device-auth`` uses, the OAuth token endpoint and client
    id of the Codex login, and the usage endpoint Codex reads its rate limits from (the status check: an
    authenticated request that spends no model tokens).
    """

    upstream: str = "https://chatgpt.com/backend-api/codex"
    issuer: str = "https://auth.openai.com"
    token_url: str = "https://auth.openai.com/oauth/token"
    client_id: str = "app_EMoamEEZ73f0CkXaXp7hrann"
    status_url: str = "https://chatgpt.com/backend-api/wham/usage"
    refresh_margin_seconds: float = 300.0  # refresh this long before the access token expires
    refresh_timeout_seconds: float = 30.0


@dataclass(frozen=True)
class AnthropicLoginSettings:
    """The Claude sign-in: the OAuth flow ``claude setup-token`` (Claude Code 2.1.325) runs.

    Its authorize URL for a Claude subscription, the manual redirect (the operator pastes the code shown
    there back into the dialog), the token endpoint, Claude Code's OAuth client id, the inference-only scope
    and the one-year lifetime ``setup-token`` asks for.
    """

    authorize_url: str = "https://claude.com/cai/oauth/authorize"
    token_url: str = "https://platform.claude.com/v1/oauth/token"
    redirect_uri: str = "https://platform.claude.com/oauth/code/callback"
    client_id: str = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
    scope: str = "user:inference"
    expires_in_seconds: int = 31_536_000


@dataclass(frozen=True)
class GoogleLoginSettings:
    """The Google sign-in for Antigravity CLI: the PKCE paste-code flow agy 1.5.23 runs (harness notes 3.3).

    ``client_id`` and ``client_secret`` are agy's own OAuth client, an installed-app client whose "secret" is
    embedded in every copy of the published binary: public values, not secrets (Google's installed-app flows treat
    them so; PKCE protects the exchange). The redirect page shows the code (or its URL) the operator pastes back.
    ``scope`` is what agy asks for, space-separated. The access token lasts an hour; the operator process refreshes it
    ``refresh_margin_seconds`` before it expires (``google_login.py``).
    """

    authorize_url: str = "https://accounts.google.com/o/oauth2/v2/auth"
    token_url: str = "https://oauth2.googleapis.com/token"
    redirect_uri: str = "https://antigravity.google/oauth-callback"
    client_id: str = "1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com"
    client_secret: str = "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"  # public: agy's installed-app client secret
    scope: str = (
        "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email "
        "https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/cclog "
        "https://www.googleapis.com/auth/experimentsandconfigs https://www.googleapis.com/auth/aicode openid"
    )
    refresh_margin_seconds: float = 300.0
    refresh_timeout_seconds: float = 30.0


@dataclass(frozen=True)
class ApprovalSettings:
    egress_ttl_seconds: float = 300.0  # how long a held CONNECT waits for the operator (max 1 hour)
    poll_interval_seconds: float = 0.25


@dataclass(frozen=True)
class WebPushSettings:
    """``[web_push]``: send notifications to the browsers that turn them on (``src/notifications/``). Without the
    section there is no Web Push; the UI still shows everything."""

    contact: str  # the VAPID subject push services may write to: mailto:<address> or an https URL


@dataclass(frozen=True)
class UidSettings:
    """The host uid each control-plane container runs as (``deploy``); the local sockets check them."""

    operator: int = 10001
    proxy: int = 10002
    gitlog: int = 10003


_PATH_FIELDS = (
    "state_dir",
    "runs_dir",
    "shared_dir",
    "rpc_socket",
    "proxy_state_dir",
    "relay_socket",
    "gitlog_jobs_dir",
    "gitlog_socket",
    "definitions_root",
    "workspace_root",
    "credentials_dir",
    "launcher_socket",
    "runner_secrets_dir",
    "attachments_root",
)


@dataclass(frozen=True)
class ControlPlaneConfig:
    state_dir: Path = Path("/var/lib/histarium")
    runs_dir: Path = Path("/var/lib/histarium-runs")
    shared_dir: Path = Path("/var/lib/histarium-shared")
    rpc_socket: Path = Path("/var/lib/histarium-shared/operator.sock")
    proxy_state_dir: Path = Path("/var/lib/histarium-proxy")
    relay_socket: Path = Path("/var/lib/histarium-proxy/relay/relay.sock")
    gitlog_jobs_dir: Path = Path("/var/lib/histarium-gitlog/jobs")
    gitlog_socket: Path = Path("/var/lib/histarium-gitlog/run/gitlog.sock")
    definitions_root: Path = Path("/srv/histarium/sandboxes")
    workspace_root: Path = Path("/srv/histarium/workspaces")
    credentials_dir: Path = Path("/etc/histarium/credentials")
    launcher_socket: Path = Path("/run/histarium/launcher.sock")
    runner_secrets_dir: Path = Path("/run/histarium/runner-secrets")
    attachments_root: Path = Path("/srv/histarium/attachments")
    runner_url_template: str = "http://histarium-sbx-{sandbox}:7000"
    network_binding: bool = True  # bind sandbox traffic to the network it arrives on (off only in tests)
    sandbox_facing: SandboxFacingSettings = field(kw_only=True)  # required: it holds a limit without a default
    operator: OperatorSettings = field(default_factory=OperatorSettings)
    approvals: ApprovalSettings = field(default_factory=ApprovalSettings)
    files: FileSettings = field(default_factory=FileSettings)
    chatgpt: ChatGptSettings = field(default_factory=ChatGptSettings)
    anthropic_login: AnthropicLoginSettings = field(default_factory=AnthropicLoginSettings)
    google_login: GoogleLoginSettings = field(default_factory=GoogleLoginSettings)
    uids: UidSettings = field(default_factory=UidSettings)
    web_push: WebPushSettings | None = None
    upstreams: Mapping[ModelProvider, str] = field(default_factory=lambda: dict(DEFAULT_UPSTREAMS))

    def __post_init__(self) -> None:
        for name in _PATH_FIELDS:
            if not getattr(self, name).is_absolute():
                raise ConfigError(f"{name} must be an absolute path")
        _check_operator(self.operator)
        _check_files(self.files)
        if "{sandbox}" not in self.runner_url_template:
            raise ConfigError("runner_url_template must contain {sandbox}")
        if not 0 < self.approvals.egress_ttl_seconds <= 3600:
            raise ConfigError("approvals.egress_ttl_seconds must be in (0, 3600]")
        for provider in ModelProvider:
            if provider not in self.upstreams:
                raise ConfigError(f"no upstream for provider {provider.value}")
        uids = (self.uids.operator, self.uids.proxy, self.uids.gitlog)
        if len(set(uids)) != 3 and len(set(uids)) != 1:  # one uid for all: tests and local development only
            raise ConfigError("uids.operator, uids.proxy and uids.gitlog must differ")

    @property
    def state_db(self) -> Path:
        return self.state_dir / "state.db"

    @property
    def web_push_key(self) -> Path:
        """The operator's VAPID key (0600; made on first start with ``[web_push]``)."""
        return self.state_dir / "web-push-key.pem"

    @property
    def access_db(self) -> Path:
        """What the proxy reads to authorize requests (``store/access.py``); written by the operator only."""
        return self.shared_dir / "access.db"

    @property
    def activity_dir(self) -> Path:
        """The operator's logs: ``security-events.jsonl``, ``operator-audit.jsonl``."""
        return self.state_dir / "activity"

    @property
    def proxy_activity_dir(self) -> Path:
        """The proxy's logs: ``activity.jsonl``, ``security-audit.jsonl``."""
        return self.proxy_state_dir / "activity"

    @property
    def login_dir(self) -> Path:
        """The control plane's own sign-ins (written by the operator, 0640, read by the proxy): ``login_files.py``."""
        return self.shared_dir / "credentials"

    @property
    def chatgpt_login_path(self) -> Path:
        """The ChatGPT login for Codex, with its rotating refresh token: the operator's alone (``chatgpt_login.py``)."""
        return self.state_dir / "credentials" / "openai-chatgpt.json"

    @property
    def chatgpt_access_path(self) -> Path:
        """What the proxy injects of the ChatGPT login: access token, account id, expiry (0640)."""
        return self.login_dir / "openai-chatgpt-access.json"

    @property
    def anthropic_login_path(self) -> Path:
        """The Claude sign-in for Claude Code (``anthropic_login.py``)."""
        return self.login_dir / "anthropic-oauth.json"

    @property
    def google_login_path(self) -> Path:
        """The Google sign-in for Antigravity CLI, with its refresh token: the operator's alone (google_login.py)."""
        return self.state_dir / "credentials" / "google-oauth.json"

    @property
    def google_access_path(self) -> Path:
        """What the proxy injects of the Google sign-in: access token and expiry (0640)."""
        return self.login_dir / "google-access.json"

    def runner_url(self, sandbox: str) -> str:
        return self.runner_url_template.format(sandbox=sandbox)


def _check_operator(operator: OperatorSettings) -> None:
    if operator.host != "egress":
        try:
            host_ip = ipaddress.ip_address(operator.host)
        except ValueError:
            raise ConfigError('operator.host must be "egress" or an IP address') from None
        if host_ip.is_unspecified:
            # 0.0.0.0 / :: would include every sandbox network the launcher attaches (review H1).
            raise ConfigError('operator.host must not be a wildcard address; use "egress"')
    parts = urlsplit(operator.origin)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConfigError("operator.origin must be an http(s) origin such as https://histarium.example.ts.net")
    if parts.path not in ("", "/") or parts.query or parts.fragment or parts.username or parts.password:
        raise ConfigError("operator.origin must be scheme://host[:port] only")
    if operator.origin.endswith("/"):
        raise ConfigError("operator.origin must not end with '/'")
    host = parts.hostname
    if parts.scheme == "http" and host != "localhost":
        # WebAuthn and Secure cookies need a secure context; plain HTTP is one only on localhost.
        raise ConfigError("operator.origin may use http only for localhost; use https (Tailscale Serve) otherwise")
    rp_id = operator.rp_id
    if not rp_id or rp_id != rp_id.lower() or (host != rp_id and not host.endswith("." + rp_id)):
        raise ConfigError("operator.rp_id must be the origin's host or a registrable suffix of it")
    if not 0 < operator.session_idle_minutes <= 24 * 60:
        raise ConfigError("operator.session_idle_minutes must be in (0, 1440]")
    if not 0 < operator.session_absolute_hours <= 24 * 7:
        raise ConfigError("operator.session_absolute_hours must be in (0, 168]")


def _check_files(files: FileSettings) -> None:
    for name in ("diff_input_max_bytes", "diff_input_max_lines"):
        if getattr(files, name) <= 0:
            raise ConfigError(f"files.{name} must be positive")
    if not 0 < files.git_log_timeout_seconds <= 120:
        raise ConfigError("files.git_log_timeout_seconds must be in (0, 120]")


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def _check_keys(raw: Mapping[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise ConfigError(f"unknown key(s) in {where}: {', '.join(unknown)}")


def _section[T](cls: type[T], raw: Any, where: str) -> T:
    if not isinstance(raw, dict):
        raise ConfigError(f"{where} must be a table")
    declared = fields(cls)  # type: ignore[arg-type]
    _check_keys(raw, {f.name for f in declared}, where)
    for f in declared:
        if f.default is MISSING and f.default_factory is MISSING and f.name not in raw:
            raise ConfigError(f"{where}.{f.name} is required (it has no default)")
    types = get_type_hints(cls)
    values: dict[str, Any] = {}
    for name, value in raw.items():
        expected = types[name]
        if expected is float and isinstance(value, int) and not isinstance(value, bool):
            value = float(value)
        if type(value) is not expected:
            raise ConfigError(f"{where}.{name} must be a {expected.__name__}")
        values[name] = value
    return cls(**values)


def _upstream(provider: str, raw: Any, *, allow_http: bool) -> tuple[ModelProvider, str]:
    try:
        key = ModelProvider(provider)
    except ValueError:
        raise ConfigError(f"unknown provider {provider!r}") from None
    if not isinstance(raw, dict):
        raise ConfigError(f"providers.{provider} must be a table")
    _check_keys(raw, {"upstream"}, f"providers.{provider}")
    url = raw.get("upstream")
    if not isinstance(url, str):
        raise ConfigError(f"providers.{provider}.upstream must be a string")
    _check_url(url, f"providers.{provider}.upstream", allow_http=allow_http)
    return key, url.rstrip("/")


def _check_url(url: str, where: str, *, allow_http: bool) -> None:
    parts = urlsplit(url)
    schemes = ("https", "http") if allow_http else ("https",)
    if parts.scheme not in schemes or not parts.hostname or parts.query or parts.fragment or parts.username:
        raise ConfigError(f"{where} must be an https URL without credentials or query")


def parse_config(raw: Mapping[str, Any]) -> ControlPlaneConfig:
    """Build a config from a parsed TOML document. Raises ``ConfigError``."""
    top = {f.name for f in fields(ControlPlaneConfig)} - {"upstreams"}
    _check_keys(raw, top | {"providers", "allow_http_upstreams"}, "control-plane config")
    allow_http = raw.get("allow_http_upstreams", False)
    if not isinstance(allow_http, bool):
        raise ConfigError("allow_http_upstreams must be a boolean")
    kwargs: dict[str, Any] = {}
    for name in _PATH_FIELDS:
        if name in raw:
            if not isinstance(raw[name], str):
                raise ConfigError(f"{name} must be a string")
            kwargs[name] = Path(raw[name])
    if "runner_url_template" in raw:
        if not isinstance(raw["runner_url_template"], str):
            raise ConfigError("runner_url_template must be a string")
        kwargs["runner_url_template"] = raw["runner_url_template"]
    if "network_binding" in raw:
        if not isinstance(raw["network_binding"], bool):
            raise ConfigError("network_binding must be a boolean")
        kwargs["network_binding"] = raw["network_binding"]
    if "sandbox_facing" not in raw:
        raise ConfigError("[sandbox_facing] is required (max_held_bytes_per_sandbox has no default)")
    try:
        kwargs["sandbox_facing"] = _section(SandboxFacingSettings, raw["sandbox_facing"], "sandbox_facing")
    except ValueError as exc:
        raise ConfigError(str(exc)) from None
    if "operator" in raw:
        kwargs["operator"] = _section(OperatorSettings, raw["operator"], "operator")
    if "approvals" in raw:
        kwargs["approvals"] = _section(ApprovalSettings, raw["approvals"], "approvals")
    if "uids" in raw:
        uids = _section(UidSettings, raw["uids"], "uids")
        if min(uids.operator, uids.proxy, uids.gitlog) <= 0:
            raise ConfigError("uids must be positive (no container runs as root)")
        kwargs["uids"] = uids
    if "files" in raw:
        kwargs["files"] = _section(FileSettings, raw["files"], "files")
    if "web_push" in raw:
        web_push = _section(WebPushSettings, raw["web_push"], "web_push")
        contact = web_push.contact
        mail = contact.removeprefix("mailto:")
        if not ((contact.startswith("mailto:") and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", mail))
                or (contact.startswith("https://") and urlsplit(contact).hostname and " " not in contact)):
            raise ConfigError('web_push.contact must be "mailto:<address>" or an https URL')
        kwargs["web_push"] = web_push
    if "chatgpt" in raw:
        chatgpt = _section(ChatGptSettings, raw["chatgpt"], "chatgpt")
        for name in ("upstream", "issuer", "token_url", "status_url"):
            _check_url(getattr(chatgpt, name), f"chatgpt.{name}", allow_http=allow_http)
        if not 0 < chatgpt.refresh_margin_seconds <= 3600 or not 0 < chatgpt.refresh_timeout_seconds <= 120:
            raise ConfigError("chatgpt.refresh_margin_seconds or refresh_timeout_seconds out of range")
        kwargs["chatgpt"] = replace(chatgpt, upstream=chatgpt.upstream.rstrip("/"), issuer=chatgpt.issuer.rstrip("/"))
    if "google_login" in raw:
        google = _section(GoogleLoginSettings, raw["google_login"], "google_login")
        for name in ("authorize_url", "token_url", "redirect_uri"):
            _check_url(getattr(google, name), f"google_login.{name}", allow_http=allow_http)
        if not 0 < google.refresh_margin_seconds <= 1800 or not 0 < google.refresh_timeout_seconds <= 120:
            raise ConfigError("google_login.refresh_margin_seconds or refresh_timeout_seconds out of range")
        if not google.scope.split():
            raise ConfigError("google_login.scope must name at least one scope")
        kwargs["google_login"] = google
    if "anthropic_login" in raw:
        login = _section(AnthropicLoginSettings, raw["anthropic_login"], "anthropic_login")
        for name in ("authorize_url", "token_url", "redirect_uri"):
            _check_url(getattr(login, name), f"anthropic_login.{name}", allow_http=allow_http)
        if not 3600 <= login.expires_in_seconds <= 31_536_000:
            raise ConfigError("anthropic_login.expires_in_seconds must be in [3600, 31536000]")
        kwargs["anthropic_login"] = login
    upstreams = dict(DEFAULT_UPSTREAMS)
    providers = raw.get("providers", {})
    if not isinstance(providers, dict):
        raise ConfigError("providers must be a table")
    for name, section in providers.items():
        key, url = _upstream(name, section, allow_http=allow_http)
        upstreams[key] = url
    kwargs["upstreams"] = upstreams
    return ControlPlaneConfig(**kwargs)


def load_config(path: Path | None = None) -> ControlPlaneConfig:
    """Load the config file (``HISTARIUM_CP_CONFIG`` or the default path); it must exist."""
    if path is None:
        path = Path(os.environ.get(CONFIG_ENV) or DEFAULT_CONFIG_PATH)
    try:
        with open(path, "rb") as handle:
            raw = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from None
    return parse_config(raw)
