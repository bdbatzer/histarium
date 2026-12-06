from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import os
import secrets
import sys
import threading
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fakes import FakeLauncher, FakeRunner, FakeUpstream
from shared_data.common import Harness, ModelProvider
from shared_data.definitions import ProjectDefinition
from shared_data.launcher import SandboxState
from shared_data.operator_api import AccessState
from soft_authenticator import SoftAuthenticator

from src.clients.launcher import LauncherClient
from src.clients.runner import new_runner_http_session
from src.clock import utc_now
from src.config import ControlPlaneConfig, SandboxFacingSettings, UidSettings
from src.connections import AccessWatcher, ConnectionRegistry, StoreAccess
from src.events import SecurityEventPipeline
from src.operator_app.app import create_operator_app
from src.operator_app.auth import SESSION_COOKIE, create_enrollment_code
from src.operator_app.http import uvicorn_options
from src.operator_app.services import ProviderHttp
from src.rpc.server import RpcServer
from src.rpc.service import OperatorRpc
from src.sandbox_facing.server import SandboxFacingServer
from src.store import AsyncStore, CutoffSide, TokenBinding
from src.supervisor import SessionSupervisor
from src.tokens import hash_token, mint_session_token
from src.workspace_files.gitlog_service import GitlogService


def make_definition(name: str = "alpha", **overrides: Any) -> ProjectDefinition:
    data: dict[str, Any] = {
        "name": name,
        "workspace": name,
        "harnesses": ["claude-code"],
        "image": f"histarium-sandbox-{name}:test",
        "extra_domains": ["pypi.org"],
        "secret_rules": [],
        "security": {"freeze_timeout_minutes": 60},
    }
    data.update(overrides)
    return ProjectDefinition.model_validate_json(json.dumps(data))


def socket_dir(tmp_path: Path) -> Path:
    """A short directory for this test's Unix sockets (macOS limits socket paths to ~104 bytes)."""
    path = Path("/tmp") / f"g-{hashlib.sha256(str(tmp_path).encode()).hexdigest()[:12]}"
    path.mkdir(mode=0o700, exist_ok=True)
    return path


MINIMAL_CONFIG: dict[str, Any] = {"sandbox_facing": {"max_held_bytes_per_sandbox": 1024}}
"""The least a control-plane.toml holds: its one setting without a default."""
MINIMAL_TOML = "[sandbox_facing]\nmax_held_bytes_per_sandbox = 1024\n"  # the same, as the file's last table
HELD_BYTES = 64 * 1024 * 1024  # the tests' max_held_bytes_per_sandbox


def make_config(tmp_path: Path, **overrides: Any) -> ControlPlaneConfig:
    sandbox_facing = overrides.pop(
        "sandbox_facing",
        SandboxFacingSettings(host="127.0.0.1", port=0, watch_interval_seconds=0.05, connect_timeout_seconds=2.0,
                              max_held_bytes_per_sandbox=HELD_BYTES),
    )
    sockets = socket_dir(tmp_path)
    uid = os.getuid()
    config = ControlPlaneConfig(
        state_dir=tmp_path / "state",
        runs_dir=tmp_path / "runs",
        shared_dir=tmp_path / "shared",  # the proxy's snapshot of the access tables, published by the store
        rpc_socket=sockets / "operator.sock",
        proxy_state_dir=tmp_path / "proxy",
        relay_socket=sockets / "relay.sock",
        gitlog_jobs_dir=tmp_path / "gitlog-jobs",
        gitlog_socket=sockets / "gitlog.sock",
        uids=UidSettings(operator=uid, proxy=uid, gitlog=uid),
        definitions_root=tmp_path / "sandboxes",
        workspace_root=tmp_path / "workspaces",
        credentials_dir=tmp_path / "credentials",
        launcher_socket=tmp_path / "launcher.sock",
        runner_secrets_dir=tmp_path / "runner-secrets",
        attachments_root=tmp_path / "attachments",
        network_binding=False,
        sandbox_facing=sandbox_facing,
    )
    return replace(config, **overrides)


async def seed_session(
    store: AsyncStore,
    definition: ProjectDefinition,
    *,
    session_id: str = "session-0001",
    harness: Harness = Harness.CLAUDE_CODE,
    provider: ModelProvider = ModelProvider.ANTHROPIC,
    started: bool = True,
) -> str:
    """Record a running sandbox and a live session; return a freshly issued token."""
    now = utc_now()
    if started:
        await store.run(
            lambda s: s.record_sandbox_started(
                definition.name, definition, definition_sha256="0" * 64, state=SandboxState.RUNNING, at=now
            )
        )
    await store.run(lambda s: s.create_session(session_id, definition.name, harness, has_hooks=True, at=now))
    token = mint_session_token()
    binding = TokenBinding(sandbox=definition.name, session_id=session_id, harness=harness, provider=provider)
    await store.run(lambda s: s.issue_token(hash_token(token), binding, at=now))
    return token


async def resume(supervisor: SessionSupervisor, name: str = "alpha") -> Any:
    """``SessionSupervisor.resume`` as the route calls it: bound to the freeze as it is now (its newest cutoff and
    ``frozen_at``, read before the step-up)."""
    record = await supervisor.store.run(lambda s: s.get_sandbox(name))
    cutoff = await supervisor.store.run(lambda s: s.latest_cutoff(name))
    frozen_at = record.suspension.frozen_at if record is not None and record.suspension is not None else utc_now()
    return await supervisor.resume(name, expected_cutoff=cutoff or 0, frozen_at=frozen_at)


async def resume_in_store(store: AsyncStore, name: str = "alpha") -> None:
    """What the operator's Resume does in the store once the launcher confirmed the thaw (tests that only need the
    sandbox usable again; the Resume itself is ``SessionSupervisor.resume``)."""
    record = await store.run(lambda s: s.get_sandbox(name))
    if record is None or record.access is not AccessState.SUSPENDED:
        return
    await store.run(lambda s: s.record_sandbox_state(name, SandboxState.RUNNING, utc_now()))
    latest = await store.run(lambda s: s.latest_cutoff(name))
    assert latest is not None
    await store.run(lambda s: s.lift_suspension(name, expected_cutoff=latest, at=utc_now()))


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[AsyncStore]:
    (tmp_path / "shared").mkdir(exist_ok=True)
    opened = await AsyncStore.open(tmp_path / "state" / "state.db", publish_to=tmp_path / "shared" / "access.db")
    yield opened
    await opened.close()


@pytest.fixture(autouse=True)
def gitlog_worker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[GitlogService]:
    """The git worker container's service, on this test's socket and jobs directory (``make_config``). Where the
    kernel cannot limit an address space (macOS), its worker runs through a test wrapper with the CPU limit only."""
    if sys.platform != "linux":
        from src.workspace_files import gitlog_service

        monkeypatch.setattr(gitlog_service, "WORKER", Path(__file__).with_name("gitlog_worker_cpu_limit_only.py"))
    config = make_config(tmp_path)
    config.gitlog_jobs_dir.mkdir(parents=True, exist_ok=True)
    service = GitlogService(config.gitlog_socket, config.gitlog_jobs_dir, client_uid=os.getuid())
    service.bind()
    thread = threading.Thread(target=service.serve_forever, daemon=True)
    thread.start()
    yield service
    service.close()
    thread.join(5)  # else its accept() could take a later test's socket that reuses the descriptor number
    assert not thread.is_alive()
    config.gitlog_socket.unlink(missing_ok=True)


class ProxyUnderTest(SandboxFacingServer):
    """The proxy container with the operator container's RPC side next to it (same store files, as deployed)."""

    def __init__(self, config: ControlPlaneConfig, *, launcher: LauncherClient, store: AsyncStore | None = None,
                 **kwargs: Any) -> None:  # fmt: skip
        super().__init__(config, **kwargs)
        self._launcher_client = launcher
        self._operator_store = store
        self._own_store: AsyncStore | None = None
        self.operator: SessionSupervisor | None = None
        self._rpc_server: RpcServer | None = None

    async def start(self) -> None:
        config = self.config
        store = self._operator_store
        if store is None:
            store = self._own_store = await AsyncStore.open(config.state_db, publish_to=config.access_db)
        self.operator = SessionSupervisor(
            config, store=store, launcher=self._launcher_client,
            events=SecurityEventPipeline(store, config.activity_dir / "security-events.jsonl"),
            http=new_runner_http_session(),
        )  # fmt: skip
        self._http = ProviderHttp()
        operator_rpc = OperatorRpc(config, self.operator, self._http)
        self._rpc_server = RpcServer(config.rpc_socket, client_uid=config.uids.proxy, handler=operator_rpc.handle,
                                     records=operator_rpc, on_malformed=operator_rpc.malformed)  # fmt: skip
        await self._rpc_server.start()
        await super().start()

    async def stop(self) -> None:
        await super().stop()
        if self._rpc_server is not None:
            await self._rpc_server.close()
        if self.operator is not None:
            await self.operator.aclose(close_store=False)
            await self._http.aclose()
        if self._own_store is not None:
            await self._own_store.close()


@asynccontextmanager
async def running_watcher(store: AsyncStore, side: CutoffSide) -> AsyncIterator[ConnectionRegistry]:
    """Stands in for the other side of the control plane: its registry and its watcher acknowledging *side*."""
    registry = ConnectionRegistry()
    task = asyncio.create_task(AccessWatcher(StoreAccess(store, side), registry, interval=0.02).run())
    try:
        yield registry
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


@pytest.fixture
async def operator_watcher(store: AsyncStore) -> AsyncIterator[ConnectionRegistry]:
    async with running_watcher(store, "operator") as registry:
        yield registry


@pytest.fixture
async def sandbox_facing_watcher(store: AsyncStore) -> AsyncIterator[ConnectionRegistry]:
    async with running_watcher(store, "sandbox_facing") as registry:
        yield registry


@pytest.fixture
async def launcher() -> AsyncIterator[FakeLauncher]:
    fake = await FakeLauncher().start()
    yield fake
    await fake.close()


@pytest.fixture
async def upstream() -> AsyncIterator[FakeUpstream]:
    fake = await FakeUpstream().start()
    yield fake
    await fake.close()


# ---------------------------------------------------------------------------
# Operator app (step 4b): a real SessionSupervisor on the fakes, the app, an HTTP client
# ---------------------------------------------------------------------------

OPERATOR_ORIGIN = "http://localhost:8090"
OPERATOR_HEADERS = {"Origin": OPERATOR_ORIGIN, "X-Histarium-CSRF": "1"}
PROJECT_YAML = """\
name: {name}
workspace: {name}
harnesses: [claude-code]
image: histarium-sandbox-{name}:test
extra_domains: [pypi.org]
security: {{freeze_timeout_minutes: 60}}
"""


def write_project(root: Path, name: str, text: str | None = None) -> Path:
    (root / "sandboxes" / name).mkdir(parents=True, exist_ok=True)
    workspace = root / "workspaces" / name
    workspace.mkdir(parents=True, exist_ok=True)
    (root / "sandboxes" / name / "sandbox.yaml").write_text(text or PROJECT_YAML.format(name=name))
    (root / "attachments" / name).mkdir(parents=True, exist_ok=True)
    return workspace


def step_up_header(credential: dict[str, Any]) -> str:
    """The ``X-Histarium-Step-Up`` header value for an assertion (base64url JSON, as the browser sends it)."""
    return base64.urlsafe_b64encode(json.dumps(credential).encode()).decode().rstrip("=")


def session_cookie(response: httpx.Response) -> str:
    for header in response.headers.get_list("set-cookie"):
        name, _, rest = header.partition("=")
        if name == SESSION_COOKIE:
            return rest.split(";", 1)[0]
    raise AssertionError("no session cookie set")


@dataclass
class OperatorEnv:
    config: ControlPlaneConfig
    supervisor: SessionSupervisor
    app: Any
    client: httpx.AsyncClient
    store: AsyncStore
    launcher: FakeLauncher
    runner: FakeRunner
    workspace: Path
    authenticator: SoftAuthenticator
    token: str | None = None

    def sign_in(self, token: str) -> None:
        self.token = token
        self.client.headers["Cookie"] = f"{SESSION_COOKIE}={token}"

    def sign_out(self) -> None:
        self.token = None
        self.client.headers.pop("Cookie", None)

    async def new_code(self) -> str:
        code, _ = await self.store.run(lambda s: create_enrollment_code(s))
        return code

    async def enroll(self, authenticator: SoftAuthenticator | None = None, label: str = "Test Mac") -> str:
        auth = authenticator or self.authenticator
        code = await self.new_code()
        options = await self.client.post("/api/auth/enroll/options", json={"code": code, "label": label})
        assert options.status_code == 200, options.text
        verify = await self.client.post("/api/auth/enroll/verify", json=auth.create(options.json()))
        assert verify.status_code == 200, verify.text
        token = session_cookie(verify)
        self.sign_in(token)
        return token

    async def login(self, authenticator: SoftAuthenticator | None = None) -> httpx.Response:
        auth = authenticator or self.authenticator
        options = await self.client.post("/api/auth/login/options")
        response = await self.client.post("/api/auth/login/verify", json=auth.get(options.json()))
        if response.status_code == 200:
            self.sign_in(session_cookie(response))
        return response

    async def confirmed(self, method: str, path: str, *, authenticator: SoftAuthenticator | None = None,
                        client: httpx.AsyncClient | None = None, **kwargs: Any) -> httpx.Response:  # fmt: skip
        """Send a request that needs a per-action step-up: expect 403 with options, assert, send it again."""
        http = client or self.client
        first = await http.request(method, path, **kwargs)
        if first.status_code != 403 or first.json().get("error") != "step_up_required":
            return first
        credential = (authenticator or self.authenticator).get(first.json()["step_up"]["options"])
        header = step_up_header(credential)
        headers = {**kwargs.pop("headers", {}), "X-Histarium-Step-Up": header}
        return await http.request(method, path, headers=headers, **kwargs)

    async def start_alpha(self) -> httpx.Response:
        response = await self.client.post("/api/sandboxes/alpha/start")
        assert response.status_code == 200, response.text
        return response


@asynccontextmanager
async def make_operator_env(tmp_path: Path, store: AsyncStore, launcher: FakeLauncher,
                            config: ControlPlaneConfig | None = None) -> AsyncIterator[OperatorEnv]:  # fmt: skip
    secret = secrets.token_urlsafe(32)
    (tmp_path / "runner-secrets").mkdir()
    (tmp_path / "runner-secrets" / "alpha").write_text(secret)
    runner = await FakeRunner(secret).start()
    workspace = write_project(tmp_path, "alpha")
    config = config or make_config(tmp_path)
    supervisor = SessionSupervisor(
        config,
        store=store,
        launcher=LauncherClient(launcher.socket_path),
        events=SecurityEventPipeline(store, tmp_path / "events.jsonl"),
        http=new_runner_http_session(),
        runner_url=lambda _name: runner.url,
        runner_ready_timeout=2.0,
    )
    supervisor.runs.ack_wait = 0.0  # no sandbox-facing process acknowledges here
    supervisor.runs.poll_interval = 0.05
    await supervisor.start()
    app = create_operator_app(config, supervisor=supervisor)
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=OPERATOR_ORIGIN, headers=dict(OPERATOR_HEADERS)
    )
    env = OperatorEnv(config, supervisor, app, client, store, launcher, runner, workspace, SoftAuthenticator())
    try:
        yield env
    finally:
        await client.aclose()
        await app.app.state.services.aclose()
        await supervisor.aclose(close_store=False)
        await runner.close()


@pytest.fixture
async def operator_env(tmp_path: Path, store: AsyncStore, launcher: FakeLauncher) -> AsyncIterator[OperatorEnv]:
    async with make_operator_env(tmp_path, store, launcher) as env:
        yield env


@asynccontextmanager
async def serve(app: Any) -> AsyncIterator[int]:
    """Run *app* on a real uvicorn server in this event loop; yields the port."""
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning", lifespan="off", ws="websockets-sansio",
                       ws_max_size=256 * 1024, proxy_headers=False, **uvicorn_options())  # fmt: skip
    )
    task = asyncio.create_task(server.serve())
    while not server.started:
        if task.done():
            task.result()
        await asyncio.sleep(0.01)
    port = server.servers[0].sockets[0].getsockname()[1]
    try:
        yield port
    finally:
        server.should_exit = True
        await task
