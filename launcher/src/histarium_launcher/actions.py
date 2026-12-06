"""The six actions. Responses carry observed state and an error code only.

Which names are accepted
    ``start`` needs ``<definitions_root>/<name>/sandbox.yaml`` and it must
    validate. ``stop``, ``freeze``, ``thaw``, ``kill`` and ``status`` need either that
    file to exist (valid or not, so a broken edit never blocks a security
    stop) or a launcher-labelled container with that name to exist (so a
    sandbox whose definition was deleted while it ran can still be stopped).
    Anything else is ``unknown_sandbox``. Every refusal carries a reason code
    and its fixed message (``shared_data.launcher.LauncherReason``); what Docker
    said stays in the journal.

Concurrency
    ``start``, ``stop`` and ``thaw`` are lifecycle actions: one at a time per sandbox,
    run as a task, and ``busy`` if another lifecycle action or a security
    action is in progress for that sandbox. A freeze or kill preempts a thaw like
    any lifecycle action, so a freeze that arrives while a thaw is under way wins; it then looks again
    after ``PREEMPTED_THAW_SETTLE`` and pauses once more if a late unpause made the container run.

    ``freeze`` and ``kill`` are security stops and are *preemptive*: they never
    wait for a lock. Each one bumps the sandbox's generation, cancels any
    in-flight start or stop task (whose Docker CLI is killed), and acts at once
    (``docker pause``, or ``docker kill`` plus ``rm --force --volumes``). A
    cancelled or out-of-date start cleans up after itself: if it had issued
    ``docker run`` it removes the container until it stays absent (the daemon
    may finish creating it after the CLI died) and deletes the runner secret.
    The security action then waits a bounded time for that cleanup and acts a
    second time, so a late container is caught. The preempted request gets
    ``busy`` with the observed state. ``status`` takes no lock.

Semantics
    start   Already running from the same definition bytes: no-op. Running from
            a different definition (the digest label differs): refused with
            ``definition_changed`` and state ``running``; stop it first. A
            stopped or frozen leftover is removed and recreated (never thawed).
            Before ``docker run`` the launcher re-checks its trusted inputs and
            the engine requirements, refuses a workspace that another valid
            definition names or another running sandbox mounts, resolves the
            image to its local ID (refusing images that declare a VOLUME), and
            builds the mounts. After ``run`` it inspects the container and
            kills it unless the mounts, read-only root, dropped capabilities,
            user, no-new-privileges, seccomp and network are exactly as asked.
    stop    ``docker stop`` with the configured timeout, then remove. A frozen
            sandbox is removed with SIGKILL instead: the launcher never thaws a
            frozen sandbox, not even to let it shut down cleanly.
    freeze  ``docker pause`` (cgroup freezer: every descendant stops).
            ok when nothing can run afterwards (frozen, stopped or absent).
    thaw    ``docker unpause`` of a frozen container (the operator's Resume; the
            server admits it only from the operator container's uid). ok only
            when the container is running afterwards; a running one is left as
            it is (ok), anything else is ``state_not_reached``. Start and stop
            never thaw.
    kill    ``docker kill`` then ``rm --force --volumes``. ok when absent.
    status  Observed state.
Stop and kill delete the runner-secret file; a failed or preempted start does too.
Filesystem work and YAML parsing run in threads, never on the event loop.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path

from shared_data.definition_loader import ProjectDefinitionError
from shared_data.definitions import WorkspaceError
from shared_data.launcher import (
    LauncherAction,
    LauncherReason,
    LauncherRequest,
    LauncherResponse,
    SandboxState,
    refusal,
)

from . import docker_argv as argvs
from . import mounts as mounts_mod
from . import secrets_store
from .config import ConfigError, LauncherConfig, check_trusted_inputs
from .engine import DockerEngine, EngineFailure, ImageRefused

logger = logging.getLogger(__name__)

PREEMPT_CLEANUP_WAIT = 15.0
PREEMPTED_THAW_SETTLE = 1.0  # after a freeze preempted a thaw: look again this much later (a killed unpause may land)
FREEZE_OK_STATES = frozenset({SandboxState.FROZEN, SandboxState.STOPPED, SandboxState.ABSENT})
SECURITY_ACTIONS = frozenset({LauncherAction.FREEZE, LauncherAction.KILL})


class _Preempted(Exception):
    """A freeze or kill bumped the sandbox's generation while this start was running."""


class _Refused(Exception):
    def __init__(self, reason: LauncherReason) -> None:
        self.reason = reason


@dataclass
class _Slot:
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    task: asyncio.Task[LauncherResponse] | None = None
    action: LauncherAction | None = None  # the lifecycle action ``task`` runs
    generation: int = 0
    security_active: int = 0


@dataclass
class _StartProgress:
    secret_written: bool = False
    run_issued: bool = False


class Launcher:
    def __init__(self, config: LauncherConfig, engine: DockerEngine, gid: int) -> None:
        self._config = config
        self._engine = engine
        self._gid = gid
        self._secrets_dir = Path(config.runner_secrets_dir)
        self._slots: dict[str, _Slot] = {}
        self.thaw_settle = PREEMPTED_THAW_SETTLE

    def _slot(self, name: str) -> _Slot:
        return self._slots.setdefault(name, _Slot())

    async def handle(self, request: LauncherRequest) -> LauncherResponse:
        started = time.monotonic()
        response = await self._dispatch(request)
        logger.info(
            "action finished",
            extra={
                "action": request.action.value,
                "sandbox": request.sandbox,
                "ok": response.ok,
                "state": response.state.value,
                "reason": response.reason.value if response.reason else None,
                "duration_ms": round((time.monotonic() - started) * 1000),
            },
        )
        return response

    async def _dispatch(self, request: LauncherRequest) -> LauncherResponse:
        action, name = request.action, request.sandbox
        if not await self._is_known(action, name):
            return refusal(action, name, SandboxState.UNKNOWN, LauncherReason.UNKNOWN_SANDBOX)
        if action is LauncherAction.STATUS:
            return await self._guard(action, name, self._status)
        if action in SECURITY_ACTIONS:
            return await self._security(action, name)
        slot = self._slot(name)
        if slot.lock.locked() or slot.security_active:
            return await self._busy(action, name)
        async with slot.lock:
            handler = {LauncherAction.START: self._start, LauncherAction.STOP: self._stop,
                       LauncherAction.THAW: self._thaw}[action]  # fmt: skip
            task = asyncio.create_task(self._guard(action, name, handler))
            slot.task, slot.action = task, action
            try:
                return await task
            except asyncio.CancelledError:
                current = asyncio.current_task()
                if current is not None and current.cancelling():
                    raise  # this request itself is being cancelled (shutdown)
                logger.warning("lifecycle action preempted by a security action",
                               extra={"action": action.value, "sandbox": name})  # fmt: skip
                return await self._busy(action, name)
            finally:
                if slot.task is task:
                    slot.task = None

    async def _security(self, action: LauncherAction, name: str) -> LauncherResponse:
        slot = self._slot(name)
        slot.security_active += 1
        slot.generation += 1
        preempted = slot.task if slot.task is not None and not slot.task.done() else None
        preempted_thaw = preempted is not None and slot.action is LauncherAction.THAW
        if preempted is not None:
            logger.warning("security action preempting in-flight lifecycle action",
                           extra={"action": action.value, "sandbox": name})  # fmt: skip
            preempted.cancel()
        handler = self._freeze if action is LauncherAction.FREEZE else self._kill
        try:
            response = await self._guard(action, name, handler)
            if preempted is not None:
                await asyncio.wait({preempted}, timeout=PREEMPT_CLEANUP_WAIT)
                response = await self._guard(action, name, handler)  # catch a container created late
            if preempted_thaw and action is LauncherAction.FREEZE:
                # The unpause whose CLI was killed may still reach the daemon: look again after a settle, and pause
                # once more if the container runs (as a preempted start's late container is caught).
                await asyncio.sleep(self.thaw_settle)
                response = await self._guard(action, name, handler)
            return response
        finally:
            slot.security_active -= 1

    async def _is_known(self, action: LauncherAction, name: str) -> bool:
        if await asyncio.to_thread(mounts_mod.definition_exists, self._config, name):
            return True
        if action is LauncherAction.START:
            return False
        try:
            return await self._engine.observe(name) is not SandboxState.ABSENT
        except EngineFailure:
            return False

    async def _guard(
        self, action: LauncherAction, name: str, handler: Callable[[str], Awaitable[LauncherResponse]]
    ) -> LauncherResponse:
        try:
            return await handler(name)
        except _Refused as exc:
            return refusal(action, name, await self._observe_quietly(name), exc.reason)
        except EngineFailure as exc:
            return refusal(action, name, await self._observe_quietly(name), exc.reason, exc.message)
        except Exception:  # never leave the client without an answer
            logger.exception("unexpected error during action", extra={"action": action.value, "sandbox": name})
            return refusal(action, name, await self._observe_quietly(name), LauncherReason.INTERNAL_ERROR)

    async def _observe_quietly(self, name: str) -> SandboxState:
        try:
            return await self._engine.observe(name)
        except EngineFailure:
            return SandboxState.UNKNOWN

    async def _busy(self, action: LauncherAction, name: str) -> LauncherResponse:
        logger.info("sandbox busy", extra={"action": action.value, "sandbox": name})
        return refusal(action, name, await self._observe_quietly(name), LauncherReason.BUSY)

    async def _delete_secret(self, name: str) -> None:
        try:
            await asyncio.to_thread(secrets_store.delete_runner_secret, self._secrets_dir, name)
        except OSError as exc:
            logger.error("could not delete runner secret", extra={"sandbox": name, "detail": exc.strerror})

    # -- actions -----------------------------------------------------------

    async def _status(self, name: str) -> LauncherResponse:
        return _response(LauncherAction.STATUS, name, await self._engine.observe(name))

    async def _start(self, name: str) -> LauncherResponse:
        slot = self._slot(name)
        generation = slot.generation
        progress = _StartProgress()
        try:
            return await self._start_steps(name, slot, generation, progress)
        except (asyncio.CancelledError, _Preempted) as exc:
            cleanup = asyncio.create_task(self._abort_start(name, progress))
            try:
                await asyncio.shield(cleanup)
            except asyncio.CancelledError:
                pass  # the cleanup task keeps running
            if isinstance(exc, _Preempted):
                return await self._busy(LauncherAction.START, name)
            raise

    async def _abort_start(self, name: str, progress: _StartProgress) -> None:
        if progress.run_issued:
            await self._engine.remove_until_absent(name, settle=True)
        if progress.secret_written:
            await self._delete_secret(name)

    @staticmethod
    def _checkpoint(slot: _Slot, generation: int) -> None:
        if slot.generation != generation:
            raise _Preempted()

    async def _start_steps(self, name: str, slot: _Slot, generation: int, progress: _StartProgress) -> LauncherResponse:
        action = LauncherAction.START
        try:
            await asyncio.to_thread(check_trusted_inputs, self._config)
        except ConfigError as exc:
            logger.error("host inputs failed checks; start refused", extra={"sandbox": name, "detail": str(exc)})
            raise _Refused(LauncherReason.HOST_CONFIG_INVALID) from None
        await self._engine.check_requirements()
        try:
            definition, digest = await asyncio.to_thread(mounts_mod.read_definition, self._config, name)
        except mounts_mod.WorkspaceMissing as exc:
            logger.error("workspace missing", extra={"sandbox": name, "detail": str(exc)})
            raise _Refused(LauncherReason.WORKSPACE_MISSING) from None
        except ProjectDefinitionError as exc:
            logger.error("definition invalid", extra={"sandbox": name, "detail": str(exc)})
            raise _Refused(LauncherReason.DEFINITION_INVALID) from None
        current = await self._engine.observe_full(name)
        if current.state is SandboxState.RUNNING:
            if current.labels.get(argvs.LABEL_DEFINITION_SHA256) != digest:
                logger.error("running sandbox was started from a different definition; stop it before starting",
                             extra={"sandbox": name})  # fmt: skip
                return refusal(action, name, current.state, LauncherReason.DEFINITION_CHANGED)
            return _response(action, name, current.state)
        if current.state is not SandboxState.ABSENT:
            logger.info("removing leftover container", extra={"sandbox": name, "state": current.state.value})
            if await self._engine.remove_until_absent(name, settle=False) is not SandboxState.ABSENT:
                raise EngineFailure("leftover container could not be removed", LauncherReason.DOCKER_FAILED)
            await self._delete_secret(name)
        try:
            mounts = await mounts_mod.resolve_mounts(self._config, definition, self._gid)
            users = await self._engine.sandboxes_using(mounts.workspace, name)
            if users:
                logger.error("workspace is mounted by another running sandbox",
                             extra={"sandbox": name, "containers": users})  # fmt: skip
                raise _Refused(LauncherReason.WORKSPACE_IN_USE)
            image_id = await self._engine.resolve_image(definition.image)
            argv = argvs.build_run_argv(
                self._config.docker_binary,
                definition,
                mounts,
                seccomp_profile=self._config.seccomp_profile,
                image_id=image_id,
                definition_sha256=digest,
            )
            expected = argvs.checked_mounts(mounts)
        except (WorkspaceError, mounts_mod.WorkspaceStateError) as exc:
            logger.error("workspace refused at start", extra={"sandbox": name, "detail": str(exc)})
            raise _Refused(LauncherReason.WORKSPACE_MISSING) from None
        except ImageRefused as exc:
            logger.error("image refused at start", extra={"sandbox": name, "detail": str(exc)})
            raise _Refused(exc.reason) from None
        except (ProjectDefinitionError, argvs.ArgvError) as exc:
            logger.error("definition refused at start", extra={"sandbox": name, "detail": str(exc)})
            raise _Refused(LauncherReason.DEFINITION_INVALID) from None
        except OSError as exc:
            logger.error("host filesystem error at start", extra={"sandbox": name, "detail": str(exc)})
            raise _Refused(LauncherReason.HOST_FILESYSTEM_ERROR) from None
        await self._engine.ensure_network(name)
        self._checkpoint(slot, generation)
        secret = secrets_store.new_runner_secret()
        try:
            await asyncio.to_thread(secrets_store.write_runner_secret, self._secrets_dir, name, secret, self._gid)
        except OSError as exc:
            logger.error("could not write runner secret", extra={"sandbox": name, "detail": exc.strerror})
            raise _Refused(LauncherReason.HOST_FILESYSTEM_ERROR) from None
        progress.secret_written = True
        self._checkpoint(slot, generation)
        logger.info("starting sandbox", extra={"sandbox": name, "argv": argvs.describe_argv(argv)})
        progress.run_issued = True
        try:
            await self._engine.run_container(argv, argvs.runner_env(definition, secret))
        except EngineFailure:
            await self._abort_start(name, progress)
            raise
        problems = await self._engine.container_problems(name, expected)
        if problems:
            logger.error("started container does not match the requested settings; removing it",
                         extra={"sandbox": name, "problems": problems})  # fmt: skip
            await self._engine.kill(name)
            await self._abort_start(name, progress)
            raise EngineFailure("container settings differ", LauncherReason.CONTAINER_SETTINGS_DIFFER)
        self._checkpoint(slot, generation)
        state = await self._engine.observe(name)
        if state is not SandboxState.RUNNING:
            logger.error("sandbox not running after start; container kept for inspection",
                         extra={"sandbox": name, "state": state.value})  # fmt: skip
            await self._delete_secret(name)
            return refusal(action, name, state, LauncherReason.EXITED_AFTER_START)
        return _response(action, name, state)

    async def _stop(self, name: str) -> LauncherResponse:
        current = await self._engine.observe(name)
        if current is SandboxState.RUNNING:
            await self._engine.stop(name)
        elif current is SandboxState.FROZEN:
            logger.warning("stop of a frozen sandbox removes it with SIGKILL; it is never thawed",
                           extra={"sandbox": name})  # fmt: skip
        if current is not SandboxState.ABSENT:
            await self._engine.remove_until_absent(name, settle=False)
        await self._delete_secret(name)
        return _final(LauncherAction.STOP, name, await self._engine.observe(name), {SandboxState.ABSENT})

    async def _freeze(self, name: str) -> LauncherResponse:
        if await self._engine.observe(name) is SandboxState.RUNNING:
            try:
                await self._engine.pause(name)
            except EngineFailure:
                pass  # reported through the observed state below
        return _final(LauncherAction.FREEZE, name, await self._engine.observe(name), FREEZE_OK_STATES)

    async def _thaw(self, name: str) -> LauncherResponse:
        current = await self._engine.observe(name)  # refuses a foreign container before touching anything
        if current is SandboxState.FROZEN:
            logger.warning("thawing a frozen sandbox on the operator's request", extra={"sandbox": name})
            try:
                await self._engine.unpause(name)
            except EngineFailure:
                pass  # reported through the observed state below
        return _final(LauncherAction.THAW, name, await self._engine.observe(name), {SandboxState.RUNNING})

    async def _kill(self, name: str) -> LauncherResponse:
        current = await self._engine.observe(name)  # refuses a foreign container before signalling anything
        if current is not SandboxState.ABSENT:
            if current in (SandboxState.RUNNING, SandboxState.FROZEN):
                await self._engine.kill(name)  # failure is logged; rm --force below still kills
            await self._engine.remove_until_absent(name, settle=False)
        await self._delete_secret(name)
        return _final(LauncherAction.KILL, name, await self._engine.observe(name), {SandboxState.ABSENT})


def _response(action: LauncherAction, name: str, state: SandboxState) -> LauncherResponse:
    return LauncherResponse(action=action, sandbox=name, ok=True, state=state)


def _final(
    action: LauncherAction, name: str, state: SandboxState, ok_states: set[SandboxState] | frozenset[SandboxState]
) -> LauncherResponse:
    if state in ok_states:
        return _response(action, name, state)
    return refusal(action, name, state, LauncherReason.STATE_NOT_REACHED)
