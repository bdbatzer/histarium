"""Sandbox launcher protocol: control plane -> host launcher over a local Unix socket.

The launcher is a small systemd service and the only holder of Docker access.
The control plane never holds ``docker.sock``; it can only ask the launcher to
perform one of six fixed actions on one sandbox by name.

Why the request has exactly two fields
    ``LauncherRequest`` carries an ``action`` and a ``sandbox`` name and nothing
    else, and rejects any other field. Everything about *how* a sandbox runs
    (image, mounts, network, user, capabilities, seccomp, read-only root,
    resource limits, protected workspace paths) comes from the launcher's own
    fixed hardening plus the admin-owned ``sandbox.yaml`` it reads from disk.
    If a request could carry a mount, an image, an environment variable or a
    flag, then a compromised control plane, or anything able to reach the
    socket, could turn the launcher into general Docker access: mount the host
    root, run privileged, or join the wrong network. With only a name, the worst
    such a caller can do is start, stop, freeze, thaw or kill an existing, validly
    defined sandbox (and thaw only if it is the operator container, below). The launcher re-validates the name as a slug and loads the
    definition itself (``definition_loader.load_project_definition``); a name
    with no valid definition is refused.

Actions
    ``start``: create the container from the definition (if absent) and start it.
    ``stop``: graceful stop (SIGTERM, then SIGKILL after the launcher's fixed timeout).
    ``freeze``: pause every process in the container's cgroup (Docker pause).
    ``thaw``: let a frozen container's processes run again (Docker unpause), the same processes with their
    memory and open files. This is the operator's Resume after a freeze, so it is accepted only from the
    operator container's uid (``SO_PEERCRED`` must say so; where it cannot, thaw is refused): not from the
    proxy, which cannot reach the socket anyway, and not from any other peer the socket's group admits. A
    refused thaw answers ``peer_not_allowed`` and touches nothing.
    ``kill``: SIGKILL every process in the container immediately.
    ``status``: report the observed state; changes nothing.

Framing
    One connection carries one exchange. The client writes one UTF-8 JSON object
    of at most ``LAUNCHER_MAX_MESSAGE_BYTES`` bytes terminated by ``\\n``; the
    launcher replies with one ``LauncherResponse`` JSON object terminated by
    ``\\n`` and closes. The launcher authenticates the peer by socket file
    permissions and ``SO_PEERCRED``, not by anything in the message.

Responses report the state the launcher *observed* from Docker after acting,
never the state it intended; ``ok`` is false if the action could not be applied.

Why a refusal says why, but only in fixed words
    A refused or failed action carries a ``reason`` from the closed
    ``LauncherReason`` set and a one-line ``message``: the reason's fixed text
    (``REASON_MESSAGES``), or for a control-plane container that breaks its
    contract, the container's configured name and the field that differs. The
    operator sees both, so a start that fails because, say, the operator
    container sits on a sandbox network says so instead of "engine error".
    Docker's own output never crosses the socket: its stderr may name host
    paths, other containers or images, and it is not the control plane's to
    read. ``message`` admits no ``/`` and nothing beyond a small character set,
    so not even a path fragment fits; the details stay in the launcher's
    journal (``journalctl -u histarium-launcher``).
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated

from pydantic import StringConstraints, model_validator

from .common import ContractModel, Slug

LAUNCHER_MAX_MESSAGE_BYTES = 512


class LauncherAction(StrEnum):
    START = "start"
    STOP = "stop"
    FREEZE = "freeze"
    THAW = "thaw"  # the operator container's uid only
    KILL = "kill"
    STATUS = "status"


class SandboxState(StrEnum):
    """Container state as observed from the container engine."""

    ABSENT = "absent"  # no container exists for this sandbox
    RUNNING = "running"
    FROZEN = "frozen"  # paused: processes exist but cannot run
    STOPPED = "stopped"  # container exists, no processes
    UNKNOWN = "unknown"  # engine unreachable, or a transitional/unexpected state


class LauncherReason(StrEnum):
    """Why an action was refused or failed. Closed: a new cause gets a new member, never free text."""

    INVALID_REQUEST = "invalid_request"
    PEER_NOT_ALLOWED = "peer_not_allowed"
    UNKNOWN_SANDBOX = "unknown_sandbox"
    BUSY = "busy"
    DEFINITION_INVALID = "definition_invalid"
    DEFINITION_CHANGED = "definition_changed"
    HOST_CONFIG_INVALID = "host_config_invalid"
    HOST_FILESYSTEM_ERROR = "host_filesystem_error"
    WORKSPACE_MISSING = "workspace_missing"
    WORKSPACE_IN_USE = "workspace_in_use"
    IMAGE_MISSING = "image_missing"
    IMAGE_REFUSED = "image_refused"
    DOCKER_UNAVAILABLE = "docker_unavailable"
    DOCKER_FAILED = "docker_failed"
    ENGINE_UNSUPPORTED = "engine_unsupported"
    CONTROL_PLANE_MISSING = "control_plane_missing"
    CONTROL_PLANE_CONTRACT = "control_plane_contract"
    OPERATOR_ON_SANDBOX_NETWORK = "operator_on_sandbox_network"
    SANDBOX_NETWORK_CONFLICT = "sandbox_network_conflict"
    SANDBOX_NETWORK_INVALID = "sandbox_network_invalid"
    FOREIGN_CONTAINER = "foreign_container"
    CONTAINER_SETTINGS_DIFFER = "container_settings_differ"
    EXITED_AFTER_START = "exited_after_start"
    STATE_NOT_REACHED = "state_not_reached"
    INTERNAL_ERROR = "internal_error"


REASON_MESSAGES: dict[LauncherReason, str] = {
    LauncherReason.INVALID_REQUEST: "the request was malformed or too large",
    LauncherReason.PEER_NOT_ALLOWED: "only the operator container may thaw a sandbox",
    LauncherReason.UNKNOWN_SANDBOX: "no sandbox definition has this name",
    LauncherReason.BUSY: "another action on this sandbox is in progress",
    LauncherReason.DEFINITION_INVALID: "the sandbox definition failed validation",
    LauncherReason.DEFINITION_CHANGED: "the running sandbox was started from a different definition; shut it down first",
    LauncherReason.HOST_CONFIG_INVALID: "the launcher's host files failed their checks (run the launcher's check command)",
    LauncherReason.HOST_FILESYSTEM_ERROR: "a host filesystem operation failed",
    LauncherReason.WORKSPACE_MISSING: "the workspace directory is missing or not usable",
    LauncherReason.WORKSPACE_IN_USE: "the workspace is mounted by another running sandbox",
    LauncherReason.IMAGE_MISSING: "the sandbox image is not present on the host (build it first)",
    LauncherReason.IMAGE_REFUSED: "the sandbox image declares a VOLUME",
    LauncherReason.DOCKER_UNAVAILABLE: "Docker could not be reached or did not answer in time",
    LauncherReason.DOCKER_FAILED: "a Docker command failed",
    LauncherReason.ENGINE_UNSUPPORTED: "Docker lacks cgroup v2 or is older than 28.0",
    LauncherReason.CONTROL_PLANE_MISSING: "a control-plane container is not running",
    LauncherReason.CONTROL_PLANE_CONTRACT: "a control-plane container does not match its contract",
    LauncherReason.OPERATOR_ON_SANDBOX_NETWORK: "the operator container is attached to a sandbox network",
    LauncherReason.SANDBOX_NETWORK_CONFLICT: "the sandbox network is not the launcher's or has unexpected containers",
    LauncherReason.SANDBOX_NETWORK_INVALID: "the sandbox network does not have the expected options",
    LauncherReason.FOREIGN_CONTAINER: "a container with this sandbox's name was not created by the launcher",
    LauncherReason.CONTAINER_SETTINGS_DIFFER: "the started container did not match the requested settings and was removed",
    LauncherReason.EXITED_AFTER_START: "the sandbox stopped right after starting; its container is kept for inspection",
    LauncherReason.STATE_NOT_REACHED: "the sandbox did not reach the requested state",
    LauncherReason.INTERNAL_ERROR: "the launcher hit an unexpected error",
}

LAUNCHER_MESSAGE_MAX = 200
LauncherMessage = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9 _.,:;()'+-]{1,200}$")]
"""One line, no ``/`` (no path fits), no control characters, no quotes that would need escaping."""


class LauncherRequest(ContractModel):
    """The whole request: an action and a sandbox name. No other field is accepted."""

    action: LauncherAction
    sandbox: Slug


class LauncherResponse(ContractModel):
    """The launcher's answer. ``state`` is observed after the action, not inferred from it."""

    action: LauncherAction | None  # None only when the request could not be parsed
    sandbox: Slug | None  # None only when the request could not be parsed
    ok: bool
    state: SandboxState
    reason: LauncherReason | None = None
    message: LauncherMessage | None = None

    @model_validator(mode="after")
    def _reason_iff_not_ok(self) -> LauncherResponse:
        if self.ok == (self.reason is not None) or (self.reason is None) != (self.message is None):
            raise ValueError("reason and message must be set exactly when ok is false")
        if (self.action is None or self.sandbox is None) and self.reason is not LauncherReason.INVALID_REQUEST:
            raise ValueError("action and sandbox may be omitted only for invalid_request")
        return self


def refusal(
    action: LauncherAction | None,
    sandbox: str | None,
    state: SandboxState,
    reason: LauncherReason,
    message: str | None = None,
) -> LauncherResponse:
    """A not-ok response: *reason* with *message*, or with the reason's fixed text when *message* is None."""
    return LauncherResponse(action=action, sandbox=sandbox, ok=False, state=state, reason=reason,
                            message=message if message is not None else REASON_MESSAGES[reason])  # fmt: skip


def parse_launcher_request(raw: bytes) -> LauncherRequest:
    """Parse one framed request line. Raises ``ValueError`` (incl. ``ValidationError``) if invalid."""
    if len(raw) > LAUNCHER_MAX_MESSAGE_BYTES:
        raise ValueError("launcher request too large")
    return LauncherRequest.model_validate_json(raw.rstrip(b"\n"))
