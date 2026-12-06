"""Entry point: ``python -m histarium_launcher [--config PATH] [check [NAME]]``.

Without a command: loads and checks the config (refusing to run on any
error), prepares the runner-secrets directory, binds the socket and serves
until SIGTERM/SIGINT. ``check`` validates the config and host layout, then
every definition (or NAME), prints each sandbox's effective policy and exits
(``check.py``); it changes nothing.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import os
import signal
import socket
import sys
from pathlib import Path

from shared_data.definition_loader import ProjectDefinitionError, definition_dirs

from .actions import Launcher
from .check import run_check
from .config import DEFAULT_CONFIG_PATH, ConfigError, LauncherConfig, check_host, load_config
from .engine import DockerEngine, EngineFailure, SubprocessDockerRunner
from .log import configure_logging
from .mounts import read_definition
from .secrets_store import prepare_secrets_dir
from .server import LauncherServer, SocketPathError, bind_socket

logger = logging.getLogger("histarium_launcher")


def prepare(config_path: Path) -> tuple[LauncherConfig, int]:
    config = load_config(config_path)
    gid = check_host(config)
    if config.allowed_peer_uids and not hasattr(socket, "SO_PEERCRED"):
        raise ConfigError("allowed_peer_uids needs SO_PEERCRED, which this platform lacks")
    prepare_secrets_dir(Path(config.runner_secrets_dir), gid)
    audit_definitions(config)
    return config, gid


def audit_definitions(config: LauncherConfig) -> list[str]:
    """Log every definition that would be refused at start (ownership, mode, validity). Never fatal:
    one bad definition must not take freeze and kill away from every other sandbox. Returns the bad names."""
    bad: list[str] = []
    for name in definition_dirs(Path(config.definitions_root)):
        try:
            read_definition(config, name)
        except ProjectDefinitionError as exc:
            bad.append(name)
            logger.error("definition would be refused at start", extra={"sandbox": name, "detail": str(exc)})
    return bad


async def serve(config: LauncherConfig, gid: int) -> None:
    engine = DockerEngine(config, SubprocessDockerRunner())
    server = LauncherServer(
        Launcher(config, engine, gid),
        operator_uid=config.operator_uid,
        allowed_peer_uids=config.allowed_peer_uids,
        allow_root_peer=config.allow_root_peer,
    )
    socket_path = Path(config.socket_path)
    sock = bind_socket(socket_path, gid)
    await server.start(sock)
    logger.info("listening", extra={"socket": str(socket_path), "pid": os.getpid()})
    # Log the engine's fitness once. Not fatal here: kill and freeze must keep working even when the
    # engine is unfit to start sandboxes (every start re-checks and refuses).
    try:
        await engine.check_requirements()
    except EngineFailure:
        logger.error("docker engine does not meet the requirements; starts will be refused until it does")
    if not config.require_isolated_gateway:
        logger.warning("SECURITY: require_isolated_gateway = false; sandboxes may start without isolated gateway mode")
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(signum, stop.set)
    await stop.wait()
    logger.info("shutting down")
    await server.close()
    with contextlib.suppress(FileNotFoundError):
        socket_path.unlink()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="histarium_launcher", description=__doc__.splitlines()[0])
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    commands = parser.add_subparsers(dest="command")
    check = commands.add_parser("check", help="validate the config and the definitions, print each sandbox's policy")
    check.add_argument("name", nargs="?", help="one sandbox (default: all)")
    args = parser.parse_args(argv)
    if args.command == "check":
        try:
            config = load_config(args.config)
            check_host(config)
        except (ConfigError, OSError) as exc:
            print(f"launcher config or host layout: {exc}", file=sys.stderr)
            return 2
        return run_check(config, args.name, sys.stdout)
    configure_logging()
    try:
        config, gid = prepare(args.config)
    except (ConfigError, OSError) as exc:
        logger.error("refusing to start", extra={"detail": str(exc)})
        return 2
    try:
        asyncio.run(serve(config, gid))
    except (SocketPathError, OSError) as exc:
        logger.error("cannot serve", extra={"detail": str(exc)})
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
