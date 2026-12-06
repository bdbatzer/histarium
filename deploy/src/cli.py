"""``python3 -m deploy``: build the images and run the control plane's three containers.

Commands (run as root, or as a user allowed to run ``docker``):

    build [--no-cache] [--only control-plane|sandbox-base]
                    build histarium-control-plane and histarium-sandbox-base from this repo
    up              check the host layout (users' directories, groups, setgid bits, the launcher socket,
                    control-plane.toml's [uids], the three AppArmor profiles), then ``docker compose up -d``
                    (operator, proxy, git worker; no sandbox)
    down            ``docker compose down``
    logs [-f] [--tail N] [operator|proxy|gitlog]
    enroll          print a one-time passkey enrollment code (runs inside the operator container)
    compose         print the generated Compose document

``--config`` names the deploy TOML (default ``/etc/histarium/deploy.toml`` if it
exists, else built-in defaults). Sandboxes are never started here: the host
launcher does that when the operator starts a project in the UI.
"""

from __future__ import annotations

import argparse
import os
import stat
import subprocess
import sys
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from .compose import APPARMOR_PROFILES, SERVICES, generate_compose, render
from .config import (
    CP_CONFIG,
    GITLOG_MOUNTS,
    OPERATOR_CONTAINER,
    OPERATOR_MOUNTS,
    PROXY_MOUNTS,
    DeployConfig,
    DeployConfigError,
    load_config,
)

DEFAULT_CONFIG = Path("/etc/histarium/deploy.toml")
REPO_ROOT = Path(__file__).resolve().parents[2]
APPARMOR_PROFILES_FILE = Path("/sys/kernel/security/apparmor/profiles")
"""The kernel's list of loaded AppArmor profiles (``name (mode)`` per line; readable by root)."""


def _config(path: str | None) -> DeployConfig:
    if path is not None:
        return load_config(Path(path))
    return load_config(DEFAULT_CONFIG if DEFAULT_CONFIG.exists() else None)


def _run(argv: Sequence[str], *, stdin: str | None = None) -> int:
    print("+ " + " ".join(argv), file=sys.stderr)
    return subprocess.run(list(argv), input=stdin, text=True, check=False).returncode


def _compose(docker: str, config: DeployConfig, *args: str) -> int:
    document = render(generate_compose(config))
    return _run([docker, "compose", "-p", config.project_name, "-f", "-", *args], stdin=document)


def build_commands(config: DeployConfig, *, docker: str, no_cache: bool, only: str | None) -> list[list[str]]:
    targets = [("control-plane", "control_plane/Dockerfile", config.image),
               ("sandbox-base", "sandbox/Dockerfile", config.sandbox_base_image)]  # fmt: skip
    commands = []
    for name, dockerfile, tag in targets:
        if only is not None and only != name:
            continue
        command = [docker, "build", "-f", str(REPO_ROOT / dockerfile), "-t", tag]
        if no_cache:
            command.append("--no-cache")
        commands.append([*command, str(REPO_ROOT)])
    return commands


@dataclass(frozen=True)
class Owned:
    """A directory ``up`` expects: owner, group (``cp``, ``proxy``, ``gitlog`` or None for the owner's), mode."""

    path: str
    owner: str  # operator, proxy, gitlog
    group: str | None
    mode: int


def layout(config: DeployConfig) -> tuple[Owned, ...]:
    """The directories the containers write or share, with the ownership that keeps them apart."""
    return (
        Owned("/var/lib/histarium", "operator", None, 0o700),
        Owned(RUNS_DIR, "operator", None, 0o700),  # recorded runs, on their own filesystem
        Owned("/var/lib/histarium-shared", "operator", "proxy", 0o2750),  # setgid: access.db, sign-ins, the socket
        Owned("/var/lib/histarium-shared/credentials", "operator", "proxy", 0o2750),
        Owned("/var/lib/histarium-proxy", "proxy", None, 0o700),
        Owned("/var/lib/histarium-proxy/relay", "proxy", "cp", 0o2750),  # setgid: the relay socket for the operator
        Owned("/var/lib/histarium-gitlog/jobs", "operator", "gitlog", 0o750),
        Owned("/var/lib/histarium-gitlog/run", "gitlog", "cp", 0o2750),  # setgid: the git worker's socket
    )


def _host(path: str, root: Path) -> Path:
    return root / path.lstrip("/")


RUNS_DIR = "/var/lib/histarium-runs"
JOBS_DIR = "/var/lib/histarium-gitlog/jobs"
STATE_DIR = "/var/lib/histarium"


def filesystem(path: Path) -> int:
    """The device a path lives on (``st_dev``): two paths on one filesystem share it."""
    return path.stat().st_dev


def preflight(config: DeployConfig, *, root: Path = Path("/")) -> list[str]:
    """Problems that would make ``up`` fail or run unsafely. Empty if the host is ready.

    *root* prefixes every host path (tests).
    """
    problems = []
    for path in sorted({*OPERATOR_MOUNTS, *PROXY_MOUNTS, *GITLOG_MOUNTS}):
        if not _host(path, root).exists():
            problems.append(f"{path} does not exist")
    gids: dict[str, int] = {}
    for which in ("cp", "proxy", "gitlog"):
        try:
            gids[which] = config.gid(which)
        except DeployConfigError as exc:
            problems.append(str(exc))
    uids = {"operator": config.operator_uid, "proxy": config.proxy_uid, "gitlog": config.gitlog_uid}
    for want in layout(config):
        host = _host(want.path, root)
        try:
            info = host.stat()
        except FileNotFoundError:
            continue  # reported above (or below, for the credentials directory)
        group = gids.get(want.group) if want.group is not None else None
        mode = stat.S_IMODE(info.st_mode)
        if info.st_uid != uids[want.owner] or (group is not None and info.st_gid != group) or mode != want.mode:
            group_name = getattr(config, f"{want.group}_group") if want.group is not None else str(uids[want.owner])
            problems.append(f"{want.path} must be owned by {uids[want.owner]}:{group_name}, mode {want.mode:o} "
                            f"(sudo install -d -o {uids[want.owner]} -g {group_name} -m {want.mode:o} {want.path})")
    if not _host("/var/lib/histarium-shared/credentials", root).exists():
        problems.append("/var/lib/histarium-shared/credentials does not exist")
    runs, state, jobs = _host(RUNS_DIR, root), _host(STATE_DIR, root), _host(JOBS_DIR, root)
    if runs.exists() and state.exists() and filesystem(runs) == filesystem(state):
        problems.append(f"{RUNS_DIR} must be a filesystem of its own, so recordings filling it never stop the state "
                        f"store (docs/admin-guide.md, section 4.1)")
    for other in (state, runs):
        if jobs.exists() and other.exists() and filesystem(jobs) == filesystem(other):
            problems.append(f"{JOBS_DIR} must be a filesystem of its own, not on {other.name}'s, so a huge repository "
                            f"copied for the commit log never fills it (docs/admin-guide.md, section 4.1)")
    run = _host("/run/histarium", root)
    if run.exists() and not (run / "launcher.sock").exists():
        problems.append("/run/histarium/launcher.sock is missing (is histarium-launcher running?)")
    problems += uid_problems(config, _host(CP_CONFIG, root))
    problems += apparmor_problems()
    return problems


def uid_problems(config: DeployConfig, cp_config: Path) -> list[str]:
    """The containers' uids must be the ones control-plane.toml's [uids] names (every local socket checks them)."""
    try:
        with open(cp_config, "rb") as handle:
            raw = tomllib.load(handle).get("uids", {})
    except FileNotFoundError:
        return []  # reported with the mounts
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return [f"{CP_CONFIG}: cannot read it ({exc})"]
    problems = []
    for role, default in (("operator", 10001), ("proxy", 10002), ("gitlog", 10003)):
        if raw.get(role, default) != getattr(config, f"{role}_uid"):
            problems.append(f"{CP_CONFIG} [uids] {role} must be {getattr(config, f'{role}_uid')} (as in deploy.toml)")
    return problems


def apparmor_problems(profiles: Path | None = None) -> list[str]:
    """Why a control-plane container's AppArmor profile cannot be used (empty if all three are loaded, enforce)."""
    path = profiles or APPARMOR_PROFILES_FILE
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return [f"apparmor: {path} does not exist (AppArmor is not enabled on this host; the control plane needs it)"]
    except OSError as exc:
        return [f"apparmor: cannot read {path} ({exc.strerror}; run deploy as root)"]
    loaded = {}
    for line in text.splitlines():
        name, _, mode = line.rpartition(" (")
        loaded[name] = mode.rstrip(")")
    problems = []
    for profile in APPARMOR_PROFILES.values():
        target = f"/etc/apparmor.d/{profile}"
        install = (f"load it: sudo install -m 0644 {REPO_ROOT / 'deploy' / 'apparmor' / profile} {target} "
                   f"&& sudo apparmor_parser -r -W {target}")  # fmt: skip
        if profile not in loaded:
            problems.append(f"apparmor: profile {profile} is not loaded; {install}")
        elif loaded[profile] != "enforce":
            problems.append(f"apparmor: {profile} is in {loaded[profile]} mode, not enforce; {install}")
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m deploy", description=__doc__.split("\n\n")[0])
    parser.add_argument("--config", help="deploy TOML (default /etc/histarium/deploy.toml if present)")
    parser.add_argument("--docker", default=os.environ.get("DOCKER", "docker"), help="docker binary")
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", help="build the control-plane and sandbox base images")
    build.add_argument("--no-cache", action="store_true")
    build.add_argument("--only", choices=["control-plane", "sandbox-base"])
    up = sub.add_parser("up", help="start (or update) the control plane's containers")
    up.add_argument("--skip-checks", action="store_true", help="do not check the host layout first")
    sub.add_parser("down", help="stop and remove the control plane's containers")
    logs = sub.add_parser("logs", help="show control-plane logs")
    logs.add_argument("-f", "--follow", action="store_true")
    logs.add_argument("--tail", default="200")
    logs.add_argument("service", nargs="?", choices=SERVICES, help="one container (default: all three)")
    sub.add_parser("enroll", help="print a one-time passkey enrollment code")
    sub.add_parser("compose", help="print the generated Compose document")
    args = parser.parse_args(argv)
    try:
        config = _config(args.config)
        if args.command == "compose":
            sys.stdout.write(render(generate_compose(config)))
            return 0
        if args.command == "build":
            for command in build_commands(config, docker=args.docker, no_cache=args.no_cache, only=args.only):
                if code := _run(command):
                    return code
            return 0
        if args.command == "up":
            problems = [] if args.skip_checks else preflight(config)
            if problems:
                print("Refusing to start; fix the host layout first (docs/admin-guide.md):", file=sys.stderr)
                for problem in problems:
                    print(f"  - {problem}", file=sys.stderr)
                return 2
            return _compose(args.docker, config, "up", "-d", "--remove-orphans")
        if args.command == "down":
            return _compose(args.docker, config, "down", "--remove-orphans")
        if args.command == "logs":
            extra = ["-f"] if args.follow else []
            services = [args.service] if args.service else []
            return _compose(args.docker, config, "logs", "--tail", str(args.tail), *extra, *services)
        if args.command == "enroll":
            tty = ["-it"] if sys.stdin.isatty() and sys.stdout.isatty() else []
            return _run([args.docker, "exec", *tty, OPERATOR_CONTAINER, "python", "-m", "src.operator_app.enroll"])
    except DeployConfigError as exc:
        print(f"deploy: {exc}", file=sys.stderr)
        return 2
    parser.error(f"unknown command {args.command}")
    return 2
