"""``python -m histarium_launcher check [NAME]``: validate the definitions and print each one's effective policy.

Run as root on the host (``sudo /opt/histarium/launcher/.venv/bin/python -P -m histarium_launcher check``). It checks
the launcher config and host layout, then reads every ``<definitions_root>/<name>/sandbox.yaml`` (or just NAME) exactly
as a start would (``mounts.read_definition``: ownership, mode, ``O_NOFOLLOW``, strict schema, the workspace on disk, no
workspace shared with another valid definition) and prints, per sandbox, in plain terms: the workspace path, the
harnesses and the providers and endpoints they allow, the extra domains, the secret rules (names and actions, never
matchers), the MCP tools, the limits, the freeze timeout, the budget, the paths the recorder leaves out, the git
identity, the image, the definition digest the control plane records with every run and the file's sha256 (the container
label). Each definitions folder must carry the standard ``.dockerignore`` (from ``launcher/examples/sandbox-template/``)
that keeps ``sandbox.yaml`` out of the image build context; a missing one, or one that does not exclude
``sandbox.yaml``, is an error. Last, whether the definitions root is a git repository and whether its working tree has
uncommitted changes (``docs/admin-guide.md``, section 7.3).

Exit status: 0 when everything is valid, 1 when any definition is invalid or a ``.dockerignore`` is missing or wrong
(the exact error is printed), 2 when the config or host layout is wrong. Nothing is changed on disk or in Docker."""

from __future__ import annotations

import fnmatch
import os
import subprocess
from pathlib import Path
from typing import TextIO

from shared_data.common import Harness
from shared_data.definition_loader import DEFINITION_FILENAME, ProjectDefinitionError, definition_dirs
from shared_data.definitions import (
    PROVIDER_BY_HARNESS,
    PROVIDER_ENDPOINTS,
    PROVIDER_LOCAL_ENDPOINTS,
    ProjectDefinition,
    SandboxMcpTool,
    definition_digest,
)

from .config import LauncherConfig
from .mounts import check_workspace_exclusive, read_definition

GIT_TIMEOUT = 10.0


def _endpoints(harness: Harness) -> str:
    provider = PROVIDER_BY_HARNESS[harness]
    allowed = sorted(PROVIDER_ENDPOINTS[provider], key=lambda pair: pair[1])
    endpoints = ", ".join(f"{method} {path}" for method, path in allowed)
    local = sorted(PROVIDER_LOCAL_ENDPOINTS[provider], key=lambda pair: pair[1])
    if local:  # telemetry the control plane answers itself, never forwarded
        endpoints += "; answered by the control plane, never sent: " + ", ".join(f"{m} {p}" for m, p in local)
    return f"{harness.value} -> {provider.value}: {endpoints}"


def _rows(definition: ProjectDefinition, config: LauncherConfig, file_sha256: str) -> list[tuple[str, list[str]]]:
    rules = [f"{rule.name}: {rule.action.value}" for rule in definition.secret_rules]
    tools = [
        f"{tool.name}: runs in the sandbox" if isinstance(tool, SandboxMcpTool) else f"{tool.name}: {tool.action.value}"
        for tool in definition.mcp_tools
    ]
    limits = definition.limits
    identity = definition.git_identity
    budget = definition.budget
    budget_parts = [f"{budget.tokens} tokens" if budget and budget.tokens else "",
                    f"{budget.tool_calls} tool calls" if budget and budget.tool_calls else ""]  # fmt: skip
    return [
        ("definition", [str(Path(config.definitions_root) / definition.name / DEFINITION_FILENAME)]),
        ("digest", [f"{definition_digest(definition)} (recorded with every run)"]),
        ("file sha256", [f"{file_sha256} (container label)"]),
        ("image", [definition.image]),
        ("workspace", [f"{Path(config.workspace_root) / definition.workspace} (read-write at /workspace)"]),
        ("harnesses", [_endpoints(h) for h in definition.harnesses]),
        ("extra domains", [", ".join(definition.extra_domains) + " (port 443, through the control plane)"]
         if definition.extra_domains else ["none: no outbound connections besides the model providers"]),
        ("secret rules", rules or ["none: only the control plane's own credential tripwire"]),
        ("mcp tools", tools or ["none"]),
        ("limits", [f"memory {limits.memory_mib} MiB, {limits.cpus:g} CPUs, {limits.pids} processes"]),
        ("freeze timeout", [f"{definition.security.freeze_timeout_minutes} min: a frozen sandbox not resumed by then "
                            "is shut down"]),
        ("budget", [", ".join(p for p in budget_parts if p) + " per run, then held until the operator continues"]
         if budget else ["none: runs are counted, never held"]),
        ("not recorded", [", ".join(definition.recording.exclude) + " (the run recorder neither reads nor watches "
                          "them)"] if definition.recording else ["nothing: every workspace file is recorded"]),
        ("git identity", [f"{identity.name} <{identity.email}>"] if identity
         else ["none: git in the sandbox guesses an identity or refuses to commit"]),
    ]  # fmt: skip


def dockerignore_problem(project_dir: Path) -> str | None:
    """Why ``<project_dir>/.dockerignore`` does not keep ``sandbox.yaml`` out of the build context, or None.

    Patterns are matched like Docker does for a top-level file (the last matching line wins; ``!`` re-includes).
    """
    try:
        text = (project_dir / ".dockerignore").read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return ".dockerignore is missing: copy it from launcher/examples/sandbox-template/ (it keeps sandbox.yaml out "
        "of the image build)"
    except OSError as exc:
        return f"cannot read .dockerignore: {exc.strerror}"
    excluded = False
    for line in text.splitlines():
        pattern = line.strip()
        if not pattern or pattern.startswith("#"):
            continue
        negate = pattern.startswith("!")
        pattern = pattern.lstrip("!").strip().removeprefix("./").lstrip("/").removeprefix("**/")
        if fnmatch.fnmatchcase(DEFINITION_FILENAME, pattern):
            excluded = not negate
    return None if excluded else ".dockerignore does not exclude sandbox.yaml (add a line: sandbox.yaml)"


def git_state(root: Path) -> str:
    """Whether *root* is a git repository and whether its working tree is clean (git runs as the caller)."""
    if not (root / ".git").is_dir():
        return (f"{root} is not a git repository: keep it as one so definition changes have history "
                "(docs/admin-guide.md, section 7.3)")
    env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1", "LC_ALL": "C"}
    try:
        result = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(root), "status", "--porcelain=v1", "--untracked-files=all"],
            capture_output=True, text=True, timeout=GIT_TIMEOUT, env=env, check=False,
        )  # fmt: skip
    except FileNotFoundError:
        return "git is not installed: cannot tell whether the definitions have uncommitted changes"
    except subprocess.TimeoutExpired:
        return "git status timed out"
    if result.returncode != 0:
        return f"git status failed: {result.stderr.strip()[:300]}"
    changed = [line[3:] for line in result.stdout.splitlines() if line]
    if not changed:
        return f"{root} is a git repository; the working tree is clean (every definition change is committed)"
    shown = ", ".join(changed[:10]) + (f" and {len(changed) - 10} more" if len(changed) > 10 else "")
    return f"{root} has UNCOMMITTED changes: {shown}"


def run_check(config: LauncherConfig, name: str | None, out: TextIO) -> int:
    root = Path(config.definitions_root)
    names = [name] if name is not None else definition_dirs(root)
    if not names:
        print(f"no sandboxes defined under {root}", file=out)
    invalid = 0
    for sandbox in names:
        try:
            definition, file_sha256 = read_definition(config, sandbox)
            check_workspace_exclusive(config, definition)
        except ProjectDefinitionError as exc:
            invalid += 1
            print(f"{sandbox}: INVALID\n  {str(exc).replace(os.linesep, os.linesep + '  ')}\n", file=out)
            continue
        rows = _rows(definition, config, file_sha256)
        problem = dockerignore_problem(root / sandbox)
        if problem is not None:
            invalid += 1
            rows.append(("ERROR", [problem]))
        print(f"{sandbox}: {'ERROR' if problem else 'ok'}", file=out)
        for label, values in rows:
            for index, value in enumerate(values):
                print(f"  {label if index == 0 else '':<14} {value}", file=out)
        print(file=out)
    print(git_state(root), file=out)
    if invalid:
        print(f"{invalid} sandbox(es) with errors", file=out)
    return 1 if invalid else 0
