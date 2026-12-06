"""Definitions reading, workspace re-resolution, protected-path placeholders and mounts, attachments directory."""

from __future__ import annotations

import asyncio
import hashlib
import os
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

from conftest import Host
from histarium_launcher import mounts, placeholders
from histarium_launcher.mounts import (
    WorkspaceStateError,
    create_placeholders,
    ensure_attachments_dir,
    ensure_harness_state_dir,
    protected_mounts,
    read_definition,
    resolve_mounts,
)
from shared_data.definition_loader import ProjectDefinitionError
from shared_data.definitions import WorkspaceError

AGENT_DIRS = (".agents", ".agent", "_agents", "_agent")


def targets(workspace: Path) -> list[tuple[str, bool]]:
    return [(m.target, m.readonly) for m in protected_mounts(workspace)]


# ---------------------------------------------------------------------------
# Placeholders (the child-process script, then the async wrapper)
# ---------------------------------------------------------------------------


def test_placeholder_script_creates_missing_paths(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    assert placeholders.create(str(ws)) == [".git", ".git/hooks", ".git/config", ".envrc", ".vscode", *AGENT_DIRS]
    assert (ws / ".git" / "hooks").is_dir() and (ws / ".vscode").is_dir()
    for name in AGENT_DIRS:  # Antigravity reads hooks, rules, skills and plugins from all four
        assert (ws / name).is_dir() and list((ws / name).iterdir()) == []
    assert (ws / ".git" / "config").read_bytes() == b"" and (ws / ".envrc").read_bytes() == b""


def test_placeholder_script_leaves_existing_paths(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    (ws / ".git" / "hooks").mkdir(parents=True)
    (ws / ".git" / "config").write_text("[core]\n")
    (ws / ".envrc").write_text("export A=1\n")
    (ws / ".vscode").mkdir()
    for name in AGENT_DIRS:
        (ws / name).mkdir()
    (ws / ".agents" / "hooks.json").write_text("{}")
    assert placeholders.create(str(ws)) == []
    assert (ws / ".agents" / "hooks.json").read_text() == "{}"
    assert (ws / ".envrc").read_text() == "export A=1\n"


@pytest.mark.parametrize("relative", [".git/hooks", ".git/config", ".envrc", ".vscode", ".git", *AGENT_DIRS])
def test_placeholder_script_never_follows_symlinks(tmp_path: Path, relative: str) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    ws = tmp_path / "ws"
    (ws / ".git").mkdir(parents=True)
    if relative == ".git":
        (ws / ".git").rmdir()
    (ws / relative).symlink_to(outside)
    placeholders.create(str(ws))
    assert list(outside.iterdir()) == []
    with pytest.raises(WorkspaceStateError, match="symlink"):
        protected_mounts(ws)


def test_placeholder_script_main(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    assert placeholders.main(["x", str(ws)]) == 0
    assert '".envrc"' in capsys.readouterr().out
    assert placeholders.main(["x", "relative"]) == 2
    assert placeholders.main(["x", str(tmp_path / "missing")]) == 1


async def test_create_placeholders_runs_child_as_owner(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    created = await create_placeholders(ws)
    assert ".envrc" in created
    for rel in (".git", ".git/hooks", ".git/config", ".envrc", ".vscode", *AGENT_DIRS):
        assert (ws / rel).lstat().st_uid == os.geteuid()


async def test_root_launcher_drops_to_owner_permanently(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    seen: dict[str, Any] = {}
    real_exec = asyncio.create_subprocess_exec

    async def capture(*args: Any, **kwargs: Any) -> Any:
        seen.update(kwargs, argv=args)
        for key in ("user", "group", "extra_groups"):
            kwargs.pop(key)
        return await real_exec(*args, **kwargs)

    monkeypatch.setattr(mounts.os, "geteuid", lambda: 0)
    monkeypatch.setattr(mounts.asyncio, "create_subprocess_exec", capture)
    await create_placeholders(ws)
    owner = ws.stat()
    assert seen["user"] == owner.st_uid and seen["group"] == owner.st_gid and seen["extra_groups"] == []
    assert seen["env"] == {} and seen["argv"][:2] == (sys.executable, "-I")


async def test_no_placeholders_for_root_owned_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    real_stat = os.stat

    def fake_stat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        result = real_stat(path, *args, **kwargs)
        if Path(str(path)) == ws:
            values = list(result)
            values[stat.ST_UID] = 0
            return os.stat_result(values)
        return result

    monkeypatch.setattr(mounts.os, "geteuid", lambda: 0)
    monkeypatch.setattr(mounts.os, "stat", fake_stat)
    assert await create_placeholders(ws) == []
    assert list(ws.iterdir()) == []
    with pytest.raises(WorkspaceStateError, match="missing"):
        protected_mounts(ws)  # L2: fail closed


@pytest.mark.skipif(os.geteuid() == 0, reason="root may act for any owner")
async def test_no_placeholders_when_not_owner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(mounts.os, "geteuid", lambda: os.getuid() + 1)
    assert await create_placeholders(ws) == []


async def test_placeholder_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    slow = tmp_path / "slow.py"
    slow.write_text("import time\ntime.sleep(30)\n")
    monkeypatch.setattr(mounts, "PLACEHOLDER_SCRIPT", str(slow))
    monkeypatch.setattr(mounts, "PLACEHOLDER_TIMEOUT", 0.3)
    with pytest.raises(WorkspaceStateError, match="timed out"):
        await create_placeholders(ws)


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
async def test_placeholder_failure(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    os.chmod(ws, 0o500)  # the owner cannot create entries
    try:
        with pytest.raises(WorkspaceStateError, match="failed"):
            await create_placeholders(ws)
    finally:
        os.chmod(ws, 0o755)


# ---------------------------------------------------------------------------
# Protected mounts
# ---------------------------------------------------------------------------


def _full_workspace(tmp_path: Path) -> Path:
    ws = tmp_path / "ws"
    ws.mkdir()
    placeholders.create(str(ws))
    return ws


def test_git_dir_is_a_writable_mountpoint_before_readonly_submounts(tmp_path: Path) -> None:
    ws = _full_workspace(tmp_path)
    assert targets(ws) == [
        ("/workspace/.git", False),
        ("/workspace/.git/hooks", True),
        ("/workspace/.git/config", True),
        ("/workspace/.envrc", True),
        ("/workspace/.vscode", True),
        ("/workspace/.agents", True),
        ("/workspace/.agent", True),
        ("/workspace/_agents", True),
        ("/workspace/_agent", True),
    ]


def test_gitdir_pointer_file_is_protected_whole(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".git").write_text("gitdir: /elsewhere/.git/worktrees/ws\n")
    created = placeholders.create(str(ws))
    assert ".git/hooks" not in created
    assert targets(ws) == [("/workspace/.git", True), ("/workspace/.envrc", True), ("/workspace/.vscode", True),
                           ("/workspace/.agents", True), ("/workspace/.agent", True), ("/workspace/_agents", True),
                           ("/workspace/_agent", True)]


@pytest.mark.parametrize("relative", [".git", ".git/hooks", ".git/config", ".envrc", ".vscode", *AGENT_DIRS])
def test_missing_protected_path_fails_closed(tmp_path: Path, relative: str) -> None:
    ws = _full_workspace(tmp_path)
    path = ws / relative
    if path.is_dir():
        import shutil

        shutil.rmtree(path)
    else:
        path.unlink()
    with pytest.raises(WorkspaceStateError, match="missing"):
        protected_mounts(ws)


@pytest.mark.parametrize("relative", [".envrc", ".git/config"])
def test_hard_linked_protected_file_refused(tmp_path: Path, relative: str) -> None:
    ws = _full_workspace(tmp_path)
    os.link(ws / relative, tmp_path / "other-name")
    with pytest.raises(WorkspaceStateError, match="hard link"):
        protected_mounts(ws)


def test_special_file_refused(tmp_path: Path) -> None:
    ws = _full_workspace(tmp_path)
    (ws / ".envrc").unlink()
    os.mkfifo(ws / ".envrc")
    with pytest.raises(WorkspaceStateError, match="not a regular file"):
        protected_mounts(ws)


# ---------------------------------------------------------------------------
# Attachments
# ---------------------------------------------------------------------------


def test_attachments_dir_created_with_group_and_mode(host: Host) -> None:
    path = ensure_attachments_dir(host.attachments, "demo", host.gid)
    st = os.lstat(path)
    assert stat.S_ISDIR(st.st_mode)
    assert stat.S_IMODE(st.st_mode) == 0o775
    assert st.st_gid == host.gid and st.st_uid == os.geteuid()
    os.chmod(path, 0o700)
    ensure_attachments_dir(host.attachments, "demo", host.gid)
    assert stat.S_IMODE(os.lstat(path).st_mode) == 0o775


def test_attachments_symlink_refused(host: Host, tmp_path: Path) -> None:
    (host.attachments / "demo").symlink_to(tmp_path)
    with pytest.raises(WorkspaceStateError):
        ensure_attachments_dir(host.attachments, "demo", host.gid)


def test_attachments_regular_file_refused(host: Host) -> None:
    (host.attachments / "demo").write_text("x")
    with pytest.raises(WorkspaceStateError):
        ensure_attachments_dir(host.attachments, "demo", host.gid)


# ---------------------------------------------------------------------------
# Harness state
# ---------------------------------------------------------------------------


def test_harness_state_dir_created_for_the_sandbox_uid(host: Host) -> None:
    path = ensure_harness_state_dir(host.harness_state, "demo")
    st = os.lstat(path)
    assert stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700
    assert (st.st_uid, st.st_gid) == (os.getuid(), os.getgid())  # the sandbox ids (patched in conftest)
    (path / "claude-code").mkdir()  # content written by the sandbox is kept across starts
    os.chmod(path, 0o755)
    assert ensure_harness_state_dir(host.harness_state, "demo") == path
    assert stat.S_IMODE(os.lstat(path).st_mode) == 0o700 and (path / "claude-code").is_dir()


def test_harness_state_symlink_refused(host: Host, tmp_path: Path) -> None:
    (host.harness_state / "demo").symlink_to(tmp_path)
    with pytest.raises(WorkspaceStateError, match="not a real directory"):
        ensure_harness_state_dir(host.harness_state, "demo")


def test_harness_state_owned_by_someone_else_refused(host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    from histarium_launcher import docker_argv

    (host.harness_state / "demo").mkdir()
    monkeypatch.setattr(docker_argv, "SANDBOX_UID", os.getuid() + 1)
    monkeypatch.setattr(mounts.os, "geteuid", lambda: os.getuid() + 2)
    with pytest.raises(WorkspaceStateError, match="owned by another user"):
        ensure_harness_state_dir(host.harness_state, "demo")


async def test_resolve_mounts_includes_the_harness_state_dir(host: Host) -> None:
    host.add_project("demo")
    definition, _ = read_definition(host.config, "demo")
    mounts = await resolve_mounts(host.config, definition, host.gid)
    assert mounts.harness_state == str(host.harness_state / "demo")


# ---------------------------------------------------------------------------
# Definitions
# ---------------------------------------------------------------------------


def test_read_definition_returns_digest_of_bytes(host: Host) -> None:
    host.add_project("demo")
    definition, digest = read_definition(host.config, "demo")
    assert definition.name == "demo"
    assert digest == hashlib.sha256((host.definitions / "demo" / "sandbox.yaml").read_bytes()).hexdigest()


def test_read_definition_refuses_symlinked_file(host: Host) -> None:
    host.add_project("demo")
    target = host.base / "elsewhere.yaml"
    (host.definitions / "demo" / "sandbox.yaml").rename(target)
    (host.definitions / "demo" / "sandbox.yaml").symlink_to(target)
    with pytest.raises(ProjectDefinitionError, match="cannot open"):
        read_definition(host.config, "demo")


@pytest.mark.parametrize("which", ["file", "dir"])
def test_read_definition_refuses_writable_definition(host: Host, which: str) -> None:
    host.add_project("demo")
    path = host.definitions / "demo" / ("sandbox.yaml" if which == "file" else "")
    os.chmod(path, 0o666 if which == "file" else 0o777)
    with pytest.raises(ProjectDefinitionError, match="writable"):
        read_definition(host.config, "demo")


def test_read_definition_refuses_bad_slug_and_name_mismatch(host: Host) -> None:
    with pytest.raises(ProjectDefinitionError):
        read_definition(host.config, "../x")
    host.add_project("demo")
    (host.definitions / "demo" / "sandbox.yaml").write_text(
        "name: other\nworkspace: demo\nharnesses: [claude-code]\nimage: demo:1\n"
        "security: {freeze_timeout_minutes: 60}\n"
    )
    with pytest.raises(ProjectDefinitionError, match="does not match"):
        read_definition(host.config, "demo")


def test_definition_exists(host: Host) -> None:
    host.add_project("demo")
    assert mounts.definition_exists(host.config, "demo")
    assert not mounts.definition_exists(host.config, "nope")


# ---------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------


async def test_resolve_mounts_full(host: Host) -> None:
    ws = host.add_project("demo")
    result = await resolve_mounts(host.config, read_definition(host.config, "demo")[0], host.gid)
    assert result.workspace == str(ws)
    assert result.attachments == str(host.attachments / "demo")
    assert [m.target for m in result.protected] == [
        "/workspace/.git", "/workspace/.git/hooks", "/workspace/.git/config", "/workspace/.envrc", "/workspace/.vscode",
        "/workspace/.agents", "/workspace/.agent", "/workspace/_agents", "/workspace/_agent",
    ]  # fmt: skip


async def test_resolve_mounts_rechecks_workspace(host: Host) -> None:
    ws = host.add_project("demo")
    definition = read_definition(host.config, "demo")[0]
    os.rename(ws, host.base / "moved")
    ws.symlink_to(host.base / "moved")
    with pytest.raises(WorkspaceError):
        await resolve_mounts(host.config, definition, host.gid)


async def test_resolve_mounts_refuses_shared_workspace(host: Host) -> None:
    host.add_project("demo")
    host.add_project("other")
    (host.definitions / "other" / "sandbox.yaml").write_text(
        "name: other\nworkspace: demo\nharnesses: [claude-code]\nimage: demo:1\n"
        "security: {freeze_timeout_minutes: 60}\n"
    )
    with pytest.raises(ProjectDefinitionError, match="share workspace"):
        await resolve_mounts(host.config, read_definition(host.config, "demo")[0], host.gid)


async def test_invalid_sibling_definition_is_ignored(host: Host) -> None:
    host.add_project("demo")
    (host.definitions / "broken").mkdir()
    (host.definitions / "broken" / "sandbox.yaml").write_text("name: broken\nworkspace: demo\n")
    await resolve_mounts(host.config, read_definition(host.config, "demo")[0], host.gid)
