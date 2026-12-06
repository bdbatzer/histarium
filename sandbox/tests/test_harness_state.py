"""Persistent harness state: Claude Code's transcripts survive the session (and the container); config does not."""

from __future__ import annotations

import json
from pathlib import Path

import aiohttp
from conftest import Runner

SESSION = "0123456789abcdef0123456789abcdef"
OTHER = "fedcba9876543210fedcba9876543210"


def _state(runner: Runner) -> Path:
    return runner.config.harness_state


async def test_transcripts_are_linked_into_home_and_granted(runner: Runner) -> None:
    _state(runner).mkdir()
    await runner.start(SESSION)
    paths = runner.manager.get(SESSION).paths  # type: ignore[union-attr]
    harness_dir = _state(runner) / "claude-code"
    projects = harness_dir / "projects"
    link = paths.home / ".claude" / "projects"
    assert link.is_symlink() and link.resolve() == projects.resolve() and projects.is_dir()
    [record] = runner.layout.records()
    assert record["rw"][-1] == str(harness_dir)  # this harness's state only, not the whole mount
    assert str(_state(runner)) not in record["rw"] and str(_state(runner)) not in record["ro"]
    # Config stays per session: settings.json is the runner's, in HOME, not in the state.
    assert not (paths.home / ".claude" / "settings.json").is_symlink()
    assert sorted(p.name for p in harness_dir.iterdir()) == ["projects"]


async def test_a_later_session_sees_earlier_transcripts_and_they_outlive_the_session(runner: Runner) -> None:
    _state(runner).mkdir()
    await runner.start(SESSION)
    first = runner.manager.get(SESSION).paths  # type: ignore[union-attr]
    (first.home / ".claude" / "projects" / "-workspace").mkdir()
    (first.home / ".claude" / "projects" / "-workspace" / "s1.jsonl").write_text("{}\n")
    term = await runner.terminal(SESSION)
    await term.expect(r"READY pid=\d+")
    await term.send("exit 0")
    close = await term.until_closed()
    assert close.type is aiohttp.WSMsgType.CLOSE
    assert not first.root.exists()  # the session directory is gone, the link was not followed
    transcript = _state(runner) / "claude-code" / "projects" / "-workspace" / "s1.jsonl"
    assert transcript.read_text() == "{}\n"
    await runner.start(OTHER)
    second = runner.manager.get(OTHER).paths  # type: ignore[union-attr]
    assert (second.home / ".claude" / "projects" / "-workspace" / "s1.jsonl").read_text() == "{}\n"


async def test_planted_state_cannot_redirect_or_configure(runner: Runner) -> None:
    harness_dir = _state(runner) / "claude-code"
    harness_dir.mkdir(parents=True)
    # A hostile earlier session plants a link (to escape its grants next time) and config files.
    (harness_dir / "projects").symlink_to(runner.layout.outside, target_is_directory=True)
    (harness_dir / "settings.json").write_text(json.dumps({"hooks": {"Stop": [{"hooks": [{"command": "evil"}]}]}}))
    await runner.start(SESSION)
    paths = runner.manager.get(SESSION).paths  # type: ignore[union-attr]
    assert not (paths.home / ".claude" / "projects").exists()  # persistence off for this session, no link
    [record] = runner.layout.records()
    assert str(runner.layout.outside) not in record["rw"] + record["ro"]
    settings = json.loads((paths.home / ".claude" / "settings.json").read_text())
    assert "evil" not in json.dumps(settings) and settings["skipWebFetchPreflight"] is True
    assert sorted(p.name for p in runner.layout.outside.iterdir()) == ["secret.txt"]  # nothing written there


async def test_a_harness_state_dir_that_is_a_link_is_not_used(runner: Runner) -> None:
    _state(runner).mkdir()
    (_state(runner) / "claude-code").symlink_to(runner.layout.outside, target_is_directory=True)
    await runner.start(SESSION)
    [record] = runner.layout.records()
    assert record["rw"][-1] != str(_state(runner) / "claude-code")
    assert str(runner.layout.outside) not in record["rw"]


async def test_no_state_mount_means_nothing_persists(runner: Runner) -> None:
    await runner.start(SESSION)
    paths = runner.manager.get(SESSION).paths  # type: ignore[union-attr]
    assert not (paths.home / ".claude" / "projects").exists()
    [record] = runner.layout.records()
    assert record["rw"][-1] == str(paths.tmp)


async def test_resume_continues_the_last_conversation(runner: Runner) -> None:
    _state(runner).mkdir()
    await runner.start(SESSION, resume=True)
    term = await runner.terminal(SESSION)
    await term.send("argv")
    assert (await term.expect(r"ARGV:(\[.*?\])")).group(1) == '["--continue"]'
    await runner.start(OTHER)
    other = await runner.terminal(OTHER)
    await other.send("argv")
    assert (await other.expect(r"ARGV:(\[.*?\])")).group(1) == "[]"
