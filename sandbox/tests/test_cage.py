"""The cage launcher fails closed and passes exactly the given environment."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from runner import cage
from runner.config import CAGE_SCRIPT
from security import landlock

SRC = Path(__file__).resolve().parents[1] / "src"
LANDLOCK_READY = sys.platform == "linux" and landlock.landlock_abi_version() >= cage.REQUIRED_ABI


def run_cage(
    args: list[str], *, env: object = None, cage_cmd: list[str] | None = None, raw_env: bytes | None = None
) -> tuple[int, bytes, str]:
    """Run the cage like the runner does (no ctty here); return (exit code, status byte(s), stdout)."""
    env_read, env_write = os.pipe()
    status_read, status_write = os.pipe()
    payload = raw_env if raw_env is not None else json.dumps(env or {}).encode()

    def feed() -> None:  # a payload larger than the pipe buffer would block a synchronous write
        try:
            os.write(env_write, payload)
        except OSError:
            pass  # the cage stopped reading (it rejects oversized input)
        finally:
            os.close(env_write)

    writer = threading.Thread(target=feed, daemon=True)
    writer.start()
    command = cage_cmd or [sys.executable, "-I", str(CAGE_SCRIPT)]
    proc = subprocess.run(
        [*command, "--no-ctty", "--env-fd", str(env_read), "--status-fd", str(status_write), *args],
        pass_fds=(env_read, status_write),
        env={},
        capture_output=True,
        timeout=20,
    )
    writer.join(5)
    os.close(env_read)
    os.close(status_write)
    status = os.read(status_read, 16)
    os.close(status_read)
    return proc.returncode, status, proc.stdout.decode()


def wrapper(tmp_path: Path, body: str) -> list[str]:
    script = tmp_path / "wrapped_cage.py"
    script.write_text(
        f"import sys\nsys.path.insert(0, {str(SRC)!r})\nfrom runner import cage\n{body}\ncage.main(sys.argv[1:])\n"
    )
    return [sys.executable, "-I", str(script)]


def test_build_policy_adds_system_set_tty_and_grants(tmp_path: Path) -> None:
    rw, ro = cage.build_policy([str(tmp_path)], ["/attachments"], "/dev/pts/7")
    assert rw == [*cage.SYSTEM_READ_WRITE, "/dev/pts/7", str(tmp_path.resolve())]
    assert ro == [*cage.SYSTEM_READ_ONLY, os.path.realpath("/attachments")]
    assert "/tmp" not in rw + ro and "/app/.venv" not in ro
    with pytest.raises(ValueError):
        cage.build_policy(["relative/path"], [], None)


@pytest.mark.skipif(LANDLOCK_READY, reason="this kernel has Landlock ABI >= 6")
def test_real_cage_refuses_without_landlock_abi_6(tmp_path: Path) -> None:
    code, status, out = run_cage(["--cwd", str(tmp_path), "--rw", str(tmp_path), "--", "/bin/echo", "launched"])
    assert code == cage.EXIT_LAUNCH_FAILED and "launched" not in out
    assert status in (cage.STATUS_NO_LANDLOCK, cage.STATUS_ABI_TOO_OLD)


@pytest.mark.parametrize("abi", [1, 3, 4, 5])
def test_cage_refuses_landlock_abi_below_6(tmp_path: Path, abi: int) -> None:
    applied = tmp_path / "applied"
    command = wrapper(
        tmp_path,
        f"cage.landlock_abi = lambda: {abi}\n"
        f"cage.landlock.apply_landlock_policy = lambda **k: open({str(applied)!r}, 'w').close()",
    )
    code, status, out = run_cage(["--cwd", str(tmp_path), "--", "/bin/echo", "launched"], cage_cmd=command)
    assert (code, status, out) == (cage.EXIT_LAUNCH_FAILED, cage.STATUS_ABI_TOO_OLD, "")
    assert not applied.exists()


def test_cage_requests_bind_restriction_and_scoping(tmp_path: Path) -> None:
    record = tmp_path / "features.json"
    command = wrapper(
        tmp_path,
        "import json\n"
        "cage.landlock_abi = lambda: 6\n"
        f"cage.landlock.apply_landlock_policy = lambda **k: json.dump(k, open({str(record)!r}, 'w'))",
    )
    code, status, _ = run_cage(["--cwd", str(tmp_path), "--", "/bin/echo"], cage_cmd=command)
    assert (code, status) == (0, b"")
    features = json.loads(record.read_text())
    assert features["restrict_tcp_bind"] is False and features["allowed_bind_ports"] == []
    assert features["scope_signals"] is True and features["scope_abstract_unix_sockets"] is True


def test_cage_fails_closed_when_landlock_cannot_be_applied(tmp_path: Path) -> None:
    command = wrapper(
        tmp_path,
        "cage.landlock_abi = lambda: 6\n"
        "def boom(**kwargs):\n    raise OSError(1, 'denied')\n"
        "cage.landlock.apply_landlock_policy = boom",
    )
    code, status, out = run_cage(["--cwd", str(tmp_path), "--", "/bin/echo", "launched"], cage_cmd=command)
    assert (code, status, out) == (cage.EXIT_LAUNCH_FAILED, cage.STATUS_LANDLOCK_FAILED, "")


@pytest.mark.parametrize(
    "args, raw_env, expected",
    [
        (["--", "echo"], None, cage.STATUS_USAGE),  # not an absolute path
        (["--", "/nonexistent/claude"], None, cage.STATUS_USAGE),
        (["--"], None, cage.STATUS_USAGE),
        (["--", "/bin/echo"], b"[1, 2]", cage.STATUS_USAGE),
        (["--", "/bin/echo"], b'{"A": 1}', cage.STATUS_USAGE),
        (["--", "/bin/echo"], b"x" * (cage.MAX_ENV_BYTES + 1), cage.STATUS_USAGE),
        (["--rw", "relative", "--", "/bin/echo"], None, cage.STATUS_USAGE),
    ],
)
def test_cage_rejects_bad_launch_requests(
    tmp_path: Path, args: list[str], raw_env: bytes | None, expected: bytes
) -> None:
    command = wrapper(
        tmp_path, "cage.landlock_abi = lambda: 6\ncage.landlock.apply_landlock_policy = lambda **k: None"
    )
    code, status, _ = run_cage(["--cwd", str(tmp_path), *args], cage_cmd=command, raw_env=raw_env)
    assert (code, status) == (cage.EXIT_LAUNCH_FAILED, expected)


def test_cage_reports_a_bad_working_directory(tmp_path: Path) -> None:
    command = wrapper(
        tmp_path, "cage.landlock_abi = lambda: 6\ncage.landlock.apply_landlock_policy = lambda **k: None"
    )
    code, status, _ = run_cage(["--cwd", str(tmp_path / "missing"), "--", "/bin/echo"], cage_cmd=command)
    assert (code, status) == (cage.EXIT_LAUNCH_FAILED, cage.STATUS_CWD)


def test_cage_execs_with_exactly_the_given_environment(tmp_path: Path) -> None:
    command = wrapper(
        tmp_path, "cage.landlock_abi = lambda: 6\ncage.landlock.apply_landlock_policy = lambda **k: None"
    )
    code, status, out = run_cage(
        ["--cwd", str(tmp_path), "--", "/usr/bin/env"], cage_cmd=command, env={"ONLY": "this", "PATH": "/usr/bin"}
    )
    assert (code, status) == (0, b"")  # EOF without a status byte means execve succeeded
    lines = sorted(line for line in out.splitlines() if not line.startswith("__CF_USER_TEXT_ENCODING="))
    assert lines == ["ONLY=this", "PATH=/usr/bin"]


@pytest.mark.skipif(not LANDLOCK_READY, reason="needs a Linux kernel with Landlock ABI >= 6")
def test_real_cage_confines_reads_and_writes(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    outside = tmp_path / "outside"
    workspace.mkdir()
    outside.mkdir()
    (outside / "secret.txt").write_text("canary")
    (workspace / "ok.txt").write_text("fine")
    grants = ["--cwd", str(workspace), "--rw", str(workspace)]
    code, status, out = run_cage([*grants, "--", "/bin/cat", str(workspace / "ok.txt")])
    assert (code, status, out) == (0, b"", "fine")
    code, status, out = run_cage([*grants, "--", "/bin/cat", str(outside / "secret.txt")])
    assert code != 0 and status == b"" and "canary" not in out
    code, _, _ = run_cage([*grants, "--", "/bin/sh", "-c", f"echo x > {outside}/written"])
    assert code != 0 and not (outside / "written").exists()


_ATTACK_SCRIPT = """
import os, socket, sys
target, sleeper = int(sys.argv[1]), int(sys.argv[2])
for label, path in (("environ", f"/proc/{target}/environ"), ("init_environ", "/proc/1/environ")):
    try:
        open(path, "rb").read()
        print(label + ":READ")
    except OSError as exc:
        print(label + ":DENIED:" + str(exc.errno))
try:
    os.kill(sleeper, 0)
    print("signal:SENT")
except OSError as exc:
    print("signal:DENIED:" + str(exc.errno))
for port in (0, 7000):
    try:
        socket.socket().bind(("127.0.0.1", port))
        print(f"bind{port}:BOUND")
    except OSError as exc:
        print(f"bind{port}:DENIED:" + str(exc.errno))
"""


@pytest.mark.skipif(not LANDLOCK_READY, reason="needs a Linux kernel with Landlock ABI >= 6")
def test_real_cage_blocks_environ_reads_signals_and_tcp_bind(tmp_path: Path) -> None:
    """The harness cannot read the runner's (here: this test process's) environ, signal it, or bind a port."""
    sleeper = subprocess.Popen(["/bin/sleep", "60"])
    try:
        python_dirs = {sys.prefix, sys.base_prefix, os.path.dirname(os.path.realpath(sys.executable))}
        grants = ["--cwd", str(tmp_path), "--rw", str(tmp_path)]
        for directory in python_dirs:
            grants += ["--ro", directory]
        code, status, out = run_cage(
            [*grants, "--", sys.executable, "-I", "-c", _ATTACK_SCRIPT, str(os.getpid()), str(sleeper.pid)]
        )
        assert (code, status) == (0, b""), out
        results = dict(line.split(":", 1) for line in out.splitlines())
        assert results["environ"].startswith("DENIED"), results  # ptrace scoping (readable without the cage)
        assert results["init_environ"].startswith("DENIED"), results
        assert results["signal"].startswith("DENIED"), results  # LANDLOCK_SCOPE_SIGNAL
        assert results["bind0"].startswith("DENIED") and results["bind7000"].startswith("DENIED"), results
        assert sleeper.poll() is None
        assert open(f"/proc/{os.getpid()}/environ", "rb").read()  # the same read works outside the cage
    finally:
        sleeper.kill()
        sleeper.wait()
