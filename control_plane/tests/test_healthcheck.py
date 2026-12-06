from __future__ import annotations

import socket
import tempfile
from pathlib import Path

import pytest

from src import healthcheck


def test_the_git_worker_check_needs_no_config_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The git worker container has no control-plane.toml, and a missing one is an error: its check must not read it.
    monkeypatch.setenv("HISTARIUM_CP_CONFIG", str(tmp_path / "missing.toml"))
    path = Path(tempfile.mkdtemp(prefix="hc", dir="/tmp")) / "gitlog.sock"  # AF_UNIX paths are short on macOS
    assert healthcheck.main(["healthcheck", "gitlog", str(path)]) == 1
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind(str(path))
        assert healthcheck.main(["healthcheck", "gitlog", str(path)]) == 0
    finally:
        sock.close()
    path.unlink()
    path.write_text("")
    assert healthcheck.main(["healthcheck", "gitlog", str(path)]) == 1  # not a socket


def test_unknown_roles_and_a_git_worker_check_without_its_socket_are_usage_errors() -> None:
    assert healthcheck.main(["healthcheck", "gitlog"]) == 2
    assert healthcheck.main(["healthcheck", "other"]) == 2
