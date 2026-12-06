"""Runner-secret file lifecycle and permissions."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

import pytest

from conftest import Host
from histarium_launcher.config import ConfigError
from histarium_launcher.secrets_store import (
    delete_runner_secret,
    new_runner_secret,
    prepare_secrets_dir,
    write_runner_secret,
)


def test_new_secret_is_32_random_bytes() -> None:
    first, second = new_runner_secret(), new_runner_secret()
    assert re.fullmatch(r"[0-9a-f]{64}", first)
    assert first != second


def test_prepare_creates_dir_0750_with_group(host: Host) -> None:
    prepare_secrets_dir(host.secrets, host.gid)
    st = os.lstat(host.secrets)
    assert stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o750 and st.st_gid == host.gid
    prepare_secrets_dir(host.secrets, host.gid)  # idempotent


def test_prepare_refuses_symlink_or_writable_dir(host: Host, tmp_path: Path) -> None:
    host.secrets.symlink_to(tmp_path)
    with pytest.raises(ConfigError):
        prepare_secrets_dir(host.secrets, host.gid)
    host.secrets.unlink()
    host.secrets.mkdir()
    os.chmod(host.secrets, 0o770)
    with pytest.raises(ConfigError):
        prepare_secrets_dir(host.secrets, host.gid)


def test_write_mode_group_content_and_no_temp_left(host: Host) -> None:
    prepare_secrets_dir(host.secrets, host.gid)
    secret = new_runner_secret()
    path = write_runner_secret(host.secrets, "demo", secret, host.gid)
    assert path == host.secrets / "demo"
    st = os.lstat(path)
    assert stat.S_ISREG(st.st_mode)
    assert stat.S_IMODE(st.st_mode) == 0o640
    assert st.st_gid == host.gid
    assert path.read_text() == secret
    assert sorted(p.name for p in host.secrets.iterdir()) == ["demo"]


def test_rewrite_replaces_atomically(host: Host) -> None:
    prepare_secrets_dir(host.secrets, host.gid)
    write_runner_secret(host.secrets, "demo", "a" * 64, host.gid)
    write_runner_secret(host.secrets, "demo", "b" * 64, host.gid)
    assert (host.secrets / "demo").read_text() == "b" * 64


def test_planted_symlink_is_replaced_not_followed(host: Host, tmp_path: Path) -> None:
    prepare_secrets_dir(host.secrets, host.gid)
    victim = tmp_path / "victim"
    victim.write_text("original")
    (host.secrets / "demo").symlink_to(victim)
    write_runner_secret(host.secrets, "demo", "c" * 64, host.gid)
    assert victim.read_text() == "original"
    assert not (host.secrets / "demo").is_symlink()


def test_delete(host: Host) -> None:
    prepare_secrets_dir(host.secrets, host.gid)
    write_runner_secret(host.secrets, "demo", "d" * 64, host.gid)
    assert delete_runner_secret(host.secrets, "demo") is True
    assert not (host.secrets / "demo").exists()
    assert delete_runner_secret(host.secrets, "demo") is False


@pytest.mark.parametrize("name", ["../x", "Demo", "", ".demo", "a/b"])
def test_invalid_name_rejected(host: Host, name: str) -> None:
    prepare_secrets_dir(host.secrets, host.gid)
    with pytest.raises(ValueError):
        write_runner_secret(host.secrets, name, "e" * 64, host.gid)
    with pytest.raises(ValueError):
        delete_runner_secret(host.secrets, name)


def test_failed_write_leaves_no_temp(host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    prepare_secrets_dir(host.secrets, host.gid)
    import histarium_launcher.secrets_store as store

    def boom(fd: int) -> None:
        raise OSError(5, "simulated")

    monkeypatch.setattr(store.os, "fsync", boom)
    with pytest.raises(OSError):
        write_runner_secret(host.secrets, "demo", "f" * 64, host.gid)
    assert list(host.secrets.iterdir()) == []
