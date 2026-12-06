"""Attachments: filename sanitizing, no symlink following, no overwrite, size limits, the upload route."""

from __future__ import annotations

import os
import stat
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from conftest import OperatorEnv
from shared_data.operator_api import ATTACHMENT_FILENAME_PATTERN

from src import attachments
from src.attachments import AttachmentError, AttachmentStore, sanitize_filename


async def _chunks(*parts: bytes) -> AsyncIterator[bytes]:
    for part in parts:
        yield part


@pytest.mark.parametrize(
    ("original", "expected"),
    [
        ("report.pdf", "report.pdf"),
        ("../../etc/passwd", "passwd"),
        ("C:\\Users\\me\\evil.sh", "evil.sh"),
        (".bashrc", "bashrc"),
        ("a b$(rm -rf).txt", "a_b__rm_-rf_.txt"),
        ("", "attachment"),
        ("...", "attachment"),
        ("naïve.md", "na_ve.md"),
        ("/", "attachment"),
        ("x" * 300 + ".tar.gz", "x" * 125 + ".gz"),
    ],
)
def test_sanitize_filename(original: str, expected: str) -> None:
    import re

    name = sanitize_filename(original)
    assert name == expected
    assert re.fullmatch(ATTACHMENT_FILENAME_PATTERN, name)


async def test_save_writes_0644_and_never_overwrites(tmp_path: Path) -> None:
    (tmp_path / "alpha").mkdir()
    store = AttachmentStore(tmp_path)
    first = await store.save("alpha", "notes.txt", _chunks(b"hello ", b"world"))
    assert first.sandbox_path == "/attachments/notes.txt" and first.size_bytes == 11
    assert stat.S_IMODE((tmp_path / "alpha" / "notes.txt").stat().st_mode) == 0o644
    second = await store.save("alpha", "notes.txt", _chunks(b"other"))
    assert second.filename == "notes-1.txt"
    assert (tmp_path / "alpha" / "notes.txt").read_bytes() == b"hello world"
    listing = store.list("alpha")
    assert [(a.filename, a.size_bytes) for a in listing.attachments] == [("notes-1.txt", 5), ("notes.txt", 11)]
    assert not [p for p in (tmp_path / "alpha").iterdir() if p.name.startswith(".")]


async def test_existing_symlink_is_not_written_through(tmp_path: Path) -> None:
    (tmp_path / "alpha").mkdir()
    target = tmp_path / "victim.txt"
    target.write_text("original")
    (tmp_path / "alpha" / "notes.txt").symlink_to(target)
    result = await AttachmentStore(tmp_path).save("alpha", "notes.txt", _chunks(b"payload"))
    assert result.filename == "notes-1.txt" and target.read_text() == "original"


async def test_symlinked_sandbox_folder_is_refused(tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    root = tmp_path / "root"
    root.mkdir()
    (root / "alpha").symlink_to(elsewhere)
    with pytest.raises(AttachmentError) as info:
        await AttachmentStore(root).save("alpha", "a.txt", _chunks(b"x"))
    assert info.value.code == "unavailable" and list(elsewhere.iterdir()) == []
    with pytest.raises(AttachmentError) as missing:
        await AttachmentStore(root).save("beta", "a.txt", _chunks(b"x"))
    assert missing.value.code == "not_started"
    with pytest.raises(AttachmentError):
        await AttachmentStore(root).save("../x", "a.txt", _chunks(b"x"))


async def test_oversize_upload_leaves_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "alpha").mkdir()
    monkeypatch.setattr(attachments, "ATTACHMENT_MAX_BYTES", 8)
    with pytest.raises(AttachmentError) as info:
        await AttachmentStore(tmp_path).save("alpha", "big.bin", _chunks(b"12345", b"67890"))
    assert info.value.code == "too_large" and os.listdir(tmp_path / "alpha") == []


async def test_upload_route(operator_env: OperatorEnv) -> None:
    await operator_env.enroll()
    client = operator_env.client
    url = "/api/sandboxes/alpha/attachments"
    created = await client.post(url, params={"filename": "../../secret plan.md"}, content=b"# plan\n",
                                headers={"Content-Type": "application/octet-stream"})  # fmt: skip
    assert created.status_code == 201
    body = created.json()
    assert body["filename"] == "secret_plan.md" and body["sandbox_path"] == "/attachments/secret_plan.md"
    assert (operator_env.config.attachments_root / "alpha" / "secret_plan.md").read_bytes() == b"# plan\n"
    listing = (await client.get(url)).json()
    assert listing["attachments"][0]["filename"] == "secret_plan.md"
    assert (await client.get(f"{url}/secret_plan.md")).status_code in (404, 405)  # no read-back route
    wrong_type = await client.post(
        url, params={"filename": "a.txt"}, content=b"x", headers={"Content-Type": "text/plain"}
    )
    assert wrong_type.status_code == 415
    too_big = await client.post(url, params={"filename": "a.txt"}, content=b"x",
                                headers={"Content-Type": "application/octet-stream",
                                         "Content-Length": str(60 * 1024 * 1024)})  # fmt: skip
    assert too_big.status_code == 413
    assert (await client.post("/api/sandboxes/nope/attachments", params={"filename": "a"}, content=b"x",
                              headers={"Content-Type": "application/octet-stream"})).status_code == 404  # fmt: skip
