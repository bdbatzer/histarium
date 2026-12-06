"""The runner never imports code from its working directory or the environment (it runs outside the cage)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import sysconfig
import venv
from pathlib import Path

import pytest

import runner.__main__ as entrypoint

SANDBOX = Path(__file__).resolve().parents[1]
REPO = SANDBOX.parent
SECRET = "s" * 64


def _image_entrypoint() -> list[str]:
    match = re.search(r"^ENTRYPOINT (\[.*\])$", (SANDBOX / "Dockerfile").read_text(), re.MULTILINE)
    assert match is not None
    argv: list[str] = json.loads(match.group(1))
    return argv


def test_the_runner_refuses_to_start_unless_isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(entrypoint, "disable_process_dumping", lambda: None)
    monkeypatch.setattr(entrypoint, "started_isolated", lambda: False)
    monkeypatch.setenv("HISTARIUM_RUNNER_SECRET", SECRET)
    assert entrypoint.main() == 2
    assert "HISTARIUM_RUNNER_SECRET" not in os.environ


def test_the_image_starts_the_runner_isolated_from_an_image_owned_directory() -> None:
    argv = _image_entrypoint()
    assert argv[0] == "/app/.venv/bin/python" and "-I" in argv and argv[-2:] == ["-m", "runner"]
    dockerfile = (SANDBOX / "Dockerfile").read_text()
    assert not re.search(r"^\s*PYTHONPATH=", dockerfile, re.MULTILINE)  # the image sets no import path by env
    base = dockerfile.split("FROM base AS test")[0]
    assert re.findall(r"^WORKDIR (\S+)$", base, re.MULTILINE)[-1] == "/"


def test_a_planted_runner_or_shadow_module_in_the_working_directory_is_never_imported(tmp_path: Path) -> None:
    # An interpreter laid out like the image's: a venv whose .pth names the code directories.
    env_dir = tmp_path / "venv"
    venv.EnvBuilder(with_pip=False, symlinks=True).create(env_dir)
    python = env_dir / "bin" / "python"
    site = subprocess.run(
        [python, "-I", "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()  # fmt: skip
    deps = sysconfig.get_paths()["purelib"]  # pydantic and aiohttp of the test environment
    Path(site, "histarium-sandbox.pth").write_text(f"{SANDBOX / 'src'}\n{REPO}\n{deps}\n")

    # The workspace (the launcher's old working directory) with a fake runner and shadows of what it imports.
    workspace = tmp_path / "workspace"
    marker = tmp_path / "planted-code-ran"
    plant = f"open({str(marker)!r}, 'a').write(__name__ + '\\n')\n"
    for relative in ("runner/__init__.py", "runner/__main__.py", "security/__init__.py", "security/process.py",
                     "shared_data/__init__.py", "pydantic.py", "logging.py", "aiohttp.py"):  # fmt: skip
        path = workspace / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(plant)

    result = subprocess.run(
        [python, *_image_entrypoint()[1:]],
        cwd=workspace,
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(workspace), "HISTARIUM_RUNNER_SECRET": "short"},
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip

    assert not marker.exists(), marker.read_text()
    # The real runner ran: it refused (the secret is too short, or on macOS process dumping cannot be disabled).
    assert result.returncode == 2 and "refusing to start" in result.stderr, result.stderr
    assert sys.flags.isolated == 0  # the test process itself is not isolated; the child was
