"""``python -m histarium_launcher check``: validation, the printed policy, the .dockerignore rule and the git state."""

from __future__ import annotations

import io
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from conftest import Host
from histarium_launcher.__main__ import main
from histarium_launcher.check import dockerignore_problem, git_state, run_check
from histarium_launcher.mounts import read_definition
from shared_data.definitions import definition_digest

RULES = """secret_rules:
  - {name: aws-key, action: block, regex: 'AKIA[0-9A-Z]{16}'}
  - {name: prod-db, action: stop_sandbox, contains: 'hunter2-prod'}
extra_domains: [pypi.org]
git_identity: {name: Demo Agents, email: demo@example.com}
"""


def _check(host: Host, name: str | None = None) -> tuple[int, str]:
    out = io.StringIO()
    code = run_check(host.config, name, out)
    return code, out.getvalue()


def test_prints_the_effective_policy_in_plain_terms(host: Host) -> None:
    host.add_project("demo", extra=RULES)
    (host.definitions / "demo" / "sandbox.yaml").write_text(
        (host.definitions / "demo" / "sandbox.yaml").read_text().replace(
            "[claude-code]", "[claude-code, codex, antigravity]"
        )
    )
    code, text = _check(host)
    assert code == 0, text
    definition, file_sha = read_definition(host.config, "demo")
    assert "demo: ok" in text
    assert f"{definition_digest(definition)} (recorded with every run)" in text
    assert f"{file_sha} (container label)" in text
    assert f"{host.workspaces / 'demo'} (read-write at /workspace)" in text
    assert "claude-code -> anthropic: POST /v1/messages, POST /v1/messages/count_tokens" in text
    assert "codex -> openai: POST /v1/responses" in text
    google = next(line for line in text.splitlines() if "antigravity -> google: " in line)
    assert "POST /v1internal:streamGenerateContent" in google and "GET /v1internal/cascadeNuxes" in google
    assert google.endswith("answered by the control plane, never sent: POST /v1internal:recordTrajectoryAnalytics, "
                           "POST /v1internal:setUserSettings")
    assert "pypi.org (port 443, through the control plane)" in text
    assert "aws-key: block" in text and "prod-db: stop_sandbox" in text
    assert "AKIA" not in text and "hunter2" not in text  # rule names and actions only, never matchers
    assert "memory 2048 MiB, 2 CPUs, 256 processes" in text
    assert "60 min: a frozen sandbox not resumed by then is shut down" in text
    assert "Demo Agents <demo@example.com>" in text
    assert "histarium-sandbox-demo:1" in text


def test_defaults_are_spelled_out(host: Host) -> None:
    host.add_project("demo")
    code, text = _check(host)
    assert code == 0
    assert "none: no outbound connections besides the model providers" in text
    assert "none: only the control plane's own credential tripwire" in text
    assert "none: git in the sandbox guesses an identity or refuses to commit" in text


def test_an_invalid_definition_fails_with_the_exact_error(host: Host) -> None:
    host.add_project("good")
    host.add_project("bad", extra="volumes: [/etc:/etc]\n")
    code, text = _check(host)
    assert code == 1
    assert "good: ok" in text and "bad: INVALID" in text
    assert "volumes" in text and "Extra inputs are not permitted" in text
    assert "1 sandbox(es) with errors" in text


def test_a_definition_without_a_freeze_timeout_is_invalid(host: Host) -> None:
    host.add_project("demo")
    path = host.definitions / "demo" / "sandbox.yaml"
    path.write_text(path.read_text().replace("security: {freeze_timeout_minutes: 60}\n", ""))
    code, text = _check(host)
    assert code == 1
    assert "demo: INVALID" in text and "security.freeze_timeout_minutes is required (there is no default)" in text


def test_one_name_only_and_unknown_names(host: Host) -> None:
    host.add_project("one")
    host.add_project("two")
    code, text = _check(host, "two")
    assert code == 0 and "two: ok" in text and "one: ok" not in text
    code, text = _check(host, "nope")
    assert code == 1 and "nope: INVALID" in text


def test_a_loose_definition_file_is_refused_like_a_start_would(host: Host) -> None:
    host.add_project("demo")
    os.chmod(host.definitions / "demo" / "sandbox.yaml", 0o666)
    code, text = _check(host)
    assert code == 1 and "writable" in text


def test_a_shared_workspace_is_invalid(host: Host) -> None:
    host.add_project("first")
    host.add_project("second")
    path = host.definitions / "second" / "sandbox.yaml"
    path.write_text(path.read_text().replace("workspace: second", "workspace: first"))
    code, text = _check(host, "second")
    assert code == 1 and "share workspace" in text


@pytest.mark.parametrize(
    ("dockerignore", "ok"),
    [
        (None, False),
        ("", False),
        ("# nothing\n.git\n", False),
        ("sandbox.yaml\n", True),
        ("/sandbox.yaml\n", True),
        ("*.yaml\n", True),
        ("sandbox.yaml\n!sandbox.yaml\n", False),
    ],
)
def test_the_dockerignore_must_exclude_sandbox_yaml(tmp_path: Path, dockerignore: str | None, ok: bool) -> None:
    if dockerignore is not None:
        (tmp_path / ".dockerignore").write_text(dockerignore)
    assert (dockerignore_problem(tmp_path) is None) is ok


def test_a_missing_dockerignore_is_an_error(host: Host) -> None:
    host.add_project("demo")
    (host.definitions / "demo" / ".dockerignore").unlink()
    code, text = _check(host)
    assert code == 1 and "demo: ERROR" in text and ".dockerignore is missing" in text
    assert "1 sandbox(es) with errors" in text


def test_copy_stays_allowed_in_a_project_dockerfile(host: Host) -> None:
    host.add_project("demo")
    (host.definitions / "demo" / "Dockerfile").write_text("FROM histarium-sandbox-base:latest\nCOPY . /app\n")
    code, text = _check(host)
    assert code == 0 and "demo: ok" in text


def test_the_template_folder_passes_the_check(host: Host) -> None:
    template = Path(__file__).resolve().parents[1] / "examples" / "sandbox-template"
    assert {p.name for p in template.iterdir()} == {"sandbox.yaml", "Dockerfile", ".dockerignore"}
    target = host.definitions / "example"
    shutil.copytree(template, target)
    os.chmod(target, 0o755)
    for path in target.iterdir():
        os.chmod(path, 0o644)
    (host.workspaces / "example").mkdir()
    code, text = _check(host)
    assert code == 0, text
    assert "example: ok" in text and "anthropic-key: block" in text
    assert "COPY" in (template / "Dockerfile").read_text() and "FROM histarium-sandbox-base" in (
        template / "Dockerfile"
    ).read_text()


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_git_state_of_the_definitions_root(host: Host) -> None:
    host.add_project("demo")
    assert "is not a git repository" in git_state(host.definitions)
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@x"}  # fmt: skip
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "demo"]):
        subprocess.run(["git", "-C", str(host.definitions), *args], check=True, env=env)
    os.chmod(host.definitions / ".git", 0o755)
    assert "working tree is clean" in git_state(host.definitions)
    path = host.definitions / "demo" / "sandbox.yaml"
    path.write_text(path.read_text() + "extra_domains: [pypi.org]\n")
    state = git_state(host.definitions)
    assert "UNCOMMITTED" in state and "demo/sandbox.yaml" in state
    # .git is not a project: the check (and every other listing) skips hidden entries.
    code, text = _check(host)
    assert code == 0 and ".git" not in text.split("\n\n")[0]


def test_main_check_exit_codes(host: Host, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config_path = tmp_path / "launcher.toml"
    lines = [f'{key} = "{value}"' for key, value in host.config.model_dump().items() if isinstance(value, str)]
    lines += [f"operator_uid = {host.config.operator_uid}", f"proxy_uid = {host.config.proxy_uid}"]  # required
    config_path.write_text("\n".join(lines) + "\n")
    host.add_project("demo")
    assert main(["--config", str(config_path), "check"]) == 0
    assert "demo: ok" in capsys.readouterr().out
    assert not host.secrets.exists()  # the check changes nothing on disk
    assert main(["--config", str(config_path), "check", "demo"]) == 0
    host.add_project("bad", extra="surprise: 1\n")
    assert main(["--config", str(config_path), "check"]) == 1
    config_path.write_text("bogus = 1\n")
    assert main(["--config", str(config_path), "check"]) == 2
    assert "launcher config" in capsys.readouterr().err
