from __future__ import annotations

import json
import os
from pathlib import Path, PurePosixPath
from typing import Any

import pytest
from pydantic import ValidationError

from shared_data.common import Harness, ModelProvider
from shared_data.definitions import (
    FREEZE_TIMEOUT_MAX_MINUTES,
    PROVIDER_BY_HARNESS,
    TRUSTED_ACTION_PARAMS,
    ProjectDefinition,
    SandboxMcpTool,
    SecretRule,
    SecretRuleAction,
    TrustedAction,
    TrustedMcpTool,
    WorkspaceError,
    allowed_providers,
    resolve_workspace,
    validate_image_ref,
    workspace_path,
)


def _raw(**overrides: Any) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "name": "fish-finder",
        "workspace": "fish-finder",
        "harnesses": ["claude-code"],
        "image": "histarium-sandbox-fish-finder:2026-11-13",
        "security": {"freeze_timeout_minutes": 60},
    }
    raw.update(overrides)
    return raw


def _load(**overrides: Any) -> ProjectDefinition:
    return ProjectDefinition.model_validate_json(json.dumps(_raw(**overrides)))


# --- whole definition ------------------------------------------------------


def test_minimal_definition_has_safe_defaults() -> None:
    definition = _load()
    assert definition.harnesses == (Harness.CLAUDE_CODE,)
    assert definition.extra_domains == ()
    assert definition.secret_rules == ()
    assert definition.mcp_tools == ()
    assert (definition.limits.memory_mib, definition.limits.cpus, definition.limits.pids) == (16384, 8.0, 1024)


def test_full_definition_parses() -> None:
    definition = _load(
        harnesses=["claude-code", "codex"],
        extra_domains=["PyPI.org", "files.pythonhosted.org"],
        secret_rules=[
            {"name": "prod-db", "action": "stop_sandbox", "contains": "hunter2-prod"},
            {"name": "aws-key", "action": "block", "regex": "AKIA[0-9A-Z]{16}"},
            {"name": "gh-token", "action": "warn", "shell_sets": "GITHUB_TOKEN"},
        ],
        mcp_tools=[
            {"kind": "sandbox", "name": "lint", "command": ["/usr/local/bin/lint-mcp", "--stdio"]},
            {
                "kind": "trusted",
                "name": "oracle",
                "action": "oracle",
                "params": {"provider": "openai", "models": ["gpt-5.5"]},
            },
        ],
        limits={"memory_mib": 8192, "cpus": 4, "pids": 512},
    )
    assert definition.extra_domains == ("pypi.org", "files.pythonhosted.org")
    assert [rule.kind for rule in definition.secret_rules] == ["contains", "regex", "shell_sets"]
    assert isinstance(definition.mcp_tools[0], SandboxMcpTool)
    assert isinstance(definition.mcp_tools[1], TrustedMcpTool)
    assert definition.limits.cpus == 4.0
    assert definition.allowed_providers == frozenset({ModelProvider.ANTHROPIC, ModelProvider.OPENAI})


@pytest.mark.parametrize(
    "extra",
    [
        {"allowed_providers": ["google"]},
        {"providers": ["google"]},
        {"privileged": True},
        {"volumes": ["/:/host"]},
        {"environment": {"A": "b"}},
    ],
)
def test_unknown_top_level_fields_are_rejected(extra: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        _load(**extra)


def test_nested_extra_fields_are_rejected() -> None:
    with pytest.raises(ValidationError):
        _load(limits={"memory_mib": 1024, "swap_mib": 1})
    with pytest.raises(ValidationError):
        _load(secret_rules=[{"name": "r", "action": "warn", "contains": "abcd", "note": "x"}])
    with pytest.raises(ValidationError):
        _load(mcp_tools=[{"kind": "sandbox", "name": "t", "command": ["x"], "env": {"A": "b"}}])


def test_definition_is_frozen() -> None:
    definition = _load()
    with pytest.raises(ValidationError):
        definition.name = "other"


@pytest.mark.parametrize("name", ["Fish", "fish_finder", "-fish", "a" * 33, "../x", ""])
def test_name_must_be_slug(name: str) -> None:
    with pytest.raises(ValidationError):
        _load(name=name)


def test_strict_types_reject_coercion() -> None:
    with pytest.raises(ValidationError):
        _load(name=123)
    with pytest.raises(ValidationError):
        _load(limits={"pids": "1024"})
    with pytest.raises(ValidationError):
        _load(harnesses="claude-code")


# --- harnesses and providers ----------------------------------------------


def test_harnesses_must_be_non_empty() -> None:
    with pytest.raises(ValidationError):
        _load(harnesses=[])


def test_duplicate_harnesses_are_rejected() -> None:
    with pytest.raises(ValidationError, match="duplicate harness"):
        _load(harnesses=["claude-code", "claude-code"])


def test_unknown_harness_is_rejected() -> None:
    with pytest.raises(ValidationError):
        _load(harnesses=["aider"])


def test_every_harness_has_a_provider() -> None:
    assert set(PROVIDER_BY_HARNESS) == set(Harness)


@pytest.mark.parametrize(
    "harnesses, expected",
    [
        ([Harness.CLAUDE_CODE], {ModelProvider.ANTHROPIC}),
        ([Harness.CODEX], {ModelProvider.OPENAI}),
        ([Harness.ANTIGRAVITY], {ModelProvider.GOOGLE}),
        (list(Harness), set(ModelProvider)),
        ([], set()),
    ],
)
def test_allowed_providers_is_derived_from_harnesses(harnesses: list[Harness], expected: set[ModelProvider]) -> None:
    assert allowed_providers(harnesses) == frozenset(expected)


def test_allowed_providers_is_not_a_field() -> None:
    assert "allowed_providers" not in ProjectDefinition.model_fields
    assert "allowed_providers" not in _load().model_dump()


# --- workspace -------------------------------------------------------------


def test_workspace_path_is_pure_join() -> None:
    assert workspace_path("/srv/histarium/workspaces", "fish-finder") == PurePosixPath(
        "/srv/histarium/workspaces/fish-finder"
    )


@pytest.mark.parametrize(
    "folder",
    [
        "/etc",
        "/srv/histarium/workspaces/x",
        "..",
        ".",
        "../other",
        "a/b",
        "a/../b",
        "a\\b",
        "",
        ".hidden",
        "-x",
        "a" * 129,
    ],
)
def test_workspace_folder_rejections(folder: str) -> None:
    with pytest.raises(WorkspaceError):
        workspace_path("/srv/histarium/workspaces", folder)
    with pytest.raises(ValidationError):
        _load(workspace=folder)


@pytest.mark.parametrize("root", ["relative/root", "/srv/../etc"])
def test_workspace_root_must_be_absolute(root: str) -> None:
    with pytest.raises(WorkspaceError):
        workspace_path(root, "x")


def test_resolve_workspace_accepts_real_directory(tmp_path: Path) -> None:
    (tmp_path / "proj").mkdir()
    assert resolve_workspace(tmp_path, "proj") == Path(os.path.realpath(tmp_path / "proj"))


def test_resolve_workspace_follows_a_symlinked_root(tmp_path: Path) -> None:
    real_root = tmp_path / "real"
    (real_root / "proj").mkdir(parents=True)
    (tmp_path / "link").symlink_to(real_root)
    assert resolve_workspace(tmp_path / "link", "proj") == Path(os.path.realpath(real_root / "proj"))


def test_resolve_workspace_rejects_symlink_escape(tmp_path: Path) -> None:
    root = tmp_path / "workspaces"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "proj").symlink_to(outside)
    with pytest.raises(WorkspaceError, match="symlink"):
        resolve_workspace(root, "proj")


def test_resolve_workspace_rejects_symlink_alias_inside_root(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").symlink_to(tmp_path / "a")
    with pytest.raises(WorkspaceError, match="symlink"):
        resolve_workspace(tmp_path, "b")


def test_resolve_workspace_rejects_missing_and_files(tmp_path: Path) -> None:
    with pytest.raises(WorkspaceError, match="does not exist"):
        resolve_workspace(tmp_path, "missing")
    (tmp_path / "file").write_text("x")
    with pytest.raises(WorkspaceError, match="not a directory"):
        resolve_workspace(tmp_path, "file")


# --- extra domains ---------------------------------------------------------


def test_extra_domains_are_normalized_and_unique() -> None:
    assert _load(extra_domains=["Example.COM"]).extra_domains == ("example.com",)
    with pytest.raises(ValidationError, match="duplicate extra domain"):
        _load(extra_domains=["example.com", "EXAMPLE.com"])


@pytest.mark.parametrize(
    "domain", ["1.2.3.4", "*.example.com", "example.com:8443", "localhost", "x.internal", "a.ts.net"]
)
def test_extra_domains_reject_bad_hosts(domain: str) -> None:
    with pytest.raises(ValidationError):
        _load(extra_domains=[domain])


def test_extra_domains_are_bounded() -> None:
    with pytest.raises(ValidationError):
        _load(extra_domains=[f"d{i}.example.com" for i in range(65)])


# --- secret rules ----------------------------------------------------------


def test_secret_rule_requires_exactly_one_matcher() -> None:
    with pytest.raises(ValidationError, match="exactly one"):
        SecretRule.model_validate_json('{"name": "r", "action": "warn"}')
    with pytest.raises(ValidationError, match="exactly one"):
        SecretRule.model_validate_json('{"name": "r", "action": "warn", "contains": "abcd", "regex": "ab{1,4}"}')


@pytest.mark.parametrize(
    "matcher",
    [
        {"contains": "abc"},  # too short
        {"contains": "    "},  # blank
        {"contains": "x" * 4097},
        {"regex": "("},  # does not compile
        {"regex": ".*"},  # matches everything
        {"regex": "a?"},
        {"regex": ""},
        {"shell_sets": "1BAD"},
        {"shell_sets": "BAD-NAME"},
    ],
)
def test_secret_rule_matcher_rejections(matcher: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        SecretRule.model_validate_json(json.dumps({"name": "r", "action": "block", **matcher}))


def test_secret_rule_errors_do_not_echo_the_literal() -> None:
    with pytest.raises(ValidationError) as excinfo:
        SecretRule.model_validate_json('{"name": "r", "action": "block", "contains": "s3c", "regex": "zz"}')
    assert "s3c" not in str(excinfo.value)


def test_secret_rule_action_enum_and_unique_names() -> None:
    with pytest.raises(ValidationError):
        _load(secret_rules=[{"name": "r", "action": "shutdown_session", "contains": "abcd"}])
    with pytest.raises(ValidationError, match="duplicate secret rule name"):
        _load(
            secret_rules=[
                {"name": "r", "action": "warn", "contains": "abcd"},
                {"name": "r", "action": "block", "contains": "efgh"},
            ]
        )
    assert {action.value for action in SecretRuleAction} == {"warn", "block", "stop_sandbox"}


# --- MCP tools -------------------------------------------------------------


def test_mcp_tool_kind_is_discriminated() -> None:
    with pytest.raises(ValidationError):
        _load(mcp_tools=[{"kind": "remote", "name": "t", "command": ["x"]}])
    with pytest.raises(ValidationError):
        _load(mcp_tools=[{"kind": "sandbox", "name": "t", "action": "oracle"}])


def test_sandbox_tool_command_is_bounded_argv() -> None:
    with pytest.raises(ValidationError):
        _load(mcp_tools=[{"kind": "sandbox", "name": "t", "command": []}])
    with pytest.raises(ValidationError):
        _load(mcp_tools=[{"kind": "sandbox", "name": "t", "command": ["bad\u0000arg"]}])
    with pytest.raises(ValidationError):
        _load(mcp_tools=[{"kind": "sandbox", "name": "t", "command": "lint --stdio"}])
    with pytest.raises(ValidationError):
        _load(mcp_tools=[{"kind": "sandbox", "name": "t", "command": ["x"] * 33}])


def test_trusted_tool_params_are_validated() -> None:
    def tool(params: dict[str, Any], action: str = "oracle") -> dict[str, Any]:
        return {"kind": "trusted", "name": "oracle", "action": action, "params": params}

    with pytest.raises(ValidationError):
        _load(mcp_tools=[tool({"provider": "openai", "models": []})])
    with pytest.raises(ValidationError):
        _load(mcp_tools=[tool({"provider": "openai", "models": ["m", "m"]})])
    with pytest.raises(ValidationError):
        _load(mcp_tools=[tool({"provider": "mistral", "models": ["m"]})])
    with pytest.raises(ValidationError):
        _load(mcp_tools=[tool({"provider": "openai", "models": ["m"]}, action="open_pull_request")])
    with pytest.raises(ValidationError):
        _load(mcp_tools=[tool({"provider": "openai", "models": ["m"], "tools": True})])


def test_every_trusted_action_has_params() -> None:
    assert set(TRUSTED_ACTION_PARAMS) == set(TrustedAction)


def test_mcp_tool_names_are_unique() -> None:
    with pytest.raises(ValidationError, match="duplicate MCP tool name"):
        _load(
            mcp_tools=[
                {"kind": "sandbox", "name": "t", "command": ["a"]},
                {"kind": "sandbox", "name": "t", "command": ["b"]},
            ]
        )


# --- security: the freeze timeout -------------------------------------------


def test_the_freeze_timeout_is_required_and_has_no_default() -> None:
    raw = _raw()
    del raw["security"]
    with pytest.raises(ValidationError, match="security"):
        ProjectDefinition.model_validate_json(json.dumps(raw))
    with pytest.raises(ValidationError, match="freeze_timeout_minutes"):
        _load(security={})
    assert _load(security={"freeze_timeout_minutes": 45}).security.freeze_timeout_minutes == 45


@pytest.mark.parametrize("minutes", [0, -1, FREEZE_TIMEOUT_MAX_MINUTES + 1, 1.5, "60", True, None])
def test_the_freeze_timeout_is_a_bounded_positive_integer(minutes: Any) -> None:
    with pytest.raises(ValidationError):
        _load(security={"freeze_timeout_minutes": minutes})


def test_the_security_block_is_closed() -> None:
    with pytest.raises(ValidationError, match="Extra inputs"):
        _load(security={"freeze_timeout_minutes": 5, "resume_automatically": True})


# --- limits and image ------------------------------------------------------


@pytest.mark.parametrize(
    "limits",
    [
        {"memory_mib": 0},
        {"memory_mib": 10**7},
        {"cpus": 0},
        {"cpus": 1000},
        {"pids": 1},
        {"pids": 10**6},
        {"pids": True},
    ],
)
def test_limits_are_bounded(limits: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        _load(limits=limits)


@pytest.mark.parametrize(
    "image",
    [
        "histarium-sandbox-base",
        "histarium-sandbox-fish:2026-11-13",
        "histarium/sandbox-fish:v1",
        "histarium-sandbox-fish@sha256:" + "a" * 64,
        "histarium-sandbox-fish:v1@sha256:" + "0" * 64,
    ],
)
def test_image_accepts_local_references(image: str) -> None:
    assert validate_image_ref(image) == image


@pytest.mark.parametrize(
    "image",
    [
        "",
        "Histarium-Sandbox",
        "ghcr.io/evil/image:latest",
        "registry.example.com/x",
        "localhost/x",
        "localhost:5000/x",
        "x:tag with space",
        "x@sha256:short",
        "x" * 256,
        "-x",
    ],
)
def test_image_rejects_registry_and_malformed_references(image: str) -> None:
    with pytest.raises(ValueError):
        validate_image_ref(image)
    with pytest.raises(ValidationError):
        _load(image=image)



@pytest.mark.parametrize("regex", [r"ghp_[A-Za-z0-9]+", r"secret.*", r"key-\w{8,}", r"(a)b\1"])
def test_a_regex_rule_must_match_a_bounded_length(regex: str) -> None:
    with pytest.raises(ValidationError, match="bounded length"):
        SecretRule.model_validate_json(json.dumps({"name": "r", "action": "block", "regex": regex}))


def test_bounded_regex_rules_are_accepted_and_their_reach_known() -> None:
    from shared_data.definitions import regex_reach

    SecretRule.model_validate_json(json.dumps({"name": "r", "action": "block", "regex": r"ghp_[A-Za-z0-9]{36}"}))
    assert regex_reach(r"AKIA[0-9A-Z]{16}") == (1, 21)
    assert regex_reach(r"(?<=password: )\w{8}") == (10, 9)  # the lookbehind's context on the left
    assert regex_reach(r"a+") is None


@pytest.mark.parametrize("regex", [r"\b(?=sk)", r"(?<=a)", r"a|", r"(?:ab){0,3}", r"^"])
def test_a_regex_rule_that_can_match_empty_is_refused(regex: str) -> None:
    """Review N2: a zero-width match would match every request and stall a stream."""
    with pytest.raises(ValidationError, match="at least one character"):
        SecretRule.model_validate_json(json.dumps({"name": "r", "action": "block", "regex": regex}))


def test_lookarounds_nested_in_a_lookbehind_count_on_both_sides() -> None:
    """Review N1: a lookahead inside a lookbehind reads right of the match, a lookbehind inside a lookahead left."""
    from shared_data.definitions import regex_reach

    assert regex_reach(r"(?<=(?=KEY[0-9]{4}xyz))KEY[0-9]{4}")[1] >= 10  # type: ignore[index]
    assert regex_reach(r"x(?<=x(?=SECRET))")[1] >= 7  # type: ignore[index]
    assert regex_reach(r"a(?=bc(?<=abcd))")[0] >= 1  # type: ignore[index]
    assert regex_reach(r"ab(?=c(?<=xyzabc))")[0] >= 3  # type: ignore[index]


def test_recording_excludes_are_plain_workspace_paths() -> None:
    definition = _load(recording={"exclude": ["data/", ".venv", "runs/cache"]})
    assert definition.recording is not None
    assert definition.recording.paths == frozenset({"data", ".venv", "runs/cache"})


@pytest.mark.parametrize("path", ["/data", "data/../x", "./data", "..", ".git", ".git/objects", "data/*",
                                  "data//x", "", "a b"])  # fmt: skip
def test_recording_exclude_rejections(path: str) -> None:
    with pytest.raises(ValidationError):
        _load(recording={"exclude": [path]})


def test_recording_excludes_are_unique_and_not_empty() -> None:
    with pytest.raises(ValidationError, match="excluded path"):
        _load(recording={"exclude": ["data", "data/"]})
    with pytest.raises(ValidationError):
        _load(recording={"exclude": []})
